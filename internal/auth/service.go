package auth

import (
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"siptrace/internal/config"
	"siptrace/internal/store"
)

var (
	ErrInvalidCredentials = errors.New("用户名或密码错误")
	ErrRateLimited        = errors.New("登录失败次数过多，请稍后再试")
	ErrForbidden          = errors.New("无权执行该操作")
	ErrNotFound           = errors.New("资源不存在")
	ErrMasterKeyMissing   = errors.New("未配置 admin.master_key，无法保存模型 Key")
	ErrLastSuper          = errors.New("不能停用最后一个超级管理员")

	// ErrCannotDeleteSuper：不提供删除超级管理员的接口（只能停用）；仍是 ErrForbidden。
	ErrCannotDeleteSuper = fmt.Errorf("%w：不能删除超级管理员，只能停用", ErrForbidden)
)

// Service 是管理员认证与账号管理的业务层：启动引导、登录/会话、改密、
// 账号增删改、审计。Web 层负责会话中间件与 CSRF 校验。
type Service struct {
	st         *store.Store
	sessionDur time.Duration
	master     []byte
	limiter    *LoginLimiter
}

// NewService 解析配置：主密钥非法时报错（启动即暴露），会话时长非正数回落 12 小时。
func NewService(st *store.Store, cfg config.AdminConfig) (*Service, error) {
	var master []byte
	if cfg.MasterKey != "" {
		b, err := config.ParseMasterKey(cfg.MasterKey)
		if err != nil {
			return nil, err
		}
		master = b
	}
	hours := cfg.SessionHours
	if hours <= 0 {
		hours = 12
	}
	return &Service{st: st, sessionDur: time.Duration(hours) * time.Hour,
		master: master, limiter: NewLoginLimiter()}, nil
}

func (s *Service) MasterKeyConfigured() bool { return len(s.master) == 32 }

// SessionHours 返回会话时长（小时），登录 handler 用它设置 cookie Max-Age。
func (s *Service) SessionHours() int64 { return int64(s.sessionDur / time.Hour) }

// Bootstrap 在 admins 表为空时创建超级管理员 admin，返回仅打印一次的初始密码。
func (s *Service) Bootstrap(now time.Time) (string, bool, error) {
	admins, err := s.st.ListAdmins()
	if err != nil {
		return "", false, err
	}
	if len(admins) > 0 {
		return "", false, nil
	}
	pw, err := RandomPassword()
	if err != nil {
		return "", false, err
	}
	hash, err := HashPassword(pw)
	if err != nil {
		return "", false, err
	}
	if _, err := s.st.CreateAdmin(store.AdminRow{
		Username: "admin", PasswordHash: hash, Role: "super",
		MustChange: true, CreatedAt: now.UnixMilli(),
	}); err != nil {
		return "", false, err
	}
	if err := s.st.EnsureProject("default", now.UnixMilli()); err != nil {
		log.Printf("登记默认项目失败: %v", err)
	}
	return pw, true, nil
}

// Login 校验密码 → 生成会话；失败按 username|ip 计数限流。
// 用户不存在、已停用、密码错误统一返回 ErrInvalidCredentials（不泄露账号状态）。
func (s *Service) Login(username, password, ip, ua string, now time.Time) (string, store.AdminRow, error) {
	key := username + "|" + ip
	if s.limiter.Blocked(key, now) {
		s.Audit(store.AdminRow{Username: username}, "", "login.blocked", username, "", ip, now)
		return "", store.AdminRow{}, ErrRateLimited
	}
	a, ok, err := s.st.AdminByUsername(username)
	if err != nil {
		return "", store.AdminRow{}, err
	}
	if !ok || a.Disabled || !VerifyPassword(a.PasswordHash, password) {
		s.limiter.Fail(key, now)
		s.Audit(store.AdminRow{Username: username}, "", "login.fail", username, "", ip, now)
		return "", store.AdminRow{}, ErrInvalidCredentials
	}
	s.limiter.Reset(key)
	tok, hash, err := NewToken()
	if err != nil {
		return "", store.AdminRow{}, err
	}
	if err := s.st.CreateSession(store.SessionRow{
		TokenHash: hash, AdminID: a.ID, CreatedAt: now.UnixMilli(),
		ExpiresAt: now.Add(s.sessionDur).UnixMilli(), IP: ip, UserAgent: ua,
	}); err != nil {
		return "", store.AdminRow{}, err
	}
	if err := s.st.TouchAdminLogin(a.ID, now.UnixMilli()); err != nil {
		log.Printf("更新登录时间失败（账号 %s）：%v", username, err)
	}
	a.LastLoginAt = now.UnixMilli()
	s.Audit(a, "", "login.ok", username, "", ip, now)
	return tok, a, nil
}

// Session 用 token 取当前管理员；过期（expires_at<=now）或账号已停用/删除时 ok=false。
func (s *Service) Session(token string, now time.Time) (store.AdminRow, bool, error) {
	if token == "" {
		return store.AdminRow{}, false, nil
	}
	row, a, ok, err := s.st.SessionByHash(HashToken(token))
	if err != nil || !ok {
		return store.AdminRow{}, false, err
	}
	if row.ExpiresAt <= now.UnixMilli() {
		_ = s.st.DeleteSession(row.TokenHash)
		return store.AdminRow{}, false, nil
	}
	return a, true, nil
}

func (s *Service) Logout(token, ip string, now time.Time) error {
	if token == "" {
		return nil
	}
	hash := HashToken(token)
	if _, a, ok, _ := s.st.SessionByHash(hash); ok {
		s.Audit(a, a.Project, "logout", a.Username, "", ip, now)
	}
	return s.st.DeleteSession(hash)
}

// ChangePassword 校验原密码后设置新密码并清除 must_change；保留当前会话
// （keepToken），该账号的其它会话全部失效。
func (s *Service) ChangePassword(admin store.AdminRow, oldPw, newPw, keepToken, ip string, now time.Time) error {
	cur, ok, err := s.st.AdminByID(admin.ID)
	if err != nil {
		return err
	}
	if !ok || cur.Disabled || !VerifyPassword(cur.PasswordHash, oldPw) {
		return ErrInvalidCredentials
	}
	if err := ValidatePassword(cur.Username, newPw); err != nil {
		return err
	}
	hash, err := HashPassword(newPw)
	if err != nil {
		return err
	}
	if err := s.st.SetAdminPassword(admin.ID, hash, false, now.UnixMilli()); err != nil {
		return err
	}
	if err := s.st.DeleteOtherSessions(admin.ID, HashToken(keepToken)); err != nil {
		return err
	}
	s.Audit(admin, admin.Project, "password.change", admin.Username, "", ip, now)
	return nil
}

// validateUsername 校验管理员用户名：2–32 个字符，字符集 [A-Za-z0-9._-]。
func validateUsername(name string) error {
	if n := len([]rune(name)); n < 2 || n > 32 {
		return errors.New("用户名须为 2 到 32 个字符")
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
		default:
			return errors.New("用户名只能包含字母、数字、点、下划线和连字符")
		}
	}
	return nil
}

// CreateAdmin 由超级管理员创建项目管理员：新账号 must_change=1，所属项目
// 尚未登记时自动写入 projects 行。
func (s *Service) CreateAdmin(actor store.AdminRow, username, project, password, ip string, now time.Time) (store.AdminRow, error) {
	if actor.Role != "super" {
		return store.AdminRow{}, ErrForbidden
	}
	username = strings.TrimSpace(username)
	if err := validateUsername(username); err != nil {
		return store.AdminRow{}, err
	}
	if err := config.ValidateTenantName("project", project); err != nil {
		return store.AdminRow{}, err
	}
	if err := ValidatePassword(username, password); err != nil {
		return store.AdminRow{}, err
	}
	hash, err := HashPassword(password)
	if err != nil {
		return store.AdminRow{}, err
	}
	id, err := s.st.CreateAdmin(store.AdminRow{
		Username: username, PasswordHash: hash, Role: "project", Project: project,
		MustChange: true, CreatedAt: now.UnixMilli(),
	})
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return store.AdminRow{}, errors.New("用户名已存在")
		}
		return store.AdminRow{}, err
	}
	if err := s.st.EnsureProject(project, now.UnixMilli()); err != nil {
		return store.AdminRow{}, err
	}
	a, _, _ := s.st.AdminByID(id)
	s.Audit(actor, project, "admin.create", username, `{"project":"`+project+`"}`, ip, now)
	return a, nil
}

func (s *Service) ListAdmins() ([]store.AdminRow, error) { return s.st.ListAdmins() }

// SetDisabled 启停账号；停用时删除该账号全部会话。最后一个启用的超级管理员
// 不能被停用。
func (s *Service) SetDisabled(actor store.AdminRow, id int64, disabled bool, ip string, now time.Time) error {
	if actor.Role != "super" {
		return ErrForbidden
	}
	target, ok, err := s.st.AdminByID(id)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNotFound
	}
	if disabled && target.Role == "super" {
		n, err := s.st.CountEnabledSupers()
		if err != nil {
			return err
		}
		if n <= 1 {
			return ErrLastSuper
		}
	}
	if err := s.st.SetAdminDisabled(id, disabled); err != nil {
		return err
	}
	if disabled {
		if err := s.st.DeleteAdminSessions(id); err != nil {
			log.Printf("删除停用账号会话失败（账号 %s）：%v", target.Username, err)
		}
	}
	action := "admin.enable"
	if disabled {
		action = "admin.disable"
	}
	s.Audit(actor, target.Project, action, target.Username, fmt.Sprintf(`{"disabled":%t}`, disabled), ip, now)
	return nil
}

// ResetPassword 由超级管理员重置账号密码：返回仅显示一次的随机密码，
// 账号重新 must_change=1，全部会话失效。
func (s *Service) ResetPassword(actor store.AdminRow, id int64, ip string, now time.Time) (string, error) {
	if actor.Role != "super" {
		return "", ErrForbidden
	}
	target, ok, err := s.st.AdminByID(id)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", ErrNotFound
	}
	pw, err := RandomPassword()
	if err != nil {
		return "", err
	}
	hash, err := HashPassword(pw)
	if err != nil {
		return "", err
	}
	if err := s.st.SetAdminPassword(id, hash, true, now.UnixMilli()); err != nil {
		return "", err
	}
	if err := s.st.DeleteAdminSessions(id); err != nil {
		return "", err
	}
	s.Audit(actor, target.Project, "admin.reset_password", target.Username, "", ip, now)
	return pw, nil
}

// DeleteAdmin 删除项目管理员（连同其会话）。不提供删除超级管理员的接口：
// 目标为 super 时返回 ErrCannotDeleteSuper（可用 SetDisabled 停用）。
func (s *Service) DeleteAdmin(actor store.AdminRow, id int64, ip string, now time.Time) error {
	if actor.Role != "super" {
		return ErrForbidden
	}
	target, ok, err := s.st.AdminByID(id)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNotFound
	}
	if target.Role == "super" {
		return ErrCannotDeleteSuper
	}
	if err := s.st.DeleteAdmin(id); err != nil {
		return err
	}
	s.Audit(actor, target.Project, "admin.delete", target.Username, "", ip, now)
	return nil
}

// Audit 写一条审计；detail 由调用方保证不含密码、明文 Key 等敏感值。
func (s *Service) Audit(a store.AdminRow, project, action, target, detail, ip string, now time.Time) {
	row := store.AuditRow{AdminID: a.ID, Username: a.Username, Project: project,
		Action: action, Target: target, Detail: detail, IP: ip, CreatedAt: now.UnixMilli()}
	if err := s.st.WriteAudit(row); err != nil {
		log.Printf("写审计失败: %v", err)
	}
}

// EncryptKey 用主密钥加密大模型 API Key；未配置主密钥时拒绝保存。
func (s *Service) EncryptKey(plain string) (string, error) {
	if !s.MasterKeyConfigured() {
		return "", ErrMasterKeyMissing
	}
	return EncryptSecret(s.master, plain)
}

// DecryptKey 解密库中的模型 Key；空密文返回空串。解密失败（主密钥变更/数据损坏）
// 返回错误，调用方视为未配置并告警，不泄露密文。
func (s *Service) DecryptKey(encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	if !s.MasterKeyConfigured() {
		return "", ErrMasterKeyMissing
	}
	return DecryptSecret(s.master, encoded)
}
