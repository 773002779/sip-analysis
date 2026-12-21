package store

import (
	"database/sql"
	"errors"
)

// AdminRow 是管理员账号（密码只存 PBKDF2 哈希）。
type AdminRow struct {
	ID           int64
	Username     string
	PasswordHash string
	Role         string // super | project
	Project      string // 项目管理员绑定项目；super 为空
	Disabled     bool
	MustChange   bool
	CreatedAt    int64
	LastLoginAt  int64
}

// SessionRow 是管理员会话（只存 token 的 SHA-256）。
type SessionRow struct {
	TokenHash string
	AdminID   int64
	CreatedAt int64
	ExpiresAt int64
	IP        string
	UserAgent string
}

// AuditRow 是管理操作审计。
type AuditRow struct {
	ID        int64
	AdminID   int64
	Username  string
	Project   string
	Action    string
	Target    string
	Detail    string
	IP        string
	CreatedAt int64
}

func scanAdmin(sc interface {
	Scan(...any) error
}) (AdminRow, error) {
	var a AdminRow
	var dis, must int
	err := sc.Scan(&a.ID, &a.Username, &a.PasswordHash, &a.Role, &a.Project,
		&dis, &must, &a.CreatedAt, &a.LastLoginAt)
	a.Disabled = dis == 1
	a.MustChange = must == 1
	return a, err
}

const adminCols = "id,username,password_hash,role,project,disabled,must_change,created_at,last_login_at"

func (s *Store) CreateAdmin(a AdminRow) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO admins(username,password_hash,role,project,disabled,must_change,created_at,last_login_at)
		VALUES(?,?,?,?,?,?,?,?)`, a.Username, a.PasswordHash, a.Role, a.Project,
		boolInt(a.Disabled), boolInt(a.MustChange), a.CreatedAt, a.LastLoginAt)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) AdminByUsername(username string) (AdminRow, bool, error) {
	a, err := scanAdmin(s.db.QueryRow("SELECT "+adminCols+" FROM admins WHERE username=?", username))
	if errors.Is(err, sql.ErrNoRows) {
		return AdminRow{}, false, nil
	}
	return a, err == nil, err
}

func (s *Store) AdminByID(id int64) (AdminRow, bool, error) {
	a, err := scanAdmin(s.db.QueryRow("SELECT "+adminCols+" FROM admins WHERE id=?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return AdminRow{}, false, nil
	}
	return a, err == nil, err
}

func (s *Store) ListAdmins() ([]AdminRow, error) {
	rows, err := s.db.Query("SELECT " + adminCols + " FROM admins ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AdminRow
	for rows.Next() {
		a, err := scanAdmin(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) SetAdminPassword(id int64, hash string, mustChange bool, now int64) error {
	_, err := s.db.Exec("UPDATE admins SET password_hash=?,must_change=? WHERE id=?",
		hash, boolInt(mustChange), id)
	return err
}

func (s *Store) SetAdminDisabled(id int64, disabled bool) error {
	_, err := s.db.Exec("UPDATE admins SET disabled=? WHERE id=?", boolInt(disabled), id)
	return err
}

func (s *Store) DeleteAdmin(id int64) error {
	if _, err := s.db.Exec("DELETE FROM admins WHERE id=?", id); err != nil {
		return err
	}
	_, err := s.db.Exec("DELETE FROM admin_sessions WHERE admin_id=?", id)
	return err
}

func (s *Store) CountEnabledSupers() (int, error) {
	var n int
	err := s.db.QueryRow("SELECT COUNT(*) FROM admins WHERE role='super' AND disabled=0").Scan(&n)
	return n, err
}

func (s *Store) CreateSession(r SessionRow) error {
	_, err := s.db.Exec(`INSERT INTO admin_sessions(token_hash,admin_id,created_at,expires_at,ip,user_agent)
		VALUES(?,?,?,?,?,?)`, r.TokenHash, r.AdminID, r.CreatedAt, r.ExpiresAt, r.IP, r.UserAgent)
	return err
}

func (s *Store) SessionByHash(hash string) (SessionRow, AdminRow, bool, error) {
	var r SessionRow
	err := s.db.QueryRow(`SELECT token_hash,admin_id,created_at,expires_at,ip,user_agent
		FROM admin_sessions WHERE token_hash=?`, hash).
		Scan(&r.TokenHash, &r.AdminID, &r.CreatedAt, &r.ExpiresAt, &r.IP, &r.UserAgent)
	if errors.Is(err, sql.ErrNoRows) {
		return SessionRow{}, AdminRow{}, false, nil
	}
	if err != nil {
		return SessionRow{}, AdminRow{}, false, err
	}
	a, ok, err := s.AdminByID(r.AdminID)
	return r, a, ok && !a.Disabled, err
}

func (s *Store) DeleteSession(hash string) error {
	_, err := s.db.Exec("DELETE FROM admin_sessions WHERE token_hash=?", hash)
	return err
}

func (s *Store) DeleteAdminSessions(adminID int64) error {
	_, err := s.db.Exec("DELETE FROM admin_sessions WHERE admin_id=?", adminID)
	return err
}

func (s *Store) DeleteOtherSessions(adminID int64, keepHash string) error {
	_, err := s.db.Exec("DELETE FROM admin_sessions WHERE admin_id=? AND token_hash<>?", adminID, keepHash)
	return err
}

func (s *Store) DeleteExpiredSessions(now int64) error {
	_, err := s.db.Exec("DELETE FROM admin_sessions WHERE expires_at<=?", now)
	return err
}

func (s *Store) TouchAdminLogin(id, now int64) error {
	_, err := s.db.Exec("UPDATE admins SET last_login_at=? WHERE id=?", now, id)
	return err
}

func (s *Store) WriteAudit(r AuditRow) error {
	_, err := s.db.Exec(`INSERT INTO admin_audit(admin_id,username,project,action,target,detail,ip,created_at)
		VALUES(?,?,?,?,?,?,?,?)`, r.AdminID, r.Username, r.Project, r.Action, r.Target, r.Detail, r.IP, r.CreatedAt)
	return err
}

func (s *Store) ListAudit(project string, limit int) ([]AuditRow, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q := `SELECT id,admin_id,username,project,action,target,detail,ip,created_at FROM admin_audit`
	var args []any
	if project != "" {
		q += " WHERE project=?"
		args = append(args, project)
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditRow
	for rows.Next() {
		var r AuditRow
		if err := rows.Scan(&r.ID, &r.AdminID, &r.Username, &r.Project, &r.Action,
			&r.Target, &r.Detail, &r.IP, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
