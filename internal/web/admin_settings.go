package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"siptrace/internal/ai"
	"siptrace/internal/auth"
	"siptrace/internal/config"
	"siptrace/internal/settings"
	"siptrace/internal/store"
)

// resolveProject 解析并校验请求中的项目：项目管理员只能操作自己的项目（缺省即本项目，
// 指向其它项目 → 404）；超级管理员对单项目接口（required）必须显式带 project。
func resolveProject(w http.ResponseWriter, r *http.Request, project string, required bool) (string, bool) {
	a, ok := adminFrom(r)
	if !ok {
		adminErr(w, http.StatusUnauthorized, "unauthorized")
		return "", false
	}
	project = strings.TrimSpace(project)
	if a.Role != "super" {
		if a.Project == "" || (project != "" && project != a.Project) {
			adminErr(w, http.StatusNotFound, "not_found")
			return "", false
		}
		return a.Project, true
	}
	if project == "" && required {
		adminErr(w, http.StatusBadRequest, "缺少 project 参数")
		return "", false
	}
	if project != "" {
		if err := config.ValidateProjectName(project); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return "", false
		}
	}
	return project, true
}

// resolveScope 在 resolveProject 之后确定写入的 scope：有项目即 project:<p>；项目为空
// 即 global，只有超级管理员可以（项目管理员经 resolveProject 恒得到本人项目，这里是
// 数据异常时的第二道防线）。
func resolveScope(w http.ResponseWriter, r *http.Request, project string) (scope, auditProject string, ok bool) {
	if project == "" {
		if a, _ := adminFrom(r); a.Role != "super" {
			adminErr(w, http.StatusNotFound, "not_found")
			return "", "", false
		}
		return settings.ScopeGlobal(), "", true
	}
	return settings.ScopeProject(project), project, true
}

func adminUsername(r *http.Request) string   { a, _ := adminFrom(r); return a.Username }
func adminOf(r *http.Request) store.AdminRow { a, _ := adminFrom(r); return a }

// handleAdminGetSettings 返回项目的有效设置（project=__global__ 且超管时返回全局默认设置
// 与全平台 Token 用量）。密钥只返回「是否已录入」与末 4 位掩码：明文与密文都不进响应。
func handleAdminGetSettings(st *store.Store, svc *auth.Service, def config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rawProj := strings.TrimSpace(r.URL.Query().Get("project"))
		if rawProj == store.GlobalProject {
			a, _ := adminFrom(r)
			if a.Role != "super" {
				adminErr(w, http.StatusNotFound, "not_found")
				return
			}
			ai, err := settings.EffectiveAIGlobal(st, def.AI, svc.DecryptKey)
			if err != nil {
				adminErr(w, http.StatusInternalServerError, "读取全局 AI 配置失败")
				return
			}
			usage, err := st.SumProjectAIUsage("", time.Now())
			if err != nil {
				adminErr(w, http.StatusInternalServerError, "读取 Token 用量失败")
				return
			}
			keySet, err := settings.APIKeySet(st, store.GlobalProject)
			if err != nil {
				adminErr(w, http.StatusInternalServerError, "读取 AI 配置失败")
				return
			}
			adminJSON(w, http.StatusOK, map[string]any{
				"project": store.GlobalProject, "retentionDays": def.RetentionDays,
				"ai": map[string]any{"enabled": ai.Enabled, "baseUrl": ai.BaseURL,
					"apiFormat": ai.APIFormat, "model": ai.Model,
					"timeoutMs": ai.TimeoutMs, "maxTokens": ai.MaxTokens,
					"temperature": ai.Temperature, "trigger": ai.Trigger,
					"tokenLimitDay": ai.TokenLimitDay, "tokenLimitWeek": ai.TokenLimitWeek,
					"tokenLimitMonth": ai.TokenLimitMonth},
				"aiSource":            ai.Source,
				"tokenUsage":          usage,
					"apiKeySet":           keySet,
					"apiKeyMasked":        auth.MaskSecret(ai.APIKey),
					"masterKeyConfigured": svc.MasterKeyConfigured(),
					"webrtc":              webRTCSettingsView(def.WebRTC),
				})
				return
		}
		project, ok := resolveProject(w, r, rawProj, true)
		if !ok {
			return
		}
		days, err := settings.EffectiveRetention(st, project, def.RetentionDays)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "读取保留天数失败")
			return
		}
		ai, err := settings.EffectiveAI(st, project, def.AI, svc.DecryptKey)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "读取 AI 配置失败")
			return
		}
		usage, err := st.SumProjectAIUsage(project, time.Now())
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "读取 Token 用量失败")
			return
		}
		keySet, err := settings.APIKeySet(st, project)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "读取 AI 配置失败")
			return
		}
		adminJSON(w, http.StatusOK, map[string]any{
			"project": project, "retentionDays": days,
			"ai": map[string]any{"enabled": ai.Enabled, "baseUrl": ai.BaseURL,
				"apiFormat": ai.APIFormat, "model": ai.Model,
				"timeoutMs": ai.TimeoutMs, "maxTokens": ai.MaxTokens,
				"temperature": ai.Temperature, "trigger": ai.Trigger,
				"tokenLimitDay": ai.TokenLimitDay, "tokenLimitWeek": ai.TokenLimitWeek,
				"tokenLimitMonth": ai.TokenLimitMonth},
			"aiSource":            ai.Source,
			"tokenUsage":          usage,
			"apiKeySet":           keySet,
			"apiKeyMasked":        auth.MaskSecret(ai.APIKey),
			"masterKeyConfigured": svc.MasterKeyConfigured(),
			"webrtc":              webRTCSettingsView(def.WebRTC),
		})
	}
}

// webRTCSettingsView 返回 WebRTC 遥测接收端状态摘要（不暴露任何明文 Token）。
func webRTCSettingsView(cfg config.WebRTCConfig) map[string]any {
	return map[string]any{
		"enabled":        cfg.Enabled,
		"endpoint":       "/api/ingest/webrtc",
		"allowedOrigins": cfg.AllowedOrigins,
		"tokenCount":     len(cfg.Tokens),
	}
}

// handleAdminResetAIUsage 清空指定项目的 Token 消耗统计流水（需显式指定项目，仅影响统计计数）。
func handleAdminResetAIUsage(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Project string `json:"project"`
		}
		if !decodeAdminBody(w, r, &body) {
			return
		}
		project, ok := resolveProject(w, r, body.Project, true)
		if !ok {
			return
		}
		now := time.Now()
		if err := st.ResetProjectAIUsage(project); err != nil {
			adminErr(w, http.StatusInternalServerError, "重置用量失败")
			return
		}
		svc.Audit(adminOf(r), project, "settings.ai_usage.reset", project, "{}", clientIP(r), now)
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

// handleAdminPutRetention 保存项目保留天数；成功后触发一次清理回调（onChange 可为 nil）。
func handleAdminPutRetention(st *store.Store, svc *auth.Service, onChange func()) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var body struct {
			Project string `json:"project"`
			Days    int    `json:"days"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			adminErr(w, http.StatusBadRequest, "请求体非法")
			return
		}
		project, ok := resolveProject(w, r, body.Project, true)
		if !ok {
			return
		}
		if body.Days < 1 || body.Days > settings.MaxRetentionDays {
			adminErr(w, http.StatusBadRequest, "参数非法：days 须在 1 到 "+strconv.Itoa(settings.MaxRetentionDays)+" 之间")
			return
		}
		now := time.Now()
		if err := st.PutSetting(settings.ScopeProject(project), "retention_days",
			strconv.Itoa(body.Days), adminUsername(r), now.UnixMilli()); err != nil {
			adminErr(w, http.StatusInternalServerError, "保存失败")
			return
		}
		svc.Audit(adminOf(r), project, "settings.retention", project,
			`{"days":`+strconv.Itoa(body.Days)+`}`, clientIP(r), now)
		if onChange != nil {
			onChange()
		}
		adminJSON(w, http.StatusOK, map[string]any{"ok": true, "retentionDays": body.Days})
	}
}

// handleAdminPutAI 保存 AI 覆盖（整体替换）：带 project 写项目 scope，project 为空（仅
// 超级管理员）写 global。请求必须带 ai 对象——缺少时拒绝，避免把写错位置的请求当成
// 空覆盖而清掉已有配置；ai:{} 表示清除全部覆盖、恢复继承。
// M12：apiKey 字段可选——非空时随本请求一并加密录入（表单一键保存，无需单独的
// 「设置 Key」按钮）；传入 "CLEAR"（前端清除动作的约定值）时删除已存 Key。
func handleAdminPutAI(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var body struct {
			Project string               `json:"project"`
			APIKey  string               `json:"apiKey"`
			AI      *settings.AIOverride `json:"ai"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			adminErr(w, http.StatusBadRequest, "请求体非法")
			return
		}
		project, ok := resolveProject(w, r, body.Project, false)
		if !ok {
			return
		}
		scope, auditProject, ok := resolveScope(w, r, project)
		if !ok {
			return
		}
		if body.AI == nil {
			adminErr(w, http.StatusBadRequest, "请求体非法：缺少 ai 对象")
			return
		}
		// 校验错误回 400 并带字段说明；SaveAIOverride 内部还会再校验一次。
		if err := body.AI.Validate(); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		now := time.Now()
		if err := settings.SaveAIOverride(st, scope, *body.AI, adminUsername(r), now.UnixMilli()); err != nil {
			adminErr(w, http.StatusInternalServerError, "保存失败")
			return
		}
		// 内联 Key 处理（表单一键保存语义）："CLEAR"=清除，非空=加密录入，空=不动。
		switch key := strings.TrimSpace(body.APIKey); {
		case key == "CLEAR":
			if err := st.DeleteSetting(scope, "ai_key"); err != nil {
				adminErr(w, http.StatusInternalServerError, "清除 Key 失败")
				return
			}
			svc.Audit(adminOf(r), auditProject, "settings.ai_key.clear", scope, `{"api_key_set":false}`, clientIP(r), now)
		case key != "":
			enc, err := svc.EncryptKey(key)
			if errors.Is(err, auth.ErrMasterKeyMissing) {
				adminErr(w, http.StatusBadRequest, err.Error())
				return
			}
			if err != nil {
				adminErr(w, http.StatusInternalServerError, "加密失败")
				return
			}
			if err := st.PutSetting(scope, "ai_key", enc, adminUsername(r), now.UnixMilli()); err != nil {
				adminErr(w, http.StatusInternalServerError, "保存失败")
				return
			}
			svc.Audit(adminOf(r), auditProject, "settings.ai_key", scope, `{"api_key_set":true}`, clientIP(r), now)
		}
		svc.Audit(adminOf(r), auditProject, "settings.ai", scope, auditAIFields(*body.AI), clientIP(r), now)
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

// auditAIFields 生成 settings.ai 的审计摘要：只记本次设置了哪些字段（JSON 键名）。
// base_url 等值可能夹带凭据，一律不记。
func auditAIFields(ov settings.AIOverride) string {
	fields := make([]string, 0, 11)
	for _, f := range []struct {
		key string
		set bool
	}{
		{"enabled", ov.Enabled != nil}, {"base_url", ov.BaseURL != nil},
		{"api_format", ov.APIFormat != nil}, {"model", ov.Model != nil},
		{"timeout_ms", ov.TimeoutMs != nil}, {"max_tokens", ov.MaxTokens != nil},
		{"temperature", ov.Temperature != nil}, {"trigger", ov.Trigger != nil},
		{"token_limit_day", ov.TokenLimitDay != nil},
		{"token_limit_week", ov.TokenLimitWeek != nil},
		{"token_limit_month", ov.TokenLimitMonth != nil},
	} {
		if f.set {
			fields = append(fields, f.key)
		}
	}
	b, _ := json.Marshal(map[string][]string{"fields": fields})
	return string(b)
}

// handleAdminPutAIKey 录入模型 Key：用主密钥加密后存入项目（或全局）scope。
// 未配置主密钥时拒绝（400）；明文只经过内存，不进日志、审计与响应。
func handleAdminPutAIKey(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var body struct {
			Project string `json:"project"`
			APIKey  string `json:"apiKey"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			adminErr(w, http.StatusBadRequest, "请求体非法")
			return
		}
		project, ok := resolveProject(w, r, body.Project, false)
		if !ok {
			return
		}
		scope, auditProject, ok := resolveScope(w, r, project)
		if !ok {
			return
		}
		key := strings.TrimSpace(body.APIKey)
		if key == "" {
			adminErr(w, http.StatusBadRequest, "apiKey 不能为空")
			return
		}
		enc, err := svc.EncryptKey(key)
		if errors.Is(err, auth.ErrMasterKeyMissing) {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "加密失败")
			return
		}
		now := time.Now()
		if err := st.PutSetting(scope, "ai_key", enc, adminUsername(r), now.UnixMilli()); err != nil {
			adminErr(w, http.StatusInternalServerError, "保存失败")
			return
		}
		svc.Audit(adminOf(r), auditProject, "settings.ai_key", scope, `{"api_key_set":true}`, clientIP(r), now)
		adminJSON(w, http.StatusOK, map[string]any{"ok": true, "apiKeySet": true})
	}
}

// handleAdminDeleteAIKey 清除项目（或全局）的模型 Key；未录入时也返回 200。
func handleAdminDeleteAIKey(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveProject(w, r, r.URL.Query().Get("project"), false)
		if !ok {
			return
		}
		scope, auditProject, ok := resolveScope(w, r, project)
		if !ok {
			return
		}
		if err := st.DeleteSetting(scope, "ai_key"); err != nil {
			adminErr(w, http.StatusInternalServerError, "删除失败")
			return
		}
		svc.Audit(adminOf(r), auditProject, "settings.ai_key.clear", scope, `{"api_key_set":false}`, clientIP(r), time.Now())
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

// handleAdminTestAI 测试 AI 配置可用性（保存前后都可调）：用「表单当前值」覆盖
// 在有效配置上（空字段保留有效值），Key 用请求里的明文（未录 Key 前即可测试）
// 或已存密钥解密，向端点发一次最小补全。HTTP 200 恒定，ok=false 时 error 是
// 可读的失败原因（与详情页透传同源）；密钥只经内存，不进日志/审计/响应。
func handleAdminTestAI(st *store.Store, svc *auth.Service, def config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var body struct {
			Project   string `json:"project"`
			BaseURL   string `json:"baseUrl"`
			APIFormat string `json:"apiFormat"`
			Model     string `json:"model"`
			APIKey    string `json:"apiKey"`
			MaxTokens int    `json:"maxTokens"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			adminErr(w, http.StatusBadRequest, "请求体非法")
			return
		}
		project, ok := resolveProject(w, r, body.Project, false)
		if !ok {
			return
		}
		var a settings.AI
		var err error
		if project == "" { // 全局 scope：YAML 默认 + 全局覆盖合成
			a, err = settings.EffectiveAIGlobal(st, def.AI, svc.DecryptKey)
		} else {
			a, err = settings.EffectiveAI(st, project, def.AI, svc.DecryptKey)
		}
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "读取 AI 配置失败")
			return
		}
		if s := strings.TrimSpace(body.BaseURL); s != "" {
			a.BaseURL = s
		}
		if s := strings.TrimSpace(body.APIFormat); s != "" {
			a.APIFormat = ai.NormalizeFormat(s)
		}
		if s := strings.TrimSpace(body.Model); s != "" {
			a.Model = s
		}
		if body.MaxTokens > 0 {
			a.MaxTokens = body.MaxTokens
		}
		if k := strings.TrimSpace(body.APIKey); k != "" {
			a.APIKey = k
		}
		if strings.TrimSpace(body.BaseURL) == "" && strings.TrimSpace(a.BaseURL) == "" ||
			strings.TrimSpace(body.Model) == "" && strings.TrimSpace(a.Model) == "" {
			adminErr(w, http.StatusBadRequest, "接口地址与模型不能为空，请先填写 AI 配置")
			return
		}
		// 测试请求限时：不超过 30s（有效配置可能配到 300s，管理接口不等那么久）。
		timeoutMs := a.TimeoutMs
		if timeoutMs <= 0 || timeoutMs > 30000 {
			timeoutMs = 30000
		}
		cfg, key := a.ClientConfig()
		cfg.Enabled, cfg.TimeoutMs = &timeoutOn, timeoutMs
		cl := ai.NewClientWithKey(cfg, key)
		ctx, cancel := context.WithTimeout(r.Context(), time.Duration(timeoutMs)*time.Millisecond)
		defer cancel()
		start := time.Now()
		res, err := cl.Complete(ctx, "你是连通性测试助手。", "这是一次配置可用性测试，请只回复两个字母：OK")
		latency := time.Since(start).Milliseconds()
		auditSummary := `{"ok":false}`
		resp := map[string]any{"ok": false, "latencyMs": latency}
		if err != nil {
			resp["error"] = err.Error()
		} else {
			auditSummary = `{"ok":true}`
			resp["ok"] = true
			resp["model"] = cfg.Model
			resp["sample"] = truncateRunes(res.Content, 80)
			resp["usage"] = res.Usage
		}
		svc.Audit(adminOf(r), project, "settings.ai_test", scopeOf(project), auditSummary, clientIP(r), time.Now())
		adminJSON(w, http.StatusOK, resp)
	}
}

// timeoutOn 是测试客户端的 Enabled 占位（客户端不检查 Enabled，仅为指针非 nil）。
var timeoutOn = true

// scopeOf 是审计 target 用的 scope 标注：全局或 project:<名>（与设置写入一致）。
func scopeOf(project string) string {
	if project == "" {
		return settings.ScopeGlobal()
	}
	return settings.ScopeProject(project)
}

// truncateRunes 按字符截断（中文回复不切半个 rune）。
func truncateRunes(s string, n int) string {
	s = strings.TrimSpace(s)
	rs := []rune(s)
	if len(rs) <= n {
		return s
	}
	return string(rs[:n]) + "…"
}
