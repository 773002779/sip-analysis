package web

import (
	"io/fs"
	"net/http"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"siptrace/internal/auth"
	"siptrace/internal/config"
	"siptrace/internal/skill"
	"siptrace/internal/store"
	"siptrace/internal/topology"
	webassets "siptrace/web"
)

// Options 是 Web 层的可选能力：组件清单（拓扑）、AI 手动分析回调。
// Analyze 接收 (callID, symptom)：symptom 是用户报告的故障现象（可为空），
// 症状驱动再诊断时由列表/详情页传入。可变参数保证现有 New(st) 调用不变。
// Inventories 是按 (project, env) 的组件清单提供者（server/standalone 与
// Runtime 共用同一份）；为 nil 时详情拓扑/覆盖度回落 Components 全局清单。
type Options struct {
	Components  []config.Component
	Inventories *topology.InventoryProvider
	AIEnabled   bool
	Analyze     func(callID, symptom string) error // nil = AI 未启用
	Admin       *auth.Service                      // nil = 不注册管理认证路由
	// ServerConfig 是运行时设置的 YAML 默认值（保留天数、AI 配置）。未传入时
	// 管理接口读到的保留天数为 0、AI 为空配置，调用方应传入已加载的配置。
	ServerConfig config.ServerConfig
	// RetentionChanged 在管理台保存保留天数成功后调用，用于立即触发一次按项目
	// 清理；nil = 不回调。
	RetentionChanged func()
	// Skills 非 nil 时注册 /api/admin/skill* 路由（诊断 Skill 管理）。
	Skills *skill.Service
	// AIEnabledFor 按项目判断 AI 是否启用（nil = 回落 AIEnabled）；AnalyzeLimiter
	// 非 nil 时对公开的 analyze 接口按 IP 限流。
	AIEnabledFor   func(project string) bool
	AnalyzeLimiter *AnalyzeLimiter
	// Evidence 非 nil 时注册管理台「证据」路由（M8：枚举/分片下载/单通话导出）。
	Evidence *EvidenceSource
}

// New 构建 HTTP 服务（M2: 叠加 /metrics；M4: 详情拓扑/根因/AI）。
func New(st *store.Store, opts ...Options) http.Handler {
	var o Options
	if len(opts) > 0 {
		o = opts[0]
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/meta/projects", handleMetaProjects(st))
	mux.HandleFunc("GET /api/calls", handleListCalls(st))
	mux.HandleFunc("GET /api/calls/{callID}", handleCallDetail(st, o))
	mux.HandleFunc("POST /api/calls/{callID}/analyze", handleAnalyze(st, o))
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"ok":true}`))
	})
	mux.Handle("GET /metrics", promhttp.Handler())
	if o.Admin != nil {
		mux.HandleFunc("POST /api/admin/login", handleAdminLogin(o.Admin))
		mux.HandleFunc("POST /api/admin/logout", adminAuth(o.Admin, handleAdminLogout(o.Admin)))
		mux.HandleFunc("GET /api/admin/me", adminAuth(o.Admin, handleAdminMe(o.Admin)))
		mux.HandleFunc("POST /api/admin/password", adminAuth(o.Admin, handleAdminPassword(o.Admin)))
		// 账号管理 / 项目列表仅超级管理员（项目管理员 404）；审计项目管理员只能看自己项目。
		mux.HandleFunc("GET /api/admin/admins", adminAuth(o.Admin, handleAdminListAdmins(o.Admin)))
		mux.HandleFunc("POST /api/admin/admins", adminAuth(o.Admin, handleAdminCreateAdmin(o.Admin)))
		mux.HandleFunc("POST /api/admin/admins/{id}/reset-password", adminAuth(o.Admin, handleAdminResetPassword(o.Admin)))
		mux.HandleFunc("POST /api/admin/admins/{id}/disable", adminAuth(o.Admin, handleAdminSetDisabled(o.Admin, true)))
		mux.HandleFunc("POST /api/admin/admins/{id}/enable", adminAuth(o.Admin, handleAdminSetDisabled(o.Admin, false)))
		mux.HandleFunc("DELETE /api/admin/admins/{id}", adminAuth(o.Admin, handleAdminDeleteAdmin(o.Admin)))
		mux.HandleFunc("GET /api/admin/projects", adminAuth(o.Admin, handleAdminProjects(st)))
		mux.HandleFunc("GET /api/admin/audit", adminAuth(o.Admin, handleAdminAudit(st)))
		// 运行时设置：全局（project 为空）仅超级管理员；项目设置为超级管理员或
		// 该项目管理员，越权 404。
		mux.HandleFunc("GET /api/admin/settings", adminAuth(o.Admin, handleAdminGetSettings(st, o.Admin, o.ServerConfig)))
		mux.HandleFunc("PUT /api/admin/settings/retention", adminAuth(o.Admin, handleAdminPutRetention(st, o.Admin, o.RetentionChanged)))
		mux.HandleFunc("PUT /api/admin/settings/ai", adminAuth(o.Admin, handleAdminPutAI(st, o.Admin)))
		mux.HandleFunc("POST /api/admin/settings/ai-test", adminAuth(o.Admin, handleAdminTestAI(st, o.Admin, o.ServerConfig)))
		mux.HandleFunc("PUT /api/admin/settings/ai-key", adminAuth(o.Admin, handleAdminPutAIKey(st, o.Admin)))
		mux.HandleFunc("DELETE /api/admin/settings/ai-key", adminAuth(o.Admin, handleAdminDeleteAIKey(st, o.Admin)))
		// 环境组件清单：项目管理员只能改自己项目的环境（越权 404）；保存/删除后失效清单缓存。
		mux.HandleFunc("GET /api/admin/envs/{project}/{env}/components", adminAuth(o.Admin, handleAdminGetEnvComponents(st, o.ServerConfig.Topology.Components)))
		mux.HandleFunc("PUT /api/admin/envs/{project}/{env}/components", adminAuth(o.Admin, handleAdminPutEnvComponents(st, o.Admin, o.Inventories)))
		mux.HandleFunc("DELETE /api/admin/envs/{project}/{env}/components", adminAuth(o.Admin, handleAdminDeleteEnvComponents(st, o.Admin, o.Inventories)))
		// 组件自动登记（M9）：采集点列表（含 agent/HEP 来源）、候选组件列表/确认/忽略。
		mux.HandleFunc("GET /api/admin/envs/{project}/{env}/agents", adminAuth(o.Admin, handleAdminGetEnvAgents(st)))
		mux.HandleFunc("GET /api/admin/envs/{project}/{env}/candidates", adminAuth(o.Admin, handleAdminListCandidates(st)))
		mux.HandleFunc("POST /api/admin/envs/{project}/{env}/candidates/confirm", adminAuth(o.Admin, handleAdminConfirmCandidate(st, o.Admin, o.Inventories, o.ServerConfig.Topology.Components)))
		mux.HandleFunc("POST /api/admin/envs/{project}/{env}/candidates/ignore", adminAuth(o.Admin, handleAdminIgnoreCandidate(st, o.Admin)))
		// 管理台：概览、项目增改、通话检索与反馈（项目隔离：越权 404）。
		mux.HandleFunc("GET /api/admin/overview", adminAuth(o.Admin, handleAdminOverview(st, o.Admin, o.ServerConfig)))
		mux.HandleFunc("POST /api/admin/projects", adminAuth(o.Admin, handleAdminCreateProject(st, o.Admin)))
		mux.HandleFunc("PUT /api/admin/projects/{name}", adminAuth(o.Admin, handleAdminUpdateProject(st, o.Admin)))
		mux.HandleFunc("GET /api/admin/calls", adminAuth(o.Admin, handleAdminListCalls(st)))
		mux.HandleFunc("POST /api/admin/calls/{callID}/feedback", adminAuth(o.Admin, handleAdminFeedback(st, o.Admin)))
		// 知识库与自定义规则管理（项目隔离：越权 404；全局默认 __global__ 仅超管
		// 可读、只读）。publish：超管把一条条目复制到指定项目（全局两层 M9）。
		mux.HandleFunc("GET /api/admin/kb", adminAuth(o.Admin, handleAdminListKB(st)))
		mux.HandleFunc("POST /api/admin/kb", adminAuth(o.Admin, handleAdminCreateKB(st, o.Admin)))
		mux.HandleFunc("PUT /api/admin/kb/{id}", adminAuth(o.Admin, handleAdminUpdateKB(st, o.Admin)))
		mux.HandleFunc("DELETE /api/admin/kb/{id}", adminAuth(o.Admin, handleAdminDeleteKB(st, o.Admin)))
		mux.HandleFunc("POST /api/admin/kb/{id}/publish", adminAuth(o.Admin, handleAdminPublishKB(st, o.Admin)))
		mux.HandleFunc("GET /api/admin/rules", adminAuth(o.Admin, handleAdminListRules(st)))
		mux.HandleFunc("POST /api/admin/rules", adminAuth(o.Admin, handleAdminCreateRule(st, o.Admin)))
		mux.HandleFunc("PUT /api/admin/rules/{id}", adminAuth(o.Admin, handleAdminUpdateRule(st, o.Admin)))
		mux.HandleFunc("POST /api/admin/rules/{id}/enable", adminAuth(o.Admin, handleAdminSetRuleEnabled(st, o.Admin, true)))
		mux.HandleFunc("POST /api/admin/rules/{id}/disable", adminAuth(o.Admin, handleAdminSetRuleEnabled(st, o.Admin, false)))
		mux.HandleFunc("DELETE /api/admin/rules/{id}", adminAuth(o.Admin, handleAdminDeleteRule(st, o.Admin)))
		mux.HandleFunc("POST /api/admin/rules/{id}/publish", adminAuth(o.Admin, handleAdminPublishRule(st, o.Admin)))
		if o.Skills != nil {
			mux.HandleFunc("GET /api/admin/skill", adminAuth(o.Admin, handleAdminGetSkill(o.Skills, st)))
			mux.HandleFunc("GET /api/admin/skill/versions", adminAuth(o.Admin, handleAdminSkillVersions(o.Skills)))
			mux.HandleFunc("PUT /api/admin/skill", adminAuth(o.Admin, handleAdminSaveSkill(o.Skills, o.Admin)))
			mux.HandleFunc("POST /api/admin/skill/versions/{version}/restore", adminAuth(o.Admin, handleAdminRestoreSkill(o.Skills, o.Admin)))
			mux.HandleFunc("PUT /api/admin/skill/enabled", adminAuth(o.Admin, handleAdminSkillEnabled(o.Skills, o.Admin)))
			mux.HandleFunc("POST /api/admin/skill/builtin", adminAuth(o.Admin, handleAdminSkillBuiltin(o.Skills, o.Admin)))
		}
		// 证据页（M8）：枚举分片 / 下载分片 / 单通话 pcap 导出（admin 会话内）。
		mux.HandleFunc("GET /api/admin/evidence", adminAuth(o.Admin, handleAdminEvidence(o.Evidence, st)))
		mux.HandleFunc("GET /api/admin/evidence/file", adminAuth(o.Admin, handleAdminEvidenceFile(o.Evidence)))
		mux.HandleFunc("GET /api/admin/evidence/call", adminAuth(o.Admin, handleAdminEvidenceCall(o.Evidence, st)))
	}
	sub, _ := fs.Sub(webassets.DistFS, "dist")
	mux.Handle("GET /", http.FileServer(http.FS(sub)))
	return mux
}
