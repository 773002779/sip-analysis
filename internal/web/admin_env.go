package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"siptrace/internal/auth"
	"siptrace/internal/config"
	"siptrace/internal/store"
	"siptrace/internal/topology"
)

// decodeAdminBody 读取管理接口的请求体（上限 1MB）；不是合法 JSON 时回 400。
func decodeAdminBody(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		adminErr(w, http.StatusBadRequest, "请求体非法")
		return false
	}
	return true
}

// auditDetail 把变更摘要编码成 JSON（审计 detail 字段）；调用方保证其中不含
// 密码、密钥明文等敏感值。
func auditDetail(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// envScope 解析路径里的 项目/环境 并做租户收口（项目管理员只能是自己项目，
// 其它项目 → 404；超级管理员按路径里的项目名操作）。
func envScope(w http.ResponseWriter, r *http.Request) (project, env string, ok bool) {
	env = r.PathValue("env")
	if err := config.ValidateTenantName("env", env); err != nil {
		adminErr(w, http.StatusBadRequest, err.Error())
		return "", "", false
	}
	project, ok = resolveProject(w, r, r.PathValue("project"), true)
	return project, env, ok
}

// handleAdminGetEnvComponents 读取环境的组件清单。未配置覆盖时 inherited=true、
// components 为空数组，并附 server.yaml 的全局清单 globalComponents（页面
// 「从全局默认复制」用）。
func handleAdminGetEnvComponents(st *store.Store, global []config.Component) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, env, ok := envScope(w, r)
		if !ok {
			return
		}
		ec, ok, err := st.GetEnvConfig(project, env)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "读取失败")
			return
		}
		if global == nil {
			global = []config.Component{}
		}
		if !ok {
			ec = store.EnvConfig{Components: []config.Component{}}
		}
		adminJSON(w, http.StatusOK, map[string]any{"project": project, "env": env,
			"components": ec.Components, "inherited": !ok, "updatedAt": ec.UpdatedAt,
			"updatedBy": ec.UpdatedBy, "globalComponents": global})
	}
}

// handleAdminPutEnvComponents 整份覆盖某环境的组件清单；保存后失效清单缓存，
// 后续收尾/详情立即使用新清单。
func handleAdminPutEnvComponents(st *store.Store, svc *auth.Service, inv *topology.InventoryProvider) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, env, ok := envScope(w, r)
		if !ok {
			return
		}
		var body struct {
			Components []config.Component `json:"components"`
		}
		if !decodeAdminBody(w, r, &body) {
			return
		}
		// 空清单会让该环境的拓扑/规则全部失去组件归属；恢复继承全局用 DELETE。
		if len(body.Components) == 0 {
			adminErr(w, http.StatusBadRequest, "组件清单不能为空；要恢复继承全局清单请使用删除")
			return
		}
		if err := config.ValidateComponents(body.Components); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		now := time.Now()
		if err := st.PutEnvConfig(project, env, body.Components, adminUsername(r), now.UnixMilli()); err != nil {
			adminErr(w, http.StatusInternalServerError, "保存失败")
			return
		}
		if inv != nil {
			inv.Invalidate(project, env)
		}
		svc.Audit(adminOf(r), project, "env.components.save", project+"/"+env,
			auditDetail(map[string]int{"components": len(body.Components)}), clientIP(r), now)
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

// handleAdminDeleteEnvComponents 删除环境的清单覆盖（恢复继承全局）；未配置
// 过时也返回 200。
func handleAdminDeleteEnvComponents(st *store.Store, svc *auth.Service, inv *topology.InventoryProvider) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, env, ok := envScope(w, r)
		if !ok {
			return
		}
		if err := st.DeleteEnvConfig(project, env); err != nil {
			adminErr(w, http.StatusInternalServerError, "删除失败")
			return
		}
		if inv != nil {
			inv.Invalidate(project, env)
		}
		svc.Audit(adminOf(r), project, "env.components.clear", project+"/"+env, "{}", clientIP(r), time.Now())
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

// AgentView 是采集点列表的管理视图（M9）：含采集来源与在线状态。
type AgentView struct {
	AgentID  string `json:"agentId"`
	Host     string `json:"host"`
	Source   string `json:"source"` // agent | hep
	LastSeen int64  `json:"lastSeen"`
	Online   bool   `json:"online"` // 2 分钟内上报视为在线（与概览同口径）
}

// handleAdminGetEnvAgents 列出某 (project, env) 的采集点（agent 表），带来源
// 徽章数据（agent/HEP）与在线状态。组件自动登记的配套视图：环境里有哪些
// 观测点、各自怎么上报。
func handleAdminGetEnvAgents(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, env, ok := envScope(w, r)
		if !ok {
			return
		}
		agents, err := st.ListAgentsByTenant(project, env)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "读取采集点失败")
			return
		}
		now := time.Now().UnixMilli()
		out := make([]AgentView, 0, len(agents))
		for _, a := range agents {
			src := a.Source
			if src == "" {
				src = store.AgentSrcGRPC // M9 之前的旧行
			}
			out = append(out, AgentView{AgentID: a.AgentID, Host: a.Host, Source: src,
				LastSeen: a.LastSeen, Online: now-a.LastSeen < 2*60*1000})
		}
		adminJSON(w, http.StatusOK, map[string]any{"project": project, "env": env, "agents": out})
	}
}

// handleAdminListCandidates 列出某 (project, env) 的候选组件（自动登记的
// 未登记 IP）。status 过滤可选（默认 pending）。
func handleAdminListCandidates(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, env, ok := envScope(w, r)
		if !ok {
			return
		}
		status := r.URL.Query().Get("status")
		if status == "" {
			status = store.CandidatePending
		}
		cs, err := st.ListComponentCandidates(project, env, status)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "读取候选组件失败")
			return
		}
		if cs == nil {
			cs = []store.ComponentCandidate{}
		}
		adminJSON(w, http.StatusOK, map[string]any{"project": project, "env": env, "candidates": cs})
	}
}

// handleAdminConfirmCandidate 确认候选组件：填名称+角色后并入该 (project, env)
// 的组件清单（无覆盖时以全局清单为底复制一份覆盖），删候选行并失效清单缓存。
// 后续收尾/详情/拓扑立即把该 IP 识别为正式组件（不再 unknown）。
func handleAdminConfirmCandidate(st *store.Store, svc *auth.Service, inv *topology.InventoryProvider, global []config.Component) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, env, ok := envScope(w, r)
		if !ok {
			return
		}
		var body struct {
			IP   string `json:"ip"`
			Name string `json:"name"`
			Role string `json:"role"`
		}
		if !decodeAdminBody(w, r, &body) {
			return
		}
		ip := strings.TrimSpace(body.IP)
		name := strings.TrimSpace(body.Name)
		if ip == "" || name == "" {
			adminErr(w, http.StatusBadRequest, "ip 与 name 不能为空")
			return
		}
		// 组装该环境的新组件清单：现有覆盖为底，否则全局清单为底；再追加新组件。
		base, inherited := global, true
		if ec, ok, err := st.GetEnvConfig(project, env); err != nil {
			adminErr(w, http.StatusInternalServerError, "读取组件清单失败")
			return
		} else if ok {
			base, inherited = ec.Components, false
		}
		if base == nil {
			base = []config.Component{}
		}
		for _, c := range base {
			if c.Name == name {
				adminErr(w, http.StatusConflict, "组件名 "+name+" 已存在")
				return
			}
			for _, e := range c.IPs {
				if e == ip {
					adminErr(w, http.StatusConflict, "IP "+ip+" 已属于组件 "+c.Name)
					return
				}
			}
		}
		comp := config.Component{Name: name, Role: body.Role, IPs: []string{ip}}
		comps := append(append([]config.Component{}, base...), comp)
		if err := config.ValidateComponents(comps); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		now := time.Now()
		if err := st.PutEnvConfig(project, env, comps, adminUsername(r), now.UnixMilli()); err != nil {
			adminErr(w, http.StatusInternalServerError, "保存组件清单失败")
			return
		}
		if _, err := st.ConfirmComponentCandidate(project, env, ip); err != nil {
			// 清单已更新，删候选失败只记日志：下次确认同 IP 会因不在候选表而 404，
			// 不影响正确性。
			adminErr(w, http.StatusInternalServerError, "清理候选失败")
			return
		}
		if inv != nil {
			inv.Invalidate(project, env)
		}
		svc.Audit(adminOf(r), project, "env.candidate.confirm", project+"/"+env,
			auditDetail(map[string]any{"ip": ip, "name": name, "role": body.Role, "inherited": inherited}), clientIP(r), now)
		adminJSON(w, http.StatusOK, map[string]any{"ok": true, "inherited": inherited})
	}
}

// handleAdminIgnoreCandidate 忽略候选组件：不再出现在候选列表，上报也不复活。
func handleAdminIgnoreCandidate(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, env, ok := envScope(w, r)
		if !ok {
			return
		}
		ip := strings.TrimSpace(r.URL.Query().Get("ip"))
		if ip == "" {
			adminErr(w, http.StatusBadRequest, "缺少 ip 参数")
			return
		}
		ok, err := st.IgnoreComponentCandidate(project, env, ip)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "忽略失败")
			return
		}
		if !ok {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		svc.Audit(adminOf(r), project, "env.candidate.ignore", project+"/"+env,
			auditDetail(map[string]string{"ip": ip}), clientIP(r), time.Now())
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}
