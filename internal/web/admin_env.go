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

// componentAgentRef 描述某组件当前由哪个采集 Agent 负责采集（组件清单反向关系展示用）。
type componentAgentRef struct {
	AgentID  string `json:"agentId"`
	Source   string `json:"source"` // agent | hep | webrtc
	Online   bool   `json:"online"`
	SIPPorts []int  `json:"sipPorts,omitempty"`
	Explicit bool   `json:"explicit"` // true=显式绑定在 agent_components 或 component.agentId
}

// handleAdminGetEnvComponents 读取环境的组件清单及每个组件关联的采集 Agent 关系（M11）。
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
		effective := ec.Components
		if !ok {
			effective = global
		}
		bindings := buildComponentAgentRefs(st, project, env, effective, time.Now().UnixMilli())
		adminJSON(w, http.StatusOK, map[string]any{
			"project":           project,
			"env":               env,
			"components":        ec.Components,
			"effective":         effective,
			"componentBindings": bindings,
			"inherited":         !ok,
			"updatedAt":         ec.UpdatedAt,
			"updatedBy":         ec.UpdatedBy,
			"globalComponents":  global,
		})
	}
}

// handleAdminPutEnvComponents 整份覆盖某环境的组件清单；保存后同步 agent_components 并失效清单缓存。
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
		if err := st.SyncAgentComponentsFromInventory(project, env, body.Components, now.UnixMilli()); err != nil {
			adminErr(w, http.StatusInternalServerError, "同步组件采集绑定失败")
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

// handleAdminDeleteEnvComponents 删除环境的清单覆盖（恢复继承全局）；未配置过也返回 200。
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

// AgentView 是采集点列表的管理视图（M9/M10/M11/M12）：含租户、采集来源、在线状态、心跳运行态、
// 已绑定的采集组件列表（assignedComponents）、自动识别待确认组件（detected）与停采标记。
type AgentView struct {
	Project            string                         `json:"project"`
	Env                string                         `json:"env"`
	AgentID            string                         `json:"agentId"`
	Host               string                         `json:"host"`
	Source             string                         `json:"source"` // agent | hep | webrtc
	CaptureIP          string                         `json:"captureIp,omitempty"` // 采集端 IP：部署 Agent 的主机/容器出口 IP
	Iface              string                         `json:"iface,omitempty"`
	BPF                string                         `json:"bpf,omitempty"`
	Status             string                         `json:"status,omitempty"` // capturing | error
	StatusDetail       string                         `json:"statusDetail,omitempty"`
	LocalIPs           []string                       `json:"localIps,omitempty"`
	Detected           []store.AgentDetectedComponent `json:"detected,omitempty"`
	AssignedComponents []store.AgentComponentBinding  `json:"assignedComponents,omitempty"`
	StartedAt          int64                          `json:"startedAt,omitempty"`
	Version            string                         `json:"version,omitempty"`
	Overridden         bool                           `json:"overridden,omitempty"`
	CaptureDisabled    bool                           `json:"captureDisabled,omitempty"` // M12：控制台停止采集
	LastSeen           int64                          `json:"lastSeen"`
	Online             bool                           `json:"online"` // 2 分钟内上报视为在线
}

// toAgentView 把 store.AgentRow 转成管理台视图（带控制台覆盖标记与绑定组件清单）。
func toAgentView(st *store.Store, a store.AgentRow, now int64, envBindings []store.AgentComponentBinding, effectiveComps []config.Component) AgentView {
	src := a.Source
	if src == "" {
		src = store.AgentSrcGRPC
	}
	var ips []string
	if a.LocalIPs != "" && a.LocalIPs != "[]" {
		_ = json.Unmarshal([]byte(a.LocalIPs), &ips)
	}
	var det []store.AgentDetectedComponent
	if a.DetectedJSON != "" && a.DetectedJSON != "[]" {
		_ = json.Unmarshal([]byte(a.DetectedJSON), &det)
	}
	_, _, overridden, _ := st.GetAgentOverride(a.AgentID)

	// 聚合该 Agent 负责采集的组件列表：agent_components 显式绑定 ∪ 清单中显式声明 agentId/同名组件。
	seen := map[string]bool{}
	var assigned []store.AgentComponentBinding
	for _, b := range envBindings {
		if b.AgentID == a.AgentID && !seen[b.ComponentName] {
			seen[b.ComponentName] = true
			assigned = append(assigned, b)
		}
	}
	for _, c := range effectiveComps {
		if (c.AgentID == a.AgentID || c.Name == a.AgentID) && !seen[c.Name] {
			seen[c.Name] = true
			assigned = append(assigned, store.AgentComponentBinding{
				Project:       a.Project,
				Env:           a.Env,
				AgentID:       a.AgentID,
				ComponentName: c.Name,
				Role:          c.Role,
				IPs:           c.IPs,
				SIPPorts:      c.SIPPorts,
				Source:        "inventory",
			})
		}
	}

	return AgentView{
		Project:            a.Project,
		Env:                a.Env,
		AgentID:            a.AgentID,
		Host:               a.Host,
		Source:             src,
		CaptureIP:          a.CaptureIP,
		Iface:              a.Iface,
		BPF:                a.BPF,
		Status:             a.Status,
		StatusDetail:       a.StatusDetail,
		LocalIPs:           ips,
		Detected:           det,
		AssignedComponents: assigned,
		StartedAt:          a.StartedAt,
		Version:            a.Version,
		Overridden:         overridden,
		CaptureDisabled:    a.CaptureDisabled,
		LastSeen:           a.LastSeen,
		Online:             now-a.LastSeen < 2*60*1000,
	}
}

// handleAdminGetEnvAgents 列出某 (project, env) 的采集点及其绑定采集的组件关系。
func handleAdminGetEnvAgents(st *store.Store, global []config.Component) http.HandlerFunc {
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
		effective := effectiveEnvComponents(st, project, env, global)
		envBindings, _ := st.ListEnvAgentComponents(project, env)
		now := time.Now().UnixMilli()
		out := make([]AgentView, 0, len(agents))
		for _, a := range agents {
			out = append(out, toAgentView(st, a, now, envBindings, effective))
		}
		adminJSON(w, http.StatusOK, map[string]any{"project": project, "env": env, "agents": out})
	}
}

// handleAdminListAllAgents 列出当前管理员可见范围内的全部采集点（含各自绑定的组件列表）。
func handleAdminListAllAgents(st *store.Store, global []config.Component) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, ok := adminFrom(r)
		if !ok {
			adminErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		var rows []store.AgentRow
		var err error
		if a.Role == "super" {
			rows, err = st.ListAgents()
		} else {
			rows, err = st.ListAgentsByProject(a.Project)
		}
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "读取采集点失败")
			return
		}
		compCache := map[string][]config.Component{}
		bindCache := map[string][]store.AgentComponentBinding{}
		now := time.Now().UnixMilli()
		out := make([]AgentView, 0, len(rows))
		for _, row := range rows {
			tk := row.Project + "/" + row.Env
			eff, ok := compCache[tk]
			if !ok {
				eff = effectiveEnvComponents(st, row.Project, row.Env, global)
				compCache[tk] = eff
				bindCache[tk], _ = st.ListEnvAgentComponents(row.Project, row.Env)
			}
			out = append(out, toAgentView(st, row, now, bindCache[tk], eff))
		}
		adminJSON(w, http.StatusOK, map[string]any{"agents": out})
	}
}

// handleAdminPutAgentComponents 配置某 Agent 在指定环境下负责采集的组件清单及 SIP 端口（M11）：
//  1. 原子更新 agent_components 绑定关系；
//  2. 同步把组件的 agentId / sipPorts 写回组件清单（若原本继承全局则以全局为底生成本环境覆盖），
//     使组件清单与 Agent 采集关系双向一致；
//  3. 失效清单缓存，Agent 下次心跳（15s 内）即通过 HeartbeatAck 热生效新分流规则。
func handleAdminPutAgentComponents(st *store.Store, svc *auth.Service, inv *topology.InventoryProvider, global []config.Component) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, env, ok := envScope(w, r)
		if !ok {
			return
		}
		agentID := strings.TrimSpace(r.PathValue("agent_id"))
		if err := config.ValidateAgentID(agentID); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		var body struct {
			Components []config.Component `json:"components"`
		}
		if !decodeAdminBody(w, r, &body) {
			return
		}
		if err := config.ValidateComponents(body.Components); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		now := time.Now()
		nowMs := now.UnixMilli()

		// 1. 合并该环境组件清单：保留未绑定给此 agent 的既有组件，合并/追加新绑定组件。
		base := effectiveEnvComponents(st, project, env, global)
		byName := make(map[string]config.Component, len(base)+len(body.Components))
		order := make([]string, 0, len(base)+len(body.Components))
		for _, c := range base {
			cp := c
			if cp.AgentID == agentID {
				cp.AgentID = "" // 先解除该 agent 旧绑定，再由新列表重写
			}
			byName[cp.Name] = cp
			order = append(order, cp.Name)
		}
		bindings := make([]store.AgentComponentBinding, 0, len(body.Components))
		for _, c := range body.Components {
			name := strings.TrimSpace(c.Name)
			if name == "" {
				continue
			}
			ex, exists := byName[name]
			if exists {
				if c.Role != "" {
					ex.Role = c.Role
				}
				if len(c.IPs) > 0 {
					ex.IPs = c.IPs
				}
				if len(c.SIPPorts) > 0 {
					ex.SIPPorts = c.SIPPorts
				}
				ex.AgentID = agentID
				byName[name] = ex
			} else {
				c.AgentID = agentID
				byName[name] = c
				order = append(order, name)
			}
			bindings = append(bindings, store.AgentComponentBinding{
				Project:       project,
				Env:           env,
				AgentID:       agentID,
				ComponentName: name,
				Role:          c.Role,
				IPs:           c.IPs,
				SIPPorts:      c.SIPPorts,
				Source:        "console",
				UpdatedAt:     nowMs,
			})
		}
		merged := make([]config.Component, 0, len(order))
		for _, n := range order {
			merged = append(merged, byName[n])
		}
		if len(merged) > 0 {
			if err := config.ValidateComponents(merged); err != nil {
				adminErr(w, http.StatusBadRequest, err.Error())
				return
			}
			if err := st.PutEnvConfig(project, env, merged, adminUsername(r), nowMs); err != nil {
				adminErr(w, http.StatusInternalServerError, "更新组件清单失败")
				return
			}
		}
		if err := st.ReplaceAgentComponents(project, env, agentID, bindings); err != nil {
			adminErr(w, http.StatusInternalServerError, "保存 Agent 采集组件绑定失败")
			return
		}
		if inv != nil {
			inv.Invalidate(project, env)
		}
		svc.Audit(adminOf(r), project, "agent.components.bind", project+"/"+env+"/"+agentID,
			auditDetail(map[string]any{"agentId": agentID, "components": len(bindings)}), clientIP(r), now)
		adminJSON(w, http.StatusOK, map[string]any{"ok": true, "agentId": agentID, "components": len(bindings)})
	}
}

// handleAdminReassignAgent 控制台修改某采集点的归属项目/环境（仅超级管理员）：
// 写入 agent_overrides 并把 agents 记录与 agent_components 绑定迁移至新租户；agent 15s 内热生效。
func handleAdminReassignAgent(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireSuper(w, r); !ok {
			return
		}
		agentID := strings.TrimSpace(r.PathValue("agent_id"))
		if err := config.ValidateAgentID(agentID); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		var body struct {
			Project string `json:"project"`
			Env     string `json:"env"`
		}
		if !decodeAdminBody(w, r, &body) {
			return
		}
		project := strings.TrimSpace(body.Project)
		env := strings.TrimSpace(body.Env)
		if err := config.ValidateProjectName(project); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := config.ValidateTenantName("env", env); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if _, exists, err := st.GetProject(project); err != nil {
			adminErr(w, http.StatusInternalServerError, "查询项目失败")
			return
		} else if !exists {
			adminErr(w, http.StatusBadRequest, "目标项目 "+project+" 不存在，请先在概览页创建该项目")
			return
		}
		now := time.Now()
		oldP, oldE, err := st.ReassignAgent(agentID, project, env, adminUsername(r), now.UnixMilli())
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "修改归属失败")
			return
		}
		svc.Audit(adminOf(r), project, "agent.reassign", agentID,
			auditDetail(map[string]string{"from_project": oldP, "from_env": oldE, "to_project": project, "to_env": env}),
			clientIP(r), now)
		adminJSON(w, http.StatusOK, map[string]any{
			"ok": true, "agentId": agentID,
			"oldProject": oldP, "oldEnv": oldE,
			"project": project, "env": env,
		})
	}
}

// handleAdminListEnvs 列出全部环境登记（超管；project 参数可选过滤）。
func handleAdminListEnvs(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireSuper(w, r); !ok {
			return
		}
		envs, err := st.ListEnvs(strings.TrimSpace(r.URL.Query().Get("project")))
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "读取环境登记失败")
			return
		}
		if envs == nil {
			envs = []store.EnvRow{}
		}
		adminJSON(w, http.StatusOK, map[string]any{"envs": envs})
	}
}

// handleAdminCreateEnv 创建/登记一个环境（仅超管）：项目不存在时同时登记项目。
// 采集侧（gRPC/HEP/WebRTC）此后才允许向该 (project, env) 上报。
func handleAdminCreateEnv(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireSuper(w, r); !ok {
			return
		}
		var body struct {
			Project     string `json:"project"`
			Env         string `json:"env"`
			DisplayName string `json:"displayName"`
		}
		if !decodeAdminBody(w, r, &body) {
			return
		}
		project := strings.TrimSpace(body.Project)
		env := strings.TrimSpace(body.Env)
		if err := config.ValidateProjectName(project); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := config.ValidateTenantName("env", env); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		display := strings.TrimSpace(body.DisplayName)
		if display == "" {
			display = env
		}
		if len([]rune(display)) > 64 {
			adminErr(w, http.StatusBadRequest, "显示名不能超过 64 个字符")
			return
		}
		now := time.Now()
		if err := st.EnsureProjectEnvDisplay(project, env, display, now.UnixMilli()); err != nil {
			adminErr(w, http.StatusInternalServerError, "登记环境失败")
			return
		}
		svc.Audit(adminOf(r), project, "env.create", project+"/"+env,
			auditDetail(map[string]string{"env": env, "displayName": display}), clientIP(r), now)
		adminJSON(w, http.StatusCreated, map[string]any{"ok": true, "project": project, "env": env, "displayName": display})
	}
}

// handleAdminSetEnvEnabled 启停一个已登记环境（仅超管）。
func handleAdminSetEnvEnabled(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireSuper(w, r); !ok {
			return
		}
		var body struct {
			Project string `json:"project"`
			Env     string `json:"env"`
			Enabled *bool  `json:"enabled"`
		}
		if !decodeAdminBody(w, r, &body) {
			return
		}
		project, env := strings.TrimSpace(body.Project), strings.TrimSpace(body.Env)
		if err := config.ValidateProjectName(project); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := config.ValidateTenantName("env", env); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if body.Enabled == nil {
			adminErr(w, http.StatusBadRequest, "缺少 enabled")
			return
		}
		okRow, err := st.SetEnvEnabled(project, env, *body.Enabled)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "操作失败")
			return
		}
		if !okRow {
			adminErr(w, http.StatusNotFound, "环境未登记")
			return
		}
		svc.Audit(adminOf(r), project, "env.enable", project+"/"+env,
			auditDetail(map[string]bool{"enabled": *body.Enabled}), clientIP(r), time.Now())
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

// handleAdminStopCapture / handleAdminResumeCapture 停止/恢复某 Agent 在该环境的
// 数据采集（M12）：写入 agents.capture_disabled 标记，Agent 下个心跳（15s 内）
// 收到 disabled 下发后直接丢弃抓到的信令与媒体包，不上报任何数据。
func handleAdminStopCapture(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return captureSwitch(st, svc, true)
}

func handleAdminResumeCapture(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return captureSwitch(st, svc, false)
}

func captureSwitch(st *store.Store, svc *auth.Service, stop bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, env, ok := envScope(w, r)
		if !ok {
			return
		}
		agentID := strings.TrimSpace(r.PathValue("agent_id"))
		if err := config.ValidateAgentID(agentID); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		changed, err := st.SetAgentCaptureDisabled(project, env, agentID, stop)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "保存失败")
			return
		}
		if !changed {
			adminErr(w, http.StatusNotFound, "该环境下不存在此采集点")
			return
		}
		action := "agent.capture.resume"
		label := "恢复采集"
		if stop {
			action = "agent.capture.stop"
			label = "停止采集"
		}
		svc.Audit(adminOf(r), project, action, project+"/"+env+"/"+agentID, "{}", clientIP(r), time.Now())
		adminJSON(w, http.StatusOK, map[string]any{"ok": true, "agentId": agentID, "captureDisabled": stop, "label": label})
	}
}

func effectiveEnvComponents(st *store.Store, project, env string, global []config.Component) []config.Component {
	if ec, ok, err := st.GetEnvConfig(project, env); err == nil && ok {
		return ec.Components
	}
	return global
}

func buildComponentAgentRefs(st *store.Store, project, env string, comps []config.Component, now int64) map[string][]componentAgentRef {
	out := map[string][]componentAgentRef{}
	agents, _ := st.ListAgentsByTenant(project, env)
	agentMap := map[string]store.AgentRow{}
	for _, a := range agents {
		agentMap[a.AgentID] = a
	}
	bindings, _ := st.ListEnvAgentComponents(project, env)
	byComp := map[string][]store.AgentComponentBinding{}
	for _, b := range bindings {
		byComp[b.ComponentName] = append(byComp[b.ComponentName], b)
	}
	for _, c := range comps {
		seen := map[string]bool{}
		var refs []componentAgentRef
		add := func(ref componentAgentRef) {
			if ref.AgentID == "" || seen[ref.AgentID] {
				return
			}
			seen[ref.AgentID] = true
			refs = append(refs, ref)
		}
		for _, b := range byComp[c.Name] {
			src := store.AgentSrcGRPC
			online := false
			if a, ok := agentMap[b.AgentID]; ok {
				if a.Source != "" {
					src = a.Source
				}
				online = now-a.LastSeen < 2*60*1000
			}
			ports := b.SIPPorts
			if len(ports) == 0 {
				ports = c.SIPPorts
			}
			add(componentAgentRef{AgentID: b.AgentID, Source: src, Online: online, SIPPorts: ports, Explicit: true})
		}
		if c.AgentID != "" {
			src := store.AgentSrcGRPC
			online := false
			if a, ok := agentMap[c.AgentID]; ok {
				if a.Source != "" {
					src = a.Source
				}
				online = now-a.LastSeen < 2*60*1000
			}
			add(componentAgentRef{AgentID: c.AgentID, Source: src, Online: online, SIPPorts: c.SIPPorts, Explicit: true})
		}
		if a, ok := agentMap[c.Name]; ok {
			src := a.Source
			if src == "" {
				src = store.AgentSrcGRPC
			}
			add(componentAgentRef{AgentID: a.AgentID, Source: src, Online: now-a.LastSeen < 2*60*1000, SIPPorts: c.SIPPorts, Explicit: false})
		}
		out[c.Name] = refs
	}
	return out
}
