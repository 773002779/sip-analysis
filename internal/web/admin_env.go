package web

import (
	"encoding/json"
	"net/http"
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
