package web

import (
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"siptrace/internal/auth"
	"siptrace/internal/buildinfo"
	"siptrace/internal/config"
	"siptrace/internal/settings"
	"siptrace/internal/store"
)

type envCard struct {
	Env          string `json:"env"`
	AgentsOnline int    `json:"agentsOnline"`
	Calls24h     int    `json:"calls24h"`
	Problems24h  int    `json:"problems24h"`
}

// handleAdminOverview 概览：每个项目的环境卡片（agent 在线数、24h 通话/问题数）、
// 有效保留天数、AI 状态与系统版本。项目管理员只见自己项目；已登记但没有
// agent 上报过的项目也列出（环境卡片为空数组）。
func handleAdminOverview(st *store.Store, svc *auth.Service, def config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, ok := adminFrom(r)
		if !ok {
			adminErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		projects, err := st.ListProjects()
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "查询项目失败")
			return
		}
		envs, err := st.ListAllProjectEnvs()
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "查询项目环境失败")
			return
		}
		// 环境登记（M12）：登记过但尚无采集点上报的环境也要出现在概览卡片里
		//（空卡片），否则管理员建完环境看不到，无法确认「先建后报」生效。
		registered, err := st.ListEnvs("")
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "查询环境登记失败")
			return
		}
		seenEnvs := map[string]bool{}
		for _, e := range envs {
			seenEnvs[e.Project+"/"+e.Env] = true
		}
		for _, reg := range registered {
			if !seenEnvs[reg.Project+"/"+reg.Env] {
				envs = append(envs, store.ProjectEnv{Project: reg.Project, Env: reg.Env})
			}
		}
		byProject := map[string][]envCard{}
		for _, e := range envs {
			byProject[e.Project] = append(byProject[e.Project], envCard{
				Env: e.Env, AgentsOnline: e.AgentsOnline, Calls24h: e.Calls24h, Problems24h: e.Problems24h,
			})
		}
		out := make([]map[string]any, 0, len(projects))
		for _, p := range projects {
			if a.Role != "super" && p.Name != a.Project {
				continue
			}
			out = append(out, projectCard(st, svc, def, p, byProject[p.Name]))
		}
		adminJSON(w, http.StatusOK, map[string]any{
			"version": buildinfo.Version, "serverTime": time.Now().UnixMilli(), "projects": out,
		})
	}
}

// projectCard 汇总一个项目的概览信息。保留天数/AI 配置读失败时回落 YAML 默认值
// 并记日志（概览是只读页面，不因单个项目的坏数据整体 500）。
func projectCard(st *store.Store, svc *auth.Service, def config.ServerConfig, p store.ProjectRow, envs []envCard) map[string]any {
	if envs == nil {
		envs = []envCard{}
	}
	days, err := settings.EffectiveRetention(st, p.Name, def.RetentionDays)
	if err != nil {
		log.Printf("概览：读取项目 %s 保留天数失败，按默认值显示: %v", p.Name, err)
		days = def.RetentionDays
	}
	ai, err := settings.EffectiveAI(st, p.Name, def.AI, svc.DecryptKey)
	if err != nil {
		log.Printf("概览：读取项目 %s AI 配置失败，按默认值显示: %v", p.Name, err)
		ai, _ = settings.EffectiveAI(st, "", def.AI, func(string) (string, error) { return "", nil })
	}
	keySet, err := settings.APIKeySet(st, p.Name)
	if err != nil {
		log.Printf("概览：读取项目 %s 密钥状态失败: %v", p.Name, err)
	}
	usage, uerr := st.SumProjectAIUsage(p.Name, time.Now())
	if uerr != nil {
		log.Printf("概览：读取项目 %s Token 用量失败: %v", p.Name, uerr)
	}
	exceeded := false
	exceededPeriod := ""
	if ai.TokenLimitDay > 0 && usage.Day.TotalTokens >= ai.TokenLimitDay {
		exceeded, exceededPeriod = true, "day"
	} else if ai.TokenLimitWeek > 0 && usage.Week.TotalTokens >= ai.TokenLimitWeek {
		exceeded, exceededPeriod = true, "week"
	} else if ai.TokenLimitMonth > 0 && usage.Month.TotalTokens >= ai.TokenLimitMonth {
		exceeded, exceededPeriod = true, "month"
	}
	return map[string]any{
		"name": p.Name, "displayName": p.DisplayName, "enabled": p.Enabled, "createdAt": p.CreatedAt,
		"envs": envs, "retentionDays": days, "apiKeySet": keySet,
		"tokenUsage": usage, "tokenLimitExceeded": exceeded, "tokenLimitPeriod": exceededPeriod,
		"ai": map[string]any{"enabled": ai.Enabled, "baseUrl": ai.BaseURL, "model": ai.Model,
			"timeoutMs": ai.TimeoutMs, "maxTokens": ai.MaxTokens, "temperature": ai.Temperature,
			"trigger": ai.Trigger, "tokenLimitDay": ai.TokenLimitDay, "tokenLimitWeek": ai.TokenLimitWeek,
			"tokenLimitMonth": ai.TokenLimitMonth, "source": ai.Source},
	}
}

// handleAdminCreateProject 登记一个新项目（仅超级管理员）：之后才能给它建管理员、
// 配参数。agent 首次上报时也会自动登记，这里只是让管理员能提前建好。
func handleAdminCreateProject(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireSuper(w, r); !ok {
			return
		}
		var body struct {
			Name        string `json:"name"`
			DisplayName string `json:"displayName"`
		}
		if !decodeAdminBody(w, r, &body) {
			return
		}
		name := strings.TrimSpace(body.Name)
		if err := config.ValidateProjectName(name); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		display, err := projectDisplayName(name, body.DisplayName)
		if err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if _, ok, err := st.GetProject(name); err != nil {
			adminErr(w, http.StatusInternalServerError, "查询项目失败")
			return
		} else if ok {
			adminErr(w, http.StatusConflict, "项目已存在")
			return
		}
		if err := st.EnsureProject(name, time.Now().UnixMilli()); err != nil {
			adminErr(w, http.StatusInternalServerError, "保存失败")
			return
		}
		if err := st.SetProjectMeta(name, display, true); err != nil {
			adminErr(w, http.StatusInternalServerError, "保存失败")
			return
		}
		svc.Audit(adminOf(r), name, "project.create", name,
			auditDetail(map[string]string{"displayName": display}), clientIP(r), time.Now())
		adminJSON(w, http.StatusCreated, map[string]any{"name": name, "displayName": display})
	}
}

// handleAdminUpdateProject 修改项目的显示名与启停状态（仅超级管理员）。停用的
// 项目不再出现在公开筛选下拉里，数据保留到按保留策略清理。
func handleAdminUpdateProject(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireSuper(w, r); !ok {
			return
		}
		name := strings.TrimSpace(r.PathValue("name"))
		if err := config.ValidateProjectName(name); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		var body struct {
			DisplayName *string `json:"displayName"`
			Enabled     *bool   `json:"enabled"`
		}
		if !decodeAdminBody(w, r, &body) {
			return
		}
		cur, ok, err := st.GetProject(name)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "查询项目失败")
			return
		}
		if !ok {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		display := cur.DisplayName
		if body.DisplayName != nil {
			if display, err = projectDisplayName(name, *body.DisplayName); err != nil {
				adminErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		enabled := cur.Enabled
		if body.Enabled != nil {
			enabled = *body.Enabled
		}
		if err := st.SetProjectMeta(name, display, enabled); err != nil {
			adminErr(w, http.StatusInternalServerError, "保存失败")
			return
		}
		svc.Audit(adminOf(r), name, "project.update", name,
			auditDetail(map[string]any{"displayName": display, "enabled": enabled}), clientIP(r), time.Now())
		adminJSON(w, http.StatusOK, map[string]any{"name": name, "displayName": display, "enabled": enabled})
	}
}

// projectDisplayName 规范化显示名：去空白，空则回落为项目名，最长 64 个字符。
func projectDisplayName(name, display string) (string, error) {
	display = strings.TrimSpace(display)
	if display == "" {
		return name, nil
	}
	if len([]rune(display)) > 64 {
		return "", errors.New("显示名不能超过 64 个字符")
	}
	return display, nil
}
