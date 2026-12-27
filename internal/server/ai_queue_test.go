package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"siptrace/internal/ai"
	"siptrace/internal/config"
	"siptrace/internal/settings"
	"siptrace/internal/skill"
	"siptrace/internal/store"
	"siptrace/internal/topology"
)

// aiTestConfig 返回启用 AI 的 server 配置（trigger 可覆盖）。
func aiTestConfig(trigger string, baseURL string) config.ServerConfig {
	cfg := testServerConfig()
	on := true
	cfg.AI = config.AIConfig{Enabled: &on, BaseURL: baseURL, Model: "mock",
		Trigger: trigger, TimeoutMs: 5000, MaxTokens: 64, Temperature: 0}
	return cfg
}

func TestAutoEnqueueTriggerSemantics(t *testing.T) {
	st := openTestStore(t)
	cfg := aiTestConfig("uncovered", "http://127.0.0.1:1/v1")
	rt := NewRuntime(st, cfg)
	q := NewAIQueue(st, cfg)
	rt.SetAIQueue(q)
	st.UpsertCall(store.CallRow{CallID: "c1", HasProblem: true})
	st.UpsertCall(store.CallRow{CallID: "c2", HasProblem: true})

	// 规则未覆盖的问题通话：入队。
	rt.autoEnqueueAI("c1", "default", true, false, "")
	if _, status, err := st.AIJobStatus("c1"); err != nil || status != "queued" {
		t.Fatalf("未覆盖问题通话应入队: status=%q err=%v", status, err)
	}
	// 规则已精准定位（covered=true）：不入队。
	rt.autoEnqueueAI("c2", "default", true, true, "")
	if _, status, _ := st.AIJobStatus("c2"); status != "" {
		t.Fatalf("已覆盖通话不应入队: status=%q", status)
	}
	// 知识库命中：同样计为已覆盖，不入队（用 c1 的空指纹无法命中，构造指纹）。
	st.UpsertCall(store.CallRow{CallID: "c3", HasProblem: true})
	if _, err := st.InsertKB(store.KBEntry{Fingerprint: "R-X@seg", RootCause: "已知根因", CreatedAt: 1}); err != nil {
		t.Fatal(err)
	}
	rt.autoEnqueueAI("c3", "default", true, false, "R-X@seg")
	if _, status, _ := st.AIJobStatus("c3"); status != "" {
		t.Fatalf("知识库命中应跳过 AI: status=%q", status)
	}
	kb, _ := st.KBByFingerprint("default", "R-X@seg")
	if kb[0].HitCount != 1 {
		t.Fatalf("知识库命中计数应为 1: %+v", kb[0])
	}
}

func TestAutoEnqueueManualAndAlways(t *testing.T) {
	for _, tc := range []struct {
		trigger string
		covered bool
		want    string
	}{
		{"manual", false, ""},      // manual：自动触发一律关闭
		{"always", true, "queued"}, // always：规则已定位也送 AI（结论并列展示）
	} {
		st := openTestStore(t)
		cfg := aiTestConfig(tc.trigger, "http://127.0.0.1:1/v1")
		rt := NewRuntime(st, cfg)
		q := NewAIQueue(st, cfg)
		rt.SetAIQueue(q)
		st.UpsertCall(store.CallRow{CallID: "c1", HasProblem: true})
		rt.autoEnqueueAI("c1", "default", true, tc.covered, "")
		if _, status, _ := st.AIJobStatus("c1"); status != tc.want {
			t.Fatalf("trigger=%s covered=%v: status=%q want=%q", tc.trigger, tc.covered, status, tc.want)
		}
	}
}

func TestAutoEnqueueDisabledAI(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig()) // 未启用 AI
	q := NewAIQueue(st, testServerConfig())
	rt.SetAIQueue(q)
	st.UpsertCall(store.CallRow{CallID: "c1", HasProblem: true})
	rt.autoEnqueueAI("c1", "default", true, false, "")
	if _, status, _ := st.AIJobStatus("c1"); status != "" {
		t.Fatalf("未启用 AI 不应入队: %q", status)
	}
}

func mockAIServer(t *testing.T, content string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(`{"choices":[{"message":{"content":` + jsonQuote(content) + `}}],"usage":{"prompt_tokens":300,"completion_tokens":120,"total_tokens":420}}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func jsonQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, c := range s {
		switch c {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteRune(c)
		default:
			b.WriteRune(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

const validAIDiagnosis = `{"root_cause":"mock 推测的根因","segment":"a→b","component":"natsim","confidence":0.55,"problem":true,"chain":["症状","机理"],"evidence":["e1"],"next_steps":["s1"]}`

func TestQueueProcessWritesDiagnosis(t *testing.T) {
	st := openTestStore(t)
	srv := mockAIServer(t, validAIDiagnosis)
	cfg := aiTestConfig("uncovered", srv.URL+"/v1")
	q := NewAIQueue(st, cfg)

	// 通话已有低置信度问题结论（规则未覆盖）+ 两条腿。
	st.UpsertCall(store.CallRow{CallID: "c1", HasProblem: true})
	st.ReplaceFindings("c1", []store.FindingRow{{
		CallID: "c1", RuleID: "R-X", Severity: "重要", Confidence: 0.3,
		Text: "未覆盖现象", Source: "rule", Problem: true, Segment: "a→b",
	}})
	if err := q.Enqueue("c1", ""); err != nil {
		t.Fatal(err)
	}

	q.process(context.Background(), "c1", "")

	c, _, err := st.CallDetail("c1")
	if err != nil {
		t.Fatal(err)
	}
	if c.AIStatus != "done" || !strings.Contains(c.AIJSON, "mock 推测的根因") {
		t.Fatalf("AI 状态/结果异常: status=%q json=%q", c.AIStatus, c.AIJSON)
	}
	if !c.HasProblem {
		t.Fatal("AI 判定为故障时应同步 has_problem")
	}
	_, _, _, _, findings, _ := st.CallFull("c1")
	var aiRow *store.FindingRow
	for i := range findings {
		if findings[i].RuleID == "AI-01" {
			aiRow = &findings[i]
		}
	}
	if aiRow == nil {
		t.Fatalf("应落库 AI 结论: %+v", findings)
	}
	if aiRow.Source != "ai" || !aiRow.Problem || aiRow.Cause != "mock 推测的根因" ||
		aiRow.Segment != "a→b" || aiRow.Hop != "natsim" {
		t.Fatalf("AI 结论行字段异常: %+v", aiRow)
	}
	if _, status, _ := st.AIJobStatus("c1"); status != "done" {
		t.Fatalf("任务应标记 done: %q", status)
	}

	// M10：已诊断通话未提供新现象时拒绝再次诊断；提供新现象后允许再次入队。
	if err := q.Enqueue("c1", ""); !errors.Is(err, ai.ErrAlreadyDiagnosed) {
		t.Fatalf("已诊断通话无新现象应返回 ErrAlreadyDiagnosed，got %v", err)
	}
	if _, status, _ := st.AIJobStatus("c1"); status != "done" {
		t.Fatalf("被拒后任务状态应保持 done: %q", status)
	}
	if err := q.Enqueue("c1", "用户反馈主叫侧杂音明显"); err != nil {
		t.Fatalf("提供新现象后应允许再次诊断: %v", err)
	}
	// 诊断排队中不允许重复提交。
	if err := q.Enqueue("c1", "另一个现象"); !errors.Is(err, ai.ErrInProgress) {
		t.Fatalf("排队中应返回 ErrInProgress，got %v", err)
	}
	// 验证 Token 用量已落库到单通话与流水表。
	info, ok, err := st.GetAIJob("c1")
	if err != nil || !ok || info.PromptTokens != 300 || info.CompletionTokens != 120 || info.TotalTokens != 420 {
		t.Fatalf("Token 用量未回写 ai_jobs: %+v err=%v", info, err)
	}
	usage, err := st.SumProjectAIUsage("default", time.Now())
	if err != nil || usage.Day.TotalTokens != 420 || usage.Day.Calls != 1 {
		t.Fatalf("Token 流水统计异常: %+v err=%v", usage, err)
	}
}

func TestAIQueueTokenLimitsBlockDayWeekMonth(t *testing.T) {
	st := openTestStore(t)
	srv := mockAIServer(t, validAIDiagnosis)
	cfg := aiTestConfig("uncovered", srv.URL+"/v1")
	q := NewAIQueue(st, cfg)

	st.UpsertCall(store.CallRow{CallID: "c-lim", Project: "p1", Env: "default", HasProblem: true})
	// 先写入一笔今日消耗 420 tokens（同时命中日/周/月）。
	if err := st.RecordAIUsage("p1", "c-prev", "mock", 300, 120, 420, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}

	// 1. 日上限 400 → 拦截（420 >= 400）
	dLim := int64(400)
	if err := settings.SaveAIOverride(st, settings.ScopeProject("p1"), settings.AIOverride{TokenLimitDay: &dLim}, "admin", 1); err != nil {
		t.Fatal(err)
	}
	if err := q.Enqueue("c-lim", "单通"); !errors.Is(err, ai.ErrTokenLimitExceeded) {
		t.Fatalf("超日上限应返回 ErrTokenLimitExceeded，got %v", err)
	}
	if q.EnabledFor("p1") {
		t.Fatal("超日上限时 EnabledFor 应为 false")
	}

	// 2. 日上限放开（0=不限），周上限 400 → 仍拦截（本周已用 420 >= 400）
	dZero, wLim := int64(0), int64(400)
	if err := settings.SaveAIOverride(st, settings.ScopeProject("p1"), settings.AIOverride{
		TokenLimitDay: &dZero, TokenLimitWeek: &wLim,
	}, "admin", 2); err != nil {
		t.Fatal(err)
	}
	if err := q.Enqueue("c-lim", "单通"); !errors.Is(err, ai.ErrTokenLimitExceeded) {
		t.Fatalf("超周上限应返回 ErrTokenLimitExceeded，got %v", err)
	}

	// 3. 日/周放开，月上限 400 → 仍拦截
	wZero, mLim := int64(0), int64(400)
	if err := settings.SaveAIOverride(st, settings.ScopeProject("p1"), settings.AIOverride{
		TokenLimitDay: &dZero, TokenLimitWeek: &wZero, TokenLimitMonth: &mLim,
	}, "admin", 3); err != nil {
		t.Fatal(err)
	}
	if err := q.Enqueue("c-lim", "单通"); !errors.Is(err, ai.ErrTokenLimitExceeded) {
		t.Fatalf("超月上限应返回 ErrTokenLimitExceeded，got %v", err)
	}

	// 4. 月上限调高到 1000 → 放行，且 doProcess 前若并发写入超限也能二次拦住
	mHigh := int64(1000)
	if err := settings.SaveAIOverride(st, settings.ScopeProject("p1"), settings.AIOverride{
		TokenLimitDay: &dZero, TokenLimitWeek: &wZero, TokenLimitMonth: &mHigh,
	}, "admin", 4); err != nil {
		t.Fatal(err)
	}
	if err := q.Enqueue("c-lim", "单通"); err != nil {
		t.Fatalf("上限充足时应允许入队: %v", err)
	}
	// 模拟入队后同项目另一通话消耗了 600 tokens（总计 1020 >= 1000），doProcess 应二次拦截且不调用端点。
	_ = st.RecordAIUsage("p1", "c-other", "mock", 400, 200, 600, time.Now().UnixMilli())
	q.process(context.Background(), "c-lim", "单通")
	info, _, _ := st.GetAIJob("c-lim")
	if info.Status != "error" || !strings.Contains(info.Error, "上限") {
		t.Fatalf("doProcess 二次校验超限应标记 error 并带中文原因: %+v", info)
	}
}

func TestQueueProcessErrorMarksError(t *testing.T) {
	st := openTestStore(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	cfg := aiTestConfig("uncovered", srv.URL+"/v1")
	q := NewAIQueue(st, cfg)

	st.UpsertCall(store.CallRow{CallID: "c1", HasProblem: true})
	if err := q.Enqueue("c1", ""); err != nil {
		t.Fatal(err)
	}
	q.process(context.Background(), "c1", "")

	if _, status, _ := st.AIJobStatus("c1"); status != "error" {
		t.Fatalf("失败任务应标记 error: %q", status)
	}
	c, _, _ := st.CallDetail("c1")
	if c.AIStatus != "error" {
		t.Fatalf("通话 AI 状态应为 error: %q", c.AIStatus)
	}
	// 失败后可重新入队重跑（status=queued）。
	if err := q.Enqueue("c1", ""); err != nil {
		t.Fatal(err)
	}
	if _, status, _ := st.AIJobStatus("c1"); status != "queued" {
		t.Fatalf("失败任务应允许重跑: %q", status)
	}
}

// aiCapture 是带记录的假 OpenAI 端点：记下每次请求的 system/user、模型名、
// temperature 与 Authorization，固定返回 content。
type aiCapture struct {
	srv    *httptest.Server
	mu     sync.Mutex
	system []string
	user   []string
	models []string
	temps  []float64
	auth   []string
}

func newCaptureAI(t *testing.T, content string) *aiCapture {
	t.Helper()
	c := &aiCapture{}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Model       string  `json:"model"`
			Temperature float64 `json:"temperature"`
			Messages    []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		c.mu.Lock()
		c.models = append(c.models, req.Model)
		c.temps = append(c.temps, req.Temperature)
		c.auth = append(c.auth, r.Header.Get("Authorization"))
		for _, m := range req.Messages {
			if m.Role == "system" {
				c.system = append(c.system, m.Content)
			} else {
				c.user = append(c.user, m.Content)
			}
		}
		c.mu.Unlock()
		w.Write([]byte(`{"choices":[{"message":{"content":` + jsonQuote(content) + `}}]}`))
	}))
	t.Cleanup(c.srv.Close)
	return c
}

func TestQueuePromptCarriesSkillAndMetadata(t *testing.T) {
	st := openTestStore(t)
	svc := skill.NewService(st)
	svc.Bootstrap(1, "system")
	svc.Save("project:demo", "项目专用手册", "", "admin", 2)
	cap := newCaptureAI(t, validAIDiagnosis)
	q := NewAIQueue(st, aiTestConfig("uncovered", cap.srv.URL+"/v1"))

	st.UpsertCall(store.CallRow{CallID: "c1", Project: "demo", Env: "stage", HasProblem: true})
	q.process(context.Background(), "c1", "")
	if len(cap.system) != 1 || !strings.Contains(cap.system[0], "# 诊断 Skill（scope=project:demo / v1）") ||
		!strings.Contains(cap.system[0], "项目专用手册") {
		t.Fatalf("prompt 应带项目 Skill: %d 段", len(cap.system))
	}
	c, _, _ := st.CallDetail("c1")
	var got map[string]any
	if err := json.Unmarshal([]byte(c.AIJSON), &got); err != nil {
		t.Fatal(err)
	}
	if got["skill_scope"] != "project:demo" || got["skill_version"] != float64(1) || got["model"] != "mock" {
		t.Fatalf("结果应带服务端写入的元数据: %v", got)
	}

	// 全局作用域的通话用全局 Skill（项目版本号独立计数）。
	st.UpsertCall(store.CallRow{CallID: "c2", HasProblem: true})
	q.process(context.Background(), "c2", "")
	if len(cap.system) != 2 || !strings.Contains(cap.system[1], "# 诊断 Skill（scope=global / v1）") {
		t.Fatalf("未覆盖项目应用全局 Skill: %d 段", len(cap.system))
	}
}

func TestQueueUsesProjectAIConfig(t *testing.T) {
	st := openTestStore(t)
	capA := newCaptureAI(t, validAIDiagnosis)
	capB := newCaptureAI(t, validAIDiagnosis)
	q := NewAIQueue(st, aiTestConfig("uncovered", capA.srv.URL+"/v1"), AIOptions{
		DecryptKey: func(enc string) (string, error) {
			if enc == "enc:demo-key" {
				return "plain-demo-key", nil
			}
			return "", errors.New("无法解密")
		},
	})
	put := func(scope string, ov settings.AIOverride) {
		if err := settings.SaveAIOverride(st, scope, ov, "admin", 1); err != nil {
			t.Fatal(err)
		}
	}
	urlB, modelB, temp := capB.srv.URL+"/v1", "model-b", 0.2
	put(settings.ScopeGlobal(), settings.AIOverride{BaseURL: &urlB, Model: &modelB})
	put(settings.ScopeProject("demo"), settings.AIOverride{Temperature: &temp})
	if err := st.PutSetting(settings.ScopeProject("demo"), "ai_key", "enc:demo-key", "admin", 1); err != nil {
		t.Fatal(err)
	}

	st.UpsertCall(store.CallRow{CallID: "c1", Project: "demo", HasProblem: true})
	q.process(context.Background(), "c1", "")
	// 项目 demo：继承全局 base_url/model，叠加项目 temperature 与解密出的 Key。
	if len(capB.system) != 1 || len(capA.system) != 0 || capB.models[0] != "model-b" ||
		capB.temps[0] != 0.2 || capB.auth[0] != "Bearer plain-demo-key" {
		t.Fatalf("项目配置未生效: B=%v/%v/%v A=%d", capB.models, capB.temps, capB.auth, len(capA.system))
	}
	// default 项目：只继承全局 base_url/model（两通都打到 B），无 Key。
	st.UpsertCall(store.CallRow{CallID: "c2", HasProblem: true})
	q.process(context.Background(), "c2", "")
	if len(capB.system) != 2 || capB.auth[1] != "" {
		t.Fatalf("全局配置应生效且无 Key: n=%d auth=%v", len(capB.system), capB.auth)
	}
}

func TestQueueProjectDisabledAndTrigger(t *testing.T) {
	st := openTestStore(t)
	q := NewAIQueue(st, aiTestConfig("always", "http://127.0.0.1:1/v1"))
	off, manual := false, "manual"
	if err := settings.SaveAIOverride(st, settings.ScopeProject("demo"), settings.AIOverride{Enabled: &off}, "admin", 1); err != nil {
		t.Fatal(err)
	}
	if err := settings.SaveAIOverride(st, settings.ScopeProject("p2"), settings.AIOverride{Trigger: &manual}, "admin", 1); err != nil {
		t.Fatal(err)
	}
	st.UpsertCall(store.CallRow{CallID: "c1", Project: "demo", HasProblem: true})
	st.UpsertCall(store.CallRow{CallID: "c2", Project: "p2", HasProblem: true})

	if err := q.Enqueue("c1", ""); !errors.Is(err, ai.ErrDisabled) {
		t.Fatalf("项目关闭 AI 时手动触发应返回 ai.ErrDisabled，got %v", err)
	}
	q.AutoEnqueue("c1", "demo", true, true)
	if _, status, _ := st.AIJobStatus("c1"); status != "" {
		t.Fatalf("项目关闭 AI 不应自动入队: %q", status)
	}
	q.AutoEnqueue("c2", "p2", true, false) // 全局 always，但项目 manual
	if _, status, _ := st.AIJobStatus("c2"); status != "" {
		t.Fatalf("项目 trigger=manual 不应自动入队: %q", status)
	}
}

func TestQueueGuardrailAndInvalidOutput(t *testing.T) {
	st := openTestStore(t)
	cap := newCaptureAI(t, `{"root_cause":"x","component":"ghost","segment":"ghost→ua-b","confidence":0.6,"problem":true}`)
	cfg := aiTestConfig("uncovered", cap.srv.URL+"/v1")
	cfg.Topology.Components = []config.Component{{Name: "ua-b", Role: "endpoint", IPs: []string{"10.0.0.9"}}}
	q := NewAIQueue(st, cfg)
	st.UpsertCall(store.CallRow{CallID: "c1", HasProblem: true})
	q.process(context.Background(), "c1", "")
	c, _, _ := st.CallDetail("c1")
	var got map[string]any
	json.Unmarshal([]byte(c.AIJSON), &got)
	// ai.Diagnosis 的 component/segment 带 omitempty：清空后 JSON 键缺失。
	if c.AIStatus != "done" || got["component"] != nil || got["segment"] != nil {
		t.Fatalf("清单外的组件/组件段应被清空: status=%q %v", c.AIStatus, got)
	}

	// 非法输出（confidence 越界）：任务置 error，不落任何结论。
	bad := newCaptureAI(t, `{"root_cause":"x","confidence":5,"problem":true}`)
	st.UpsertCall(store.CallRow{CallID: "c2", HasProblem: true})
	q2 := NewAIQueue(st, aiTestConfig("uncovered", bad.srv.URL+"/v1"))
	if err := q2.Enqueue("c2", ""); err != nil { // 先入队才有任务行，error 状态才有落点
		t.Fatal(err)
	}
	q2.process(context.Background(), "c2", "")
	if _, status, _ := st.AIJobStatus("c2"); status != "error" {
		t.Fatalf("非法输出应置 error: %q", status)
	}
	if _, _, _, _, findings, _ := st.CallFull("c2"); len(findings) != 0 {
		t.Fatalf("非法输出不应落结论: %+v", findings)
	}
}

// TestQueuePerTenantInventory 有 AIOptions.Inventory 提供者时，组件对账按通话
// 所属租户的清单执行：demo 租户清单含 sbc（结论保留），default 租户清单只有
// fw（sbc 不在清单内，被清空）。
func TestQueuePerTenantInventory(t *testing.T) {
	st := openTestStore(t)
	cap := newCaptureAI(t, `{"root_cause":"x","component":"sbc","confidence":0.6,"problem":true}`)
	cfg := aiTestConfig("uncovered", cap.srv.URL+"/v1")
	q := NewAIQueue(st, cfg, AIOptions{
		Inventory: func(project, env string) *topology.Inventory {
			if project == "demo" {
				return topology.NewInventory([]config.Component{{Name: "sbc", Role: "endpoint"}})
			}
			return topology.NewInventory([]config.Component{{Name: "fw", Role: "endpoint"}})
		},
	})
	st.UpsertCall(store.CallRow{CallID: "c1", Project: "demo", HasProblem: true})
	st.UpsertCall(store.CallRow{CallID: "c2", HasProblem: true})
	q.process(context.Background(), "c1", "")
	q.process(context.Background(), "c2", "")
	c1, _, _ := st.CallDetail("c1")
	var got1 map[string]any
	json.Unmarshal([]byte(c1.AIJSON), &got1)
	if c1.AIStatus != "done" || got1["component"] != "sbc" {
		t.Fatalf("demo 租户清单应保留 sbc: %q %v", c1.AIStatus, got1["component"])
	}
	c2, _, _ := st.CallDetail("c2")
	var got2 map[string]any
	json.Unmarshal([]byte(c2.AIJSON), &got2)
	if c2.AIStatus != "done" || got2["component"] != nil {
		t.Fatalf("default 租户（无 sbc）应清空清单外组件: %q %v", c2.AIStatus, got2["component"])
	}
}

func TestAIQueueEnabledFor(t *testing.T) {
	st := openTestStore(t)
	q := NewAIQueue(st, aiTestConfig("uncovered", "http://127.0.0.1:1/v1"))
	if !q.EnabledFor("") {
		t.Fatal("默认项目（全局启用）应返回 true")
	}
	if !q.EnabledFor("demo") {
		t.Fatal("未覆盖的项目应继承全局启用，返回 true")
	}
	off := false
	if err := settings.SaveAIOverride(st, settings.ScopeProject("demo"), settings.AIOverride{Enabled: &off}, "admin", 1); err != nil {
		t.Fatal(err)
	}
	if q.EnabledFor("demo") {
		t.Fatal("项目 AI 配置 enabled=false 时 EnabledFor 应返回 false")
	}
	if !q.EnabledFor("") {
		t.Fatal("项目关闭不影响默认项目，默认项目仍应为 true")
	}
}

// TestQueuePromptCarriesCoverage 采集覆盖面进 prompt（M13）：租户有在线采集
// 绑定时 prompt 渲染「采集覆盖」段；无采集点/无拓扑清单时不渲染（旧行为）。
func TestQueuePromptCarriesCoverage(t *testing.T) {
	st := openTestStore(t)
	cap := newCaptureAI(t, validAIDiagnosis)
	comps := []config.Component{
		{Name: "kamailio", Role: config.RoleSIPProxy, IPs: []string{"10.0.0.10"}, AgentID: "host-1"},
		{Name: "freeswitch", Role: config.RoleB2BUA, IPs: []string{"10.0.0.20"}, AgentID: "host-1"},
		{Name: "ua-a", Role: config.RoleEndpoint, IPs: []string{"10.0.0.101"}},
	}
	q := NewAIQueue(st, aiTestConfig("uncovered", cap.srv.URL+"/v1"), AIOptions{
		Inventory: func(project, env string) *topology.Inventory {
			return topology.NewInventory(comps)
		},
	})
	now := time.Now().UnixMilli()
	if err := st.UpsertAgentHeartbeat(store.AgentHeartbeatRow{
		Project: "default", Env: "default", AgentID: "host-1", Host: "node-1",
		Status: "capturing", LastSeen: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SyncAgentComponentsFromInventory("default", "default", comps, now); err != nil {
		t.Fatal(err)
	}
	st.UpsertCall(store.CallRow{CallID: "c1", HasProblem: true})
	st.SaveMsgsHop("kamailio", []store.MsgRow{{CallID: "c1", Hop: "kamailio",
		Ts: 100, Method: "INVITE", IsRequest: true, SrcIP: "10.0.0.101", Raw: "INVITE sip:x SIP/2.0\r\n\r\n"}})
	q.process(context.Background(), "c1", "")

	if len(cap.user) != 1 {
		t.Fatalf("应有一次 prompt: %d", len(cap.user))
	}
	user := cap.user[0]
	if !strings.Contains(user, "采集覆盖：") || !strings.Contains(user, "已采集：freeswitch、kamailio") {
		t.Fatalf("prompt 应含采集覆盖段（kamailio/freeswitch 已采集）:\n%s", user)
	}
	if !strings.Contains(user, "未采集：ua-a") {
		t.Fatalf("无采集点的组件应列入未采集:\n%s", user)
	}

	// 无采集点租户：退回旧口径也无在线 agent → 不渲染覆盖段。
	st.UpsertCall(store.CallRow{CallID: "c2", Project: "isolated", Env: "prod", HasProblem: true})
	q.process(context.Background(), "c2", "")
	if len(cap.user) != 2 {
		t.Fatalf("应有第二次 prompt: %d", len(cap.user))
	}
	if strings.Contains(cap.user[1], "采集覆盖：") {
		t.Fatalf("无采集点租户不应渲染覆盖段:\n%s", cap.user[1])
	}
}
