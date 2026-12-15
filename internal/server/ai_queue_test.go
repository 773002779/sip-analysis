package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"siptrace/internal/config"
	"siptrace/internal/store"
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
	q := NewAIQueue(st, cfg, rt.Inventory())
	rt.SetAIQueue(q)
	st.UpsertCall(store.CallRow{CallID: "c1", HasProblem: true})
	st.UpsertCall(store.CallRow{CallID: "c2", HasProblem: true})

	// 规则未覆盖的问题通话：入队。
	rt.autoEnqueueAI("c1", true, false, "")
	if _, status, err := st.AIJobStatus("c1"); err != nil || status != "queued" {
		t.Fatalf("未覆盖问题通话应入队: status=%q err=%v", status, err)
	}
	// 规则已精准定位（covered=true）：不入队。
	rt.autoEnqueueAI("c2", true, true, "")
	if _, status, _ := st.AIJobStatus("c2"); status != "" {
		t.Fatalf("已覆盖通话不应入队: status=%q", status)
	}
	// 知识库命中：同样计为已覆盖，不入队（用 c1 的空指纹无法命中，构造指纹）。
	st.UpsertCall(store.CallRow{CallID: "c3", HasProblem: true})
	if _, err := st.InsertKB(store.KBEntry{Fingerprint: "R-X@seg", RootCause: "已知根因", CreatedAt: 1}); err != nil {
		t.Fatal(err)
	}
	rt.autoEnqueueAI("c3", true, false, "R-X@seg")
	if _, status, _ := st.AIJobStatus("c3"); status != "" {
		t.Fatalf("知识库命中应跳过 AI: status=%q", status)
	}
	kb, _ := st.KBByFingerprint("R-X@seg")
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
		{"manual", false, ""},   // manual：自动触发一律关闭
		{"always", true, "queued"}, // always：规则已定位也送 AI（结论并列展示）
	} {
		st := openTestStore(t)
		cfg := aiTestConfig(tc.trigger, "http://127.0.0.1:1/v1")
		rt := NewRuntime(st, cfg)
		q := NewAIQueue(st, cfg, rt.Inventory())
		rt.SetAIQueue(q)
		st.UpsertCall(store.CallRow{CallID: "c1", HasProblem: true})
		rt.autoEnqueueAI("c1", true, tc.covered, "")
		if _, status, _ := st.AIJobStatus("c1"); status != tc.want {
			t.Fatalf("trigger=%s covered=%v: status=%q want=%q", tc.trigger, tc.covered, status, tc.want)
		}
	}
}

func TestAutoEnqueueDisabledAI(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig()) // 未启用 AI
	q := NewAIQueue(st, testServerConfig(), rt.Inventory())
	rt.SetAIQueue(q)
	st.UpsertCall(store.CallRow{CallID: "c1", HasProblem: true})
	rt.autoEnqueueAI("c1", true, false, "")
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
		w.Write([]byte(`{"choices":[{"message":{"content":` + jsonQuote(content) + `}}]}`))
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
	rt := NewRuntime(st, cfg)
	q := NewAIQueue(st, cfg, rt.Inventory())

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

	// 幂等：内容未变时手动触发不再入队。
	if err := q.Enqueue("c1", ""); err != nil {
		t.Fatal(err)
	}
	if _, status, _ := st.AIJobStatus("c1"); status != "done" {
		t.Fatalf("相同内容已完成应幂等跳过: %q", status)
	}
}

func TestQueueProcessErrorMarksError(t *testing.T) {
	st := openTestStore(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	cfg := aiTestConfig("uncovered", srv.URL+"/v1")
	rt := NewRuntime(st, cfg)
	q := NewAIQueue(st, cfg, rt.Inventory())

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
