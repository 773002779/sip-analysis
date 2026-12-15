package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"siptrace/internal/config"
	"siptrace/internal/store"
)

func TestParseValidAndFenced(t *testing.T) {
	d, err := Parse(`{"root_cause":"媒体单向","segment":"a→b","confidence":0.8,"problem":true,
	"chain":["症状","机理"],"evidence":["e"],"next_steps":["s1","s2"]}`)
	if err != nil {
		t.Fatalf("合法输出解析失败: %v", err)
	}
	if d.RootCause != "媒体单向" || d.Segment != "a→b" || !d.Problem || d.Confidence != 0.8 {
		t.Fatalf("字段解析错: %+v", d)
	}
	if len(d.Chain) != 2 || len(d.NextSteps) != 2 {
		t.Fatalf("数组字段解析错: %+v", d)
	}

	fenced := "```json\n" + `{"root_cause":"围栏输出","confidence":0.5,"problem":false}` + "\n```"
	d, err = Parse(fenced)
	if err != nil || d.RootCause != "围栏输出" {
		t.Fatalf("围栏输出解析失败: %v %+v", err, d)
	}
}

func TestParseRejectsInvalid(t *testing.T) {
	if _, err := Parse(`{"confidence":0.5}`); err == nil {
		t.Fatal("缺 root_cause 应报错")
	}
	if _, err := Parse(`{"root_cause":"x","confidence":1.5}`); err == nil {
		t.Fatal("confidence 越界应报错")
	}
	if _, err := Parse(`不是 JSON`); err == nil {
		t.Fatal("非 JSON 应报错")
	}
}

func TestClientCompleteOKAndRetry(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusBadGateway) // 第一次 502：应触发重试
			return
		}
		content := `{"root_cause":"ok","confidence":0.9,"problem":true}`
		out, _ := json.Marshal(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"content": content}}},
		})
		w.Write(out)
	}))
	defer srv.Close()

	enabled := true
	cfg := config.AIConfig{Enabled: &enabled, BaseURL: srv.URL + "/v1",
		Model: "m", TimeoutMs: 5000, MaxTokens: 64, Temperature: 0}
	c := NewClient(cfg)
	content, err := c.Complete(context.Background(), "sys", "user")
	if err != nil {
		t.Fatalf("重试后应成功: %v", err)
	}
	if !strings.Contains(content, "root_cause") {
		t.Fatalf("返回内容异常: %q", content)
	}
	if calls != 2 {
		t.Fatalf("应恰好重试一次, 实际 %d 次调用", calls)
	}
}

func TestClientNoRetryOn400(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	enabled := true
	c := NewClient(config.AIConfig{Enabled: &enabled, BaseURL: srv.URL + "/v1",
		Model: "m", TimeoutMs: 5000, MaxTokens: 64})
	if _, err := c.Complete(context.Background(), "s", "u"); err == nil {
		t.Fatal("401 应报错")
	}
	if calls != 1 {
		t.Fatalf("4xx 不应重试, 实际 %d 次", calls)
	}
}

func TestClientTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(600 * time.Millisecond)
	}))
	defer srv.Close()
	enabled := true
	c := NewClient(config.AIConfig{Enabled: &enabled, BaseURL: srv.URL + "/v1",
		Model: "m", TimeoutMs: 200, MaxTokens: 64})
	if _, err := c.Complete(context.Background(), "s", "u"); err == nil {
		t.Fatal("超时应报错")
	}
}

func TestBuildPromptMetadataOnly(t *testing.T) {
	in := PromptInput{
		Call: store.CallRow{CallID: "c1", From: "a@x", To: "b@y", State: "已结束", HasProblem: true},
		Msgs: []store.MsgRow{{CallID: "c1", Ts: 100, Method: "INVITE", IsRequest: true, SrcIP: "10.0.0.1", Hop: "kamailio"},
			{CallID: "c1", Ts: 200, Status: "200 OK", SrcIP: "10.0.0.2", Hop: "freeswitch", Raw: "RAW-LEAK"}},
		Streams: []store.StreamRow{{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", Packets: 100, Lost: 5, MaxJitterMs: 3.2}},
		Findings: []store.FindingRow{{RuleID: "R-MEDIA-03", Severity: "严重", Text: "媒体单向", Problem: true, Segment: "a→b"}},
	}
	_, user := BuildPrompt(in)
	if strings.Contains(user, "RAW-LEAK") {
		t.Fatal("prompt 不得携带 SIP 原文（载荷隔离）")
	}
	for _, want := range []string{"INVITE", "200 OK", "R-MEDIA-03", "媒体单向", "丢包=5.0%", "3.2ms"} {
		if !strings.Contains(user, want) {
			t.Fatalf("prompt 缺少关键元数据 %q", want)
		}
	}
}

// TestBuildPromptSymptom 用户报告的故障现象必须进 prompt（症状驱动再诊断），
// 且与观测数据并列；无现象时不输出该段落。
func TestBuildPromptSymptom(t *testing.T) {
	in := PromptInput{
		Call: store.CallRow{CallID: "c1", From: "a@x", To: "b@y", State: "已结束"},
		Symptom: "用户投诉：通话前 30 秒有声，之后对方声音消失",
	}
	_, user := BuildPrompt(in)
	if !strings.Contains(user, "用户报告的故障现象") ||
		!strings.Contains(user, "通话前 30 秒有声，之后对方声音消失") {
		t.Fatalf("现象应进入 prompt:\n%s", user)
	}
	if user2 := func() string { _, u := BuildPrompt(PromptInput{Call: in.Call}); return u }(); strings.Contains(user2, "故障现象") {
		t.Fatal("无现象时不应输出现象段落")
	}
}
