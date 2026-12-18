package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"siptrace/internal/config"
	"siptrace/internal/store"
	"siptrace/internal/topology"
)

// setupWith 在 setup 基础上追加自定义种子（如存诊断行）后返回处理器。
func setupWith(t *testing.T, seed func(*store.Store)) http.Handler {
	st, err := store.Open(filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	st.UpsertCall(store.CallRow{CallID: "w1", From: "100", To: "200", State: "ended"})
	st.SaveMsgs([]store.MsgRow{{CallID: "w1", Method: "INVITE", IsRequest: true, Raw: "INVITE ..."}})
	if seed != nil {
		seed(st)
	}
	return New(st)
}

func setup(t *testing.T) http.Handler {
	return setupWith(t, nil)
}

func TestListCalls(t *testing.T) {
	srv := httptest.NewServer(setup(t))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/calls?limit=10")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("code=%d", resp.StatusCode)
	}
	var calls []store.CallRow
	json.NewDecoder(resp.Body).Decode(&calls)
	if len(calls) != 1 || calls[0].CallID != "w1" {
		t.Fatalf("calls=%+v", calls)
	}
}

func TestCallDetail(t *testing.T) {
	srv := httptest.NewServer(setup(t))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/calls/w1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("code=%d", resp.StatusCode)
	}
	var d struct {
		Call store.CallRow  `json:"call"`
		Msgs []store.MsgRow `json:"msgs"`
	}
	json.NewDecoder(resp.Body).Decode(&d)
	if d.Call.CallID != "w1" {
		t.Errorf("call=%+v", d.Call)
	}
	if len(d.Msgs) != 1 {
		t.Errorf("msgs=%d", len(d.Msgs))
	}
}

func TestCallDetailNotFound(t *testing.T) {
	srv := httptest.NewServer(setup(t))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/calls/nope")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("code=%d 应为 404", resp.StatusCode)
	}
}

// TestCallDetailReturnsFindings 断言详情五段式 JSON 含 findings/legs/streams
// （handleCallDetail 走 CallFull；finding 带非空 EvidenceJSON，值取 R-SIG-02
// 规则真实产出形态）。
func TestCallDetailReturnsFindings(t *testing.T) {
	srv := httptest.NewServer(setupWith(t, func(st *store.Store) {
		if err := st.SaveLegs("w1", []store.LegRow{{
			CallID: "w1", LocalEP: "10.0.0.1:16384", RemoteEP: "10.0.0.2:20000",
			Codec: "PCMA/8000", Direction: "sendrecv",
		}}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveStreams("w1", []store.StreamRow{{
			CallID: "w1", SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
			SrcPort: 16384, DstPort: 20000, SSRC: 1234, Packets: 60, Lost: 59,
		}}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveFindings([]store.FindingRow{{
			CallID: "w1", RuleID: "R-SIG-02", Category: "信令", Severity: "重要",
			Confidence: 0.95, Text: "呼叫被 404 拒绝",
			EvidenceJSON: `[{"type":"msg","ref":"i:1","ts":1}]`,
			Source:       "rule", Ts: 1,
		}}); err != nil {
			t.Fatal(err)
		}
	}))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/calls/w1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var d struct {
		Findings []struct {
			RuleID, Severity, Text, EvidenceJSON string
		} `json:"findings"`
		Legs []struct {
			LocalEP, RemoteEP, Codec, Direction string
		} `json:"legs"`
		Streams []struct {
			SrcIP, DstIP               string
			SrcPort, DstPort, SSRC     int
			Packets, Lost              int
		} `json:"streams"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		t.Fatalf("解码详情 JSON 失败: %v", err)
	}
	if len(d.Findings) != 1 || d.Findings[0].RuleID != "R-SIG-02" {
		t.Fatalf("findings=%+v", d.Findings)
	}
	if d.Findings[0].Severity != "重要" || d.Findings[0].Text != "呼叫被 404 拒绝" {
		t.Fatalf("findings[0]=%+v", d.Findings[0])
	}
	if d.Findings[0].EvidenceJSON == "" || d.Findings[0].EvidenceJSON == "[]" {
		t.Fatalf("findings[0].EvidenceJSON=%q 应为非空证据", d.Findings[0].EvidenceJSON)
	}
	if len(d.Legs) != 1 || d.Legs[0].Codec != "PCMA/8000" ||
		d.Legs[0].LocalEP != "10.0.0.1:16384" || d.Legs[0].Direction != "sendrecv" {
		t.Fatalf("legs=%+v", d.Legs)
	}
	if len(d.Streams) != 1 || d.Streams[0].SrcPort != 16384 ||
		d.Streams[0].Packets != 60 || d.Streams[0].Lost != 59 {
		t.Fatalf("streams=%+v", d.Streams)
	}
}

// setupWithHops 建库并种一条多 hop 通话：2 条消息（hop kam1/fs1）、
// 1 条腿（hop fs1）、1 条流（hop kam1），并带分组 ID 验证透传。
func setupWithHops(t *testing.T) http.Handler {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "web.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.UpsertCall(store.CallRow{
		CallID: "w1", From: "sip:100@10.0.0.1", To: "sip:200@10.0.0.2",
		State: "ended", StartedAt: 100, EndedAt: 200, GroupID: "g1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveMsgsHop("kam1", []store.MsgRow{{
		CallID: "w1", Ts: 100, Method: "INVITE", IsRequest: true,
		Raw: "INVITE sip:x SIP/2.0\r\n\r\n",
	}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveMsgsHop("fs1", []store.MsgRow{{
		CallID: "w1", Ts: 110, Status: "200 OK", Raw: "SIP/2.0 200 OK\r\n\r\n",
	}}); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceLegs("w1", "sbc1", []store.LegRow{{
		CallID: "w1", Hop: "sbc1", LocalEP: "10.0.0.1:16384", RemoteEP: "10.0.0.2:20000",
		Codec: "PCMA/8000", Direction: "forward",
	}}); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceStreams("w1", "rtp1", []store.StreamRow{{
		CallID: "w1", Hop: "rtp1", SrcIP: "10.0.0.1", SrcPort: 16384,
		DstIP: "10.0.0.2", DstPort: 20000, SSRC: 1, Packets: 10,
	}}); err != nil {
		t.Fatal(err)
	}
	return New(st)
}

// TestCallDetailReturnsHops 断言详情 JSON 顶层 hops 为去重升序 hop 列表，
// 腿行携带 hop，且 call.GroupID 经 CallRow 序列化透传。
func TestCallDetailReturnsHops(t *testing.T) {
	srv := httptest.NewServer(setupWithHops(t))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/api/calls/w1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("code=%d", resp.StatusCode)
	}
	var d struct {
		Hops []string `json:"hops"`
		Call struct {
			GroupID string
		} `json:"call"`
		Legs []struct{ Hop string } `json:"legs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		t.Fatalf("解码详情 JSON 失败: %v", err)
	}
	if len(d.Hops) != 4 || d.Hops[0] != "fs1" || d.Hops[1] != "kam1" || d.Hops[2] != "rtp1" || d.Hops[3] != "sbc1" {
		t.Fatalf("hops=%v 应为 [fs1 kam1 rtp1 sbc1]（仅腿/仅流的 hop 也要出现）", d.Hops)
	}
	if len(d.Legs) == 0 || d.Legs[0].Hop != "sbc1" {
		t.Fatalf("腿 hop 应为 sbc1：%+v", d.Legs)
	}
	if d.Call.GroupID != "g1" {
		t.Fatalf("call.GroupID=%q 应为 g1", d.Call.GroupID)
	}
}

// TestCallDetailReturnsEmptyHopsArray 断言无 hop 时 hops 为 []（非 null），
// 前端可安全调用 .length/.join。
func TestCallDetailReturnsEmptyHopsArray(t *testing.T) {
	srv := httptest.NewServer(setup(t))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/calls/w1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var d struct {
		Hops []string `json:"hops"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		t.Fatalf("解码详情 JSON 失败: %v", err)
	}
	if d.Hops == nil {
		t.Fatalf("hops 为 null，应为空数组")
	}
	if len(d.Hops) != 0 {
		t.Fatalf("hops=%v 应为空", d.Hops)
	}
}

func TestHealth(t *testing.T) {
	srv := httptest.NewServer(setup(t))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/health")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("code=%d", resp.StatusCode)
	}
}

// TestCallDetailM4Fields 校验 M4 详情新字段：拓扑/阶梯/根因/知识库/AI 状态。
func TestCallDetailM4Fields(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "m4.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	st.UpsertCall(store.CallRow{CallID: "w1", From: "100", To: "200", State: "ended"})
	// 走 SaveMsgsHop（SaveMsgs 是 M2 兼容路径，hop/src_ip 会置空）。
	if err := st.SaveMsgsHop("kamailio", []store.MsgRow{
		{CallID: "w1", Method: "INVITE", IsRequest: true, Raw: "INVITE ...", SrcIP: "10.0.0.1", Ts: 100},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveMsgsHop("freeswitch", []store.MsgRow{
		{CallID: "w1", Status: "200 OK", Raw: "200 ...", SrcIP: "10.0.0.2", Ts: 200},
	}); err != nil {
		t.Fatal(err)
	}
	st.ReplaceFindings("w1", []store.FindingRow{{
		CallID: "w1", RuleID: "R-MEDIA-03", Severity: "严重", Confidence: 0.9,
		Text: "媒体单向", Source: "rule", Problem: true, Segment: "natsim→ua-b", Hop: "ua-b",
	}})
	if _, err := st.InsertKB(store.KBEntry{Fingerprint: "R-MEDIA-03@natsim→ua-b",
		RuleIDs: []string{"R-MEDIA-03"}, Segment: "natsim→ua-b", RootCause: "已知根因", CreatedAt: 1}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(st))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/calls/w1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var d struct {
		Topology struct {
			Nodes []map[string]any `json:"nodes"`
		} `json:"topology"`
		Sequence struct {
			Events []map[string]any `json:"events"`
		} `json:"sequence"`
		Analysis struct {
			Summary string `json:"summary"`
		} `json:"analysis"`
		Knowledge []store.KBEntry `json:"knowledge"`
		AI        map[string]any  `json:"ai"`
		AIEnabled bool            `json:"aiEnabled"`
	}
	json.NewDecoder(resp.Body).Decode(&d)
	if len(d.Topology.Nodes) == 0 {
		t.Errorf("拓扑节点为空")
	}
	if len(d.Sequence.Events) == 0 {
		t.Errorf("信令阶梯为空")
	}
	if d.Analysis.Summary == "" {
		t.Errorf("根因摘要为空")
	}
	if len(d.Knowledge) != 1 || d.Knowledge[0].RootCause != "已知根因" {
		t.Errorf("知识库命中异常: %+v", d.Knowledge)
	}
	if d.AI["status"] != "" || d.AIEnabled {
		t.Errorf("未配置 AI 时状态为空/开关关闭: %+v %v", d.AI, d.AIEnabled)
	}
}

// TestAnalyzeDisabledAndFeedback 校验手动 AI 触发的 409 与反馈闭环。
func TestAnalyzeDisabledAndFeedback(t *testing.T) {
	srv := httptest.NewServer(setup(t))
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/api/calls/w1/analyze", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("AI 未配置应 409, 实际 %d", resp.StatusCode)
	}
}

func TestFeedbackCreatesKBAndCustomRule(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "fb.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	st.UpsertCall(store.CallRow{CallID: "w1", From: "100", To: "200", State: "ended"})
	st.ReplaceFindings("w1", []store.FindingRow{{
		CallID: "w1", RuleID: "R-MEDIA-03", Severity: "严重", Confidence: 0.9,
		Text: "媒体单向", Source: "rule", Problem: true, Segment: "natsim→ua-b", Hop: "ua-b",
	}})
	srv := httptest.NewServer(New(st))
	defer srv.Close()

	body := `{"rootCause":"人工确认：NAT 会话过期导致入向媒体丢弃","component":"natsim","notes":"案例一号","writeRule":true}`
	resp, err := http.Post(srv.URL+"/api/calls/w1/feedback", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("反馈应 201, 实际 %d", resp.StatusCode)
	}
	var out struct {
		KBID   int64  `json:"kbId"`
		RuleID string `json:"ruleId"`
	}
	json.NewDecoder(resp.Body).Decode(&out)
	if out.KBID == 0 || out.RuleID != "C-0001" {
		t.Fatalf("返回异常: %+v", out)
	}
	kb, err := st.ListKB("default")
	if err != nil || len(kb) != 1 {
		t.Fatalf("知识库应 1 条: %v %+v", err, kb)
	}
	if kb[0].RootCause != "人工确认：NAT 会话过期导致入向媒体丢弃" ||
		kb[0].Segment != "natsim→ua-b" || len(kb[0].RuleIDs) != 1 || kb[0].RuleIDs[0] != "R-MEDIA-03" {
		t.Fatalf("知识库字段异常: %+v", kb[0])
	}
	rules, err := st.ListCustomRules("default")
	if err != nil || len(rules) != 1 {
		t.Fatalf("自定义规则应 1 条: %v %+v", err, rules)
	}
	if rules[0].ID != "C-0001" || !rules[0].Problem || rules[0].Cause != kb[0].RootCause ||
		len(rules[0].RuleIDs) != 1 || rules[0].Segment != "natsim→ua-b" || !rules[0].Enabled {
		t.Fatalf("自定义规则字段异常: %+v", rules[0])
	}
}

func TestFeedbackRejectsNoProblem(t *testing.T) {
	srv := httptest.NewServer(setup(t)) // w1 无问题结论
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/api/calls/w1/feedback", "application/json",
		strings.NewReader(`{"rootCause":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("无问题结论应 400, 实际 %d", resp.StatusCode)
	}
}

func TestKBListEndpoint(t *testing.T) {
	srv := httptest.NewServer(setupWith(t, func(st *store.Store) {
		st.InsertKB(store.KBEntry{Fingerprint: "R-X@s", RootCause: "r", CreatedAt: 1})
	}))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/kb")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var entries []store.KBEntry
	json.NewDecoder(resp.Body).Decode(&entries)
	if len(entries) != 1 || entries[0].RootCause != "r" {
		t.Fatalf("知识库列表异常: %+v", entries)
	}
}

// TestFeedbackAndKBProjectIsolation 反馈写入的知识库/自定义规则带通话项目
// （w1 属 demo），/api/kb 按 project 查询参数过滤。
func TestFeedbackAndKBProjectIsolation(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "fbp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	st.UpsertCall(store.CallRow{CallID: "w1", From: "100", To: "200", State: "ended", Project: "demo"})
	st.ReplaceFindings("w1", []store.FindingRow{{
		CallID: "w1", RuleID: "R-MEDIA-03", Severity: "严重", Confidence: 0.9,
		Text: "媒体单向", Source: "rule", Problem: true, Segment: "natsim→ua-b", Hop: "ua-b",
	}})
	srv := httptest.NewServer(New(st))
	defer srv.Close()
	body := `{"rootCause":"demo 项目根因","writeRule":true}`
	resp, err := http.Post(srv.URL+"/api/calls/w1/feedback", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("反馈应 201, 实际 %d", resp.StatusCode)
	}

	// 知识库写入带通话项目；/api/kb 按 project 过滤。
	listKB := func(q string) []store.KBEntry {
		resp, err := http.Get(srv.URL + "/api/kb" + q)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var entries []store.KBEntry
		json.NewDecoder(resp.Body).Decode(&entries)
		return entries
	}
	kb := listKB("?project=demo")
	if len(kb) != 1 || kb[0].Project != "demo" || kb[0].RootCause != "demo 项目根因" {
		t.Fatalf("demo 项目知识库异常: %+v", kb)
	}
	if got := listKB("?project=other"); len(got) != 0 {
		t.Fatalf("其他项目不应看到 demo 案例: %+v", got)
	}

	// 自定义规则同落 demo 项目，ID 从该项目的 C-0001 起。
	rules, err := st.ListCustomRules("demo")
	if err != nil || len(rules) != 1 {
		t.Fatalf("demo 规则应 1 条: %v %+v", err, rules)
	}
	if rules[0].ID != "C-0001" || rules[0].Project != "demo" || rules[0].Cause != "demo 项目根因" {
		t.Fatalf("自定义规则字段异常: %+v", rules[0])
	}
	if got, _ := st.ListCustomRules("other"); len(got) != 0 {
		t.Fatalf("其他项目不应有规则: %+v", got)
	}
}

func TestListCallsFilterParams(t *testing.T) {
	h := setupWith(t, func(st *store.Store) {
		st.UpsertCall(store.CallRow{CallID: "w2", From: "300", To: "400", State: "ended", HasProblem: true})
	})
	srv := httptest.NewServer(h)
	defer srv.Close()
	fetch := func(q string) []string {
		resp, err := http.Get(srv.URL + "/api/calls" + q)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("code=%d q=%s", resp.StatusCode, q)
		}
		var calls []store.CallRow
		json.NewDecoder(resp.Body).Decode(&calls)
		out := make([]string, 0, len(calls))
		for _, c := range calls {
			out = append(out, c.CallID)
		}
		return out
	}
	if got := fetch("?problem=0"); len(got) != 1 || got[0] != "w1" {
		t.Fatalf("problem=0 应只剩正常通话: %v", got)
	}
	if got := fetch("?problem=1"); len(got) != 1 || got[0] != "w2" {
		t.Fatalf("problem=1 应只剩问题通话: %v", got)
	}
	if got := fetch("?from=300"); len(got) != 1 || got[0] != "w2" {
		t.Fatalf("主叫模糊过滤失败: %v", got)
	}
	if got := fetch("?call_id=w2&problem=0"); len(got) != 0 {
		t.Fatalf("组合过滤应无命中: %v", got)
	}
	if got := fetch("?since=1&until=2"); len(got) != 0 {
		t.Fatalf("时间区间过滤失败: %v", got)
	}
}

// TestListCallsFilterByProjectEnv：列表 API 的 project/env 查询参数精确过滤，
// 不传时返回全部租户的通话。
func TestListCallsFilterByProjectEnv(t *testing.T) {
	h := setupWith(t, func(st *store.Store) {
		st.UpsertCall(store.CallRow{CallID: "w1", From: "100", To: "200", State: "ended", Project: "demo", Env: "lab"})
		st.UpsertCall(store.CallRow{CallID: "w2", From: "100", To: "200", State: "ended", Project: "test", Env: "stage"})
	})
	srv := httptest.NewServer(h)
	defer srv.Close()
	var got []store.CallRow
	resp, err := http.Get(srv.URL + "/api/calls?project=demo&env=lab")
	if err != nil {
		t.Fatal(err)
	}
	json.NewDecoder(resp.Body).Decode(&got)
	resp.Body.Close()
	if len(got) != 1 || got[0].CallID != "w1" {
		t.Fatalf("筛选结果错误: %+v", got)
	}
}

// TestCallDetailCoverage 部分采集场景：拓扑 2 组件但只部署 1 个 agent，
// 详情 API 的 coverage 字段要点名未采集组件，结论声明只覆盖已采集段。
func TestCallDetailCoverage(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "cov.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	st.UpsertCall(store.CallRow{CallID: "w1", From: "100", To: "200", State: "ended"})
	if err := st.SaveMsgsHop("kamailio", []store.MsgRow{
		{CallID: "w1", Method: "INVITE", IsRequest: true, Raw: "INVITE ...", SrcIP: "10.0.0.1", Ts: 100},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAgent("default", "default", "kamailio", "h", 1); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(st, Options{Components: []config.Component{
		{Name: "ua-a", Role: "endpoint", IPs: []string{"10.0.0.1"}},
		{Name: "kamailio", Role: "sip-proxy", IPs: []string{"10.0.0.10"}},
	}}))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/calls/w1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var d struct {
		Coverage topology.Coverage `json:"coverage"`
	}
	json.NewDecoder(resp.Body).Decode(&d)
	if len(d.Coverage.Missing) != 1 || d.Coverage.Missing[0] != "ua-a" {
		t.Fatalf("未采集组件异常: %+v", d.Coverage)
	}
	if !strings.Contains(d.Coverage.Text, "1/2") || !strings.Contains(d.Coverage.Text, "未采集") {
		t.Fatalf("覆盖面文本异常: %q", d.Coverage.Text)
	}
}

// TestAnalyzeWithSymptom 症状驱动再诊断：POST analyze 可带 {"symptom": ...}，
// 服务端把现象透传给 AI 队列入队回调；body 缺省/空 JSON 同样可用（无现象）。
func TestAnalyzeWithSymptom(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "an.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	st.UpsertCall(store.CallRow{CallID: "w1", From: "100", To: "200", State: "ended"})
	var gotSymptom string
	seen := false
	srv := httptest.NewServer(New(st, Options{
		AIEnabled: true,
		Analyze:   func(callID, symptom string) error { seen = true; gotSymptom = symptom; return nil },
	}))
	defer srv.Close()

	for _, tc := range []struct {
		name, body, want string
	}{
		{"带现象", `{"symptom":"通话单通"}`, "通话单通"},
		{"空对象", `{}`, ""},
		{"空body", "", ""},
	} {
		resp, err := http.Post(srv.URL+"/api/calls/w1/analyze", "application/json", strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("%s: code=%d", tc.name, resp.StatusCode)
		}
		if !seen {
			t.Fatalf("%s: 未调用 Analyze", tc.name)
		}
		if gotSymptom != tc.want {
			t.Fatalf("%s: symptom=%q want=%q", tc.name, gotSymptom, tc.want)
		}
		seen = false
	}

	// 现象超长（>2000 字符）拒绝。
	long := strings.Repeat("x", 2001)
	resp, err := http.Post(srv.URL+"/api/calls/w1/analyze", "application/json",
		strings.NewReader(`{"symptom":"`+long+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("超长现象应 400, 实际 %d", resp.StatusCode)
	}
}

// TestCallDetailTenantInventory 详情页组件清单按通话租户解析：env_configs
// 覆盖生效（拓扑节点用环境组件名）、覆盖度只统计本租户 agent 与环境组件，
// 其它租户回落全局清单（全局组件不被环境覆盖混入）。
func TestCallDetailTenantInventory(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "inv.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	// 全局清单（server.yaml 口径的回落值）：另一 IP 段，验证环境覆盖后不混用。
	fallback := []config.Component{
		{Name: "kamailio", Role: "sip-proxy", IPs: []string{"172.20.0.10"}},
	}
	// test/stage 环境覆盖：kamailio-stage + fs-stage（fs 无 agent，覆盖度应点名）。
	if err := st.PutEnvConfig("test", "stage", []config.Component{
		{Name: "kamailio-stage", Role: "sip-proxy", IPs: []string{"172.30.0.10"}},
		{Name: "fs-stage", Role: "b2bua", IPs: []string{"172.30.0.20"}},
	}, "admin", 1); err != nil {
		t.Fatal(err)
	}
	// 两条通话：test/stage 走环境清单，demo/lab 回落全局清单。
	if err := st.UpsertCall(store.CallRow{CallID: "s1", From: "100", To: "200", State: "ended", Project: "test", Env: "stage"}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertCall(store.CallRow{CallID: "d1", From: "100", To: "200", State: "ended", Project: "demo", Env: "lab"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveMsgsHop("kamailio-stage", []store.MsgRow{{
		CallID: "s1", Method: "INVITE", IsRequest: true, Raw: "INVITE ...", SrcIP: "172.30.0.10", Ts: 100,
		Project: "test", Env: "stage",
	}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveMsgsHop("fs-stage", []store.MsgRow{{
		CallID: "s1", Status: "200 OK", Raw: "200 ...", SrcIP: "172.30.0.20", Ts: 110,
		Project: "test", Env: "stage",
	}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveMsgsHop("kamailio", []store.MsgRow{{
		CallID: "d1", Method: "INVITE", IsRequest: true, Raw: "INVITE ...", SrcIP: "172.20.0.10", Ts: 100,
		Project: "demo", Env: "lab",
	}}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAgent("test", "stage", "kamailio-stage", "h", 1); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAgent("demo", "lab", "kamailio", "h", 1); err != nil {
		t.Fatal(err)
	}
	// 与 Runtime 同口径构造 provider：env_configs 覆盖 + 全局回落。
	provs := topology.NewInventoryProvider(func(project, env string) ([]config.Component, bool, error) {
		ec, ok, err := st.GetEnvConfig(project, env)
		return ec.Components, ok, err
	}, fallback)
	srv := httptest.NewServer(New(st, Options{Components: fallback, Inventories: provs}))
	defer srv.Close()

	fetch := func(callID string) (nodes []string, cov topology.Coverage) {
		resp, err := http.Get(srv.URL + "/api/calls/" + callID)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var d struct {
			Topology struct {
				Nodes []struct {
					ID string `json:"id"`
				} `json:"nodes"`
			} `json:"topology"`
			Coverage topology.Coverage `json:"coverage"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
			t.Fatalf("解码 %s 详情失败: %v", callID, err)
		}
		for _, n := range d.Topology.Nodes {
			nodes = append(nodes, n.ID)
		}
		return nodes, d.Coverage
	}

	// test/stage：拓扑节点用环境组件名（IP 已映射），覆盖度点名无 agent 的 fs-stage。
	nodes, cov := fetch("s1")
	if !containsStr(nodes, "kamailio-stage") || !containsStr(nodes, "fs-stage") {
		t.Fatalf("环境清单未生效，nodes=%v", nodes)
	}
	if len(cov.Missing) != 1 || cov.Missing[0] != "fs-stage" {
		t.Fatalf("覆盖度未按环境清单点名未采集组件: %+v", cov)
	}
	// demo/lab：回落全局清单（kamailio 全覆盖）。
	nodes, cov = fetch("d1")
	if !containsStr(nodes, "kamailio") || containsStr(nodes, "kamailio-stage") {
		t.Fatalf("未配置环境应回落全局清单，nodes=%v", nodes)
	}
	if len(cov.Missing) != 0 || len(cov.Expected) != 1 || cov.Expected[0] != "kamailio" {
		t.Fatalf("覆盖度应按全局清单计算: %+v", cov)
	}
}

func containsStr(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

// TestMetaProjects 验证公开元数据端点：以已登记 agent 为准列出项目→环境，
// 附在线数（2 分钟阈值）与 24h 通话/问题计数。
func TestMetaProjects(t *testing.T) {
	now := time.Now().UnixMilli()
	h := setupWith(t, func(st *store.Store) {
		st.EnsureProject("demo", now)
		st.UpsertAgent("demo", "lab", "kamailio", "h", now)
		st.UpsertCall(store.CallRow{CallID: "d1", From: "1", To: "2", State: "ended",
			StartedAt: now, Project: "demo", Env: "lab", HasProblem: true})
	})
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/meta/projects")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var got []store.ProjectEnv
	json.NewDecoder(resp.Body).Decode(&got)
	if len(got) != 1 || got[0].Project != "demo" || got[0].Env != "lab" ||
		got[0].AgentsOnline != 1 || got[0].Calls24h != 1 || got[0].Problems24h != 1 {
		t.Fatalf("项目元数据错误: %+v", got)
	}
}

// TestMetaProjectsEmptyIsArray 真正空库（无 agent/无通话）应返回 []，而不是
// null，与列表类 API 空集口径一致。
func TestMetaProjectsEmptyIsArray(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "empty.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	srv := httptest.NewServer(New(st))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/meta/projects")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("code=%d", resp.StatusCode)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if body := strings.TrimSpace(string(b)); body != "[]" {
		t.Fatalf("空库响应体应为 []，实际为 %q", body)
	}
}

// TestListCallsEmptyIsArray 租户筛选无命中时应返回 []，而不是 null：前端
// 直接取 length/遍历，null 会抛 TypeError。
func TestListCallsEmptyIsArray(t *testing.T) {
	srv := httptest.NewServer(setup(t))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/calls?project=no-such&env=no-such")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("code=%d", resp.StatusCode)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if body := strings.TrimSpace(string(b)); body != "[]" {
		t.Fatalf("无命中响应体应为 []，实际为 %q", body)
	}
}

// TestListKBEmptyIsArray 空知识库应返回 []，而不是 null（管理页按数组渲染）。
func TestListKBEmptyIsArray(t *testing.T) {
	srv := httptest.NewServer(setup(t))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/kb?project=no-such")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("code=%d", resp.StatusCode)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if body := strings.TrimSpace(string(b)); body != "[]" {
		t.Fatalf("空知识库响应体应为 []，实际为 %q", body)
	}
}
