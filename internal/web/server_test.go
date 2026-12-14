package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"siptrace/internal/store"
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
