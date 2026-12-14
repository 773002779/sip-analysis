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

// TestCallDetailReturnsFindings 断言详情五段式 JSON 含 findings 数组
// （handleCallDetail 走 CallFull；值取 R-SIG-02 规则真实产出形态）。
func TestCallDetailReturnsFindings(t *testing.T) {
	srv := httptest.NewServer(setupWith(t, func(st *store.Store) {
		if err := st.SaveFindings([]store.FindingRow{{
			CallID: "w1", RuleID: "R-SIG-02", Category: "信令", Severity: "重要",
			Confidence: 0.95, Text: "呼叫被 404 拒绝", EvidenceJSON: "[]",
			Source: "rule", Ts: 1,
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
		Findings []struct{ RuleID, Severity, Text string } `json:"findings"`
	}
	json.NewDecoder(resp.Body).Decode(&d)
	if len(d.Findings) != 1 || d.Findings[0].RuleID != "R-SIG-02" {
		t.Fatalf("findings=%+v", d.Findings)
	}
	if d.Findings[0].Severity != "重要" || d.Findings[0].Text != "呼叫被 404 拒绝" {
		t.Fatalf("findings[0]=%+v", d.Findings[0])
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
