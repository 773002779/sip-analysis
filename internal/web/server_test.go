package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"siptrace/internal/store"
)

func setup(t *testing.T) http.Handler {
	st, err := store.Open(filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	st.UpsertCall(store.CallRow{CallID: "w1", From: "100", To: "200", State: "ended"})
	st.SaveMsgs([]store.MsgRow{{CallID: "w1", Method: "INVITE", IsRequest: true, Raw: "INVITE ..."}})
	return New(st)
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
