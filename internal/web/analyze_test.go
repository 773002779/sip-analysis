package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"siptrace/internal/ai"
	"siptrace/internal/store"
)

func openAnalyzeStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "an.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// TestAnalyzeProjectSwitch 项目关闭 AI：详情页 aiEnabled=false、手动触发 409 且
// 不调用入队回调；项目开启时照常入队（现象已清洗）。按项目开关优先于静态开关。
func TestAnalyzeProjectSwitch(t *testing.T) {
	st := openAnalyzeStore(t)
	st.UpsertCall(store.CallRow{CallID: "on", Project: "on", State: "ended"})
	st.UpsertCall(store.CallRow{CallID: "off", Project: "off", State: "ended"})
	calls := map[string]string{}
	srv := httptest.NewServer(New(st, Options{
		Analyze:      func(callID, symptom string) error { calls[callID] = symptom; return nil },
		AIEnabledFor: func(project string) bool { return project == "on" },
	}))
	defer srv.Close()

	for _, id := range []string{"on", "off"} {
		resp, err := http.Post(srv.URL+"/api/calls/"+id+"/analyze", "application/json",
			strings.NewReader(`{"symptom":"  单通\u0000 "}`))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		want := http.StatusAccepted
		if id == "off" {
			want = http.StatusConflict
		}
		if resp.StatusCode != want {
			t.Fatalf("%s: code=%d want=%d", id, resp.StatusCode, want)
		}
	}
	if calls["on"] != "单通" || calls["off"] != "" {
		t.Fatalf("应清洗控制字符且关闭的项目不入队: %v", calls)
	}
	for id, want := range map[string]bool{"on": true, "off": false} {
		resp, err := http.Get(srv.URL + "/api/calls/" + id)
		if err != nil {
			t.Fatal(err)
		}
		var d struct {
			AIEnabled bool `json:"aiEnabled"`
		}
		err = json.NewDecoder(resp.Body).Decode(&d)
		resp.Body.Close()
		if err != nil || d.AIEnabled != want {
			t.Fatalf("%s: aiEnabled=%v want=%v err=%v", id, d.AIEnabled, want, err)
		}
	}
}

// TestAnalyzeErrDisabledFromQueue 队列判定项目关闭（返回 ai.ErrDisabled）→ 409。
func TestAnalyzeErrDisabledFromQueue(t *testing.T) {
	st := openAnalyzeStore(t)
	st.UpsertCall(store.CallRow{CallID: "c1", State: "ended"})
	srv := httptest.NewServer(New(st, Options{
		AIEnabled: true,
		Analyze:   func(string, string) error { return ai.ErrDisabled },
	}))
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/api/calls/c1/analyze", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("ai.ErrDisabled 应映射 409，got %d", resp.StatusCode)
	}
}

// TestAnalyzeLimiter 每 IP 每分钟 10 次、每小时 60 次；窗口过后恢复。
func TestAnalyzeLimiter(t *testing.T) {
	l := NewAnalyzeLimiter()
	t0 := time.Unix(1000, 0)
	for i := 0; i < 10; i++ {
		if !l.Allow("1.1.1.1", t0) {
			t.Fatalf("每分钟第 %d 次应放行", i+1)
		}
	}
	if l.Allow("1.1.1.1", t0) {
		t.Fatal("每分钟第 11 次应拒绝")
	}
	if !l.Allow("2.2.2.2", t0) {
		t.Fatal("其它 IP 不受影响")
	}
	total := 0
	for m := 0; m < 6; m++ {
		for i := 0; i < 10; i++ {
			if l.Allow("3.3.3.3", t0.Add(time.Duration(m)*time.Minute+time.Duration(i)*time.Second)) {
				total++
			}
		}
	}
	if total != 60 {
		t.Fatalf("一小时内应放行 60 次，got %d", total)
	}
	if l.Allow("3.3.3.3", t0.Add(6*time.Minute)) {
		t.Fatal("一小时累计第 61 次应拒绝")
	}
	if !l.Allow("3.3.3.3", t0.Add(time.Hour+time.Second)) {
		t.Fatal("一小时后应恢复")
	}
}

// TestAnalyzeRateLimited 接口层：第 11 次触发返回 429。
func TestAnalyzeRateLimited(t *testing.T) {
	st := openAnalyzeStore(t)
	st.UpsertCall(store.CallRow{CallID: "c1", State: "ended"})
	n := 0
	srv := httptest.NewServer(New(st, Options{
		AIEnabled:      true,
		Analyze:        func(string, string) error { n++; return nil },
		AnalyzeLimiter: NewAnalyzeLimiter(),
	}))
	defer srv.Close()
	for i := 0; i < 11; i++ {
		resp, err := http.Post(srv.URL+"/api/calls/c1/analyze", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		want := http.StatusAccepted
		if i == 10 {
			want = http.StatusTooManyRequests
		}
		if resp.StatusCode != want {
			t.Fatalf("第 %d 次: code=%d want=%d", i+1, resp.StatusCode, want)
		}
	}
	if n != 10 {
		t.Fatalf("限流不应入队第 11 次: n=%d", n)
	}
}
