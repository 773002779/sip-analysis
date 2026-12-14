package server

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"siptrace/internal/config"
	"siptrace/internal/ingestpb"
	"siptrace/internal/store"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatalf("打开测试库失败: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func testServerConfig() config.ServerConfig {
	return config.ServerConfig{DBPath: "x", ListenAddr: ":0", WebAddr: ":0",
		IdleTimeoutSec: 60, RetentionDays: 7, B2BUAWindowMs: 2000}
}

func TestIngestStoresAndTracksDirty(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	now := time.Unix(1000, 0)
	msgs := []store.MsgRow{{CallID: "c1", Ts: 100, Method: "INVITE", IsRequest: true, Raw: "INVITE sip:x SIP/2.0\r\n\r\n"}}
	deltas := []store.HopStreamRow{{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 1, DstPort: 2, SSRC: 9, Packets: 10, FirstTs: 100, LastTs: 200}}
	if err := rt.Ingest("kam1", msgs, deltas, now); err != nil {
		t.Fatal(err)
	}
	if got := rt.Dirty(); len(got) != 1 || got[0] != "c1" {
		t.Fatalf("dirty=%v", got)
	}
	got, _ := st.ListMsgsByCall("c1")
	if len(got) != 1 || got[0].Hop != "kam1" {
		t.Fatalf("hop 未强制：%+v", got)
	}
	if ags, _ := st.ListAgents(); len(ags) != 1 || ags[0].AgentID != "kam1" {
		t.Fatalf("agents=%+v", ags)
	}
	// 再次上报：重试去重 + 跳流累加
	if err := rt.Ingest("kam1", msgs, deltas, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.ListMsgsByCall("c1"); len(got) != 1 {
		t.Fatalf("重试应去重，len=%d", len(got))
	}
	hs, _ := st.ListHopStreams("kam1")
	if len(hs) != 1 || hs[0].Packets != 20 {
		t.Fatalf("跳流应累加，%+v", hs)
	}
}

func TestIngestRejectsEmptyAgent(t *testing.T) {
	rt := NewRuntime(openTestStore(t), testServerConfig())
	if err := rt.Ingest("", nil, nil, time.Now()); err == nil {
		t.Fatal("空 agent_id 应报错")
	}
}

func TestIngestIgnoresRowsWithoutCallID(t *testing.T) {
	rt := NewRuntime(openTestStore(t), testServerConfig())
	if err := rt.Ingest("kam1", []store.MsgRow{{Ts: 1, Method: "INVITE"}}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := rt.Dirty(); len(got) != 0 {
		t.Fatalf("无 Call-ID 不应进脏表：%v", got)
	}
}

func TestLocalSinkRejectsEmptyAgent(t *testing.T) {
	rt := NewRuntime(openTestStore(t), testServerConfig())
	if err := NewLocalSink(rt).Ingest(context.Background(), &ingestpb.Batch{}); err == nil {
		t.Fatal("空 agent_id 应报错（与 gRPC Send 对齐）")
	}
}
