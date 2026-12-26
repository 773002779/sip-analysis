package server

import (
	"context"
	"path/filepath"
	"strings"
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
	// M12 采集准入：测试库预登记测试涉及的租户（生产由管理台先建）。
	now := time.Now().UnixMilli()
	for _, pe := range [][2]string{
		{"default", "default"}, {"demo", "lab"}, {"test", "stage"},
		{"projB", "prod"}, {"demo", "prod"}, {"p", "e"},
	} {
		if err := st.EnsureProjectEnv(pe[0], pe[1], now); err != nil {
			t.Fatalf("登记测试环境 %s/%s 失败: %v", pe[0], pe[1], err)
		}
	}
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
	if err := rt.Ingest("kam1", "default", "default", msgs, deltas, now); err != nil {
		t.Fatal(err)
	}
	if got := rt.Dirty(); len(got) != 1 || got[0] != "c1" {
		t.Fatalf("dirty=%v", got)
	}
	got, _ := st.ListMsgsByCall("c1")
	if len(got) != 1 || got[0].Hop != "kam1" {
		t.Fatalf("hop 未强制：%+v", got)
	}
	if ags, _ := st.ListAgents(); len(ags) != 1 || ags[0].AgentID != "kam1" || ags[0].Project != "default" || ags[0].Env != "default" {
		t.Fatalf("agents=%+v", ags)
	}
	// 再次上报：重试去重 + 跳流累加
	if err := rt.Ingest("kam1", "default", "default", msgs, deltas, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.ListMsgsByCall("c1"); len(got) != 1 {
		t.Fatalf("重试应去重，len=%d", len(got))
	}
	hs, _ := st.ListHopStreams("default", "default", "kam1")
	if len(hs) != 1 || hs[0].Packets != 20 {
		t.Fatalf("跳流应累加，%+v", hs)
	}
}

func TestIngestRejectsEmptyAgent(t *testing.T) {
	rt := NewRuntime(openTestStore(t), testServerConfig())
	if err := rt.Ingest("", "default", "default", nil, nil, time.Now()); err == nil {
		t.Fatal("空 agent_id 应报错")
	}
}

func TestIngestIgnoresRowsWithoutCallID(t *testing.T) {
	rt := NewRuntime(openTestStore(t), testServerConfig())
	if err := rt.Ingest("kam1", "default", "default", []store.MsgRow{{Ts: 1, Method: "INVITE"}}, nil, time.Now()); err != nil {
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

// TestLocalSinkValidatesAgentID：直连路径不得绕过 agent_id 校验，否则单机模式
// 下配置了中文/超长 id 会静默写入畸形 hop（服务器路径则会拒收）。
func TestLocalSinkValidatesAgentID(t *testing.T) {
	rt := NewRuntime(openTestStore(t), testServerConfig())
	sink := NewLocalSink(rt)
	cases := map[string]string{
		"中文": "采集点",
		"超长": strings.Repeat("a", config.MaxAgentIDLen+1),
		"空格": "kam 1",
	}
	for name, id := range cases {
		t.Run(name, func(t *testing.T) {
			if err := sink.Ingest(context.Background(), &ingestpb.Batch{AgentId: id}); err == nil {
				t.Fatalf("非法 agent_id %q 应报错", id)
			} else if !strings.Contains(err.Error(), "agent_id") {
				t.Fatalf("错误信息应为中文且含 agent_id：%v", err)
			}
		})
	}
	if err := sink.Ingest(context.Background(), &ingestpb.Batch{AgentId: "local-1", Project: "default", Env: "default"}); err != nil {
		t.Fatalf("合法 agent_id 不应被拒绝: %v", err)
	}
}

// TestIngestTenantIsolationAndValidation：Ingest 把租户透传到 agent/跳流/信令，
// 不同租户的同名 agent 各自聚合；非法租户名在落库前拒绝。
func TestIngestTenantIsolationAndValidation(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	now := time.Unix(1000, 0)
	msgs := []store.MsgRow{{CallID: "c1", Ts: 100, Method: "INVITE", IsRequest: true,
		Raw: "INVITE sip:x SIP/2.0\r\n\r\n"}}
	deltas := []store.HopStreamRow{{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 1, DstPort: 2,
		SSRC: 9, Packets: 10, FirstTs: 100, LastTs: 200}}
	if err := rt.Ingest("kam1", "demo", "lab", msgs, deltas, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.Ingest("kam1", "test", "stage", msgs, deltas, now); err != nil {
		t.Fatal(err)
	}
	if hs, err := st.ListHopStreams("demo", "lab", "kam1"); err != nil || len(hs) != 1 || hs[0].Packets != 10 {
		t.Fatalf("demo/lab 跳流错误: %+v err=%v", hs, err)
	}
	if hs, err := st.ListHopStreams("test", "stage", "kam1"); err != nil || len(hs) != 1 || hs[0].Packets != 10 {
		t.Fatalf("test/stage 跳流错误: %+v err=%v", hs, err)
	}
	got, err := st.ListMsgsByCall("c1")
	if err != nil || len(got) != 2 {
		t.Fatalf("应有两租户各一条信令，got %d err=%v", len(got), err)
	}
	seen := map[string]bool{}
	for _, m := range got {
		seen[m.Project+"/"+m.Env] = true
	}
	if !seen["demo/lab"] || !seen["test/stage"] {
		t.Fatalf("信令租户未落库: %+v", got)
	}
	for _, tenant := range [][2]string{{"demo", "lab"}, {"test", "stage"}} {
		ags, err := st.ListAgentsByTenant(tenant[0], tenant[1])
		if err != nil || len(ags) != 1 || ags[0].AgentID != "kam1" {
			t.Fatalf("%v agent 错误: %+v err=%v", tenant, ags, err)
		}
	}

	// 非法租户名：空、超长、非法字符（中文/空格）都应在落库前拒绝。
	bad := []struct {
		project, env string
		want         string
	}{
		{"", "lab", "project"},
		{"demo", "", "env"},
		{"demo", "la b", "env"},
		{"demo", "实验室", "env"},
		{strings.Repeat("a", config.MaxAgentIDLen+1), "lab", "project"},
	}
	for _, c := range bad {
		if err := rt.Ingest("kam1", c.project, c.env, msgs, deltas, now); err == nil {
			t.Fatalf("非法租户 %q/%q 应报错", c.project, c.env)
		} else if !strings.Contains(err.Error(), c.want) {
			t.Fatalf("错误信息应含 %s：%v", c.want, err)
		}
	}
}

// TestLocalSinkPassesTenant：standalone 直连路径把 Batch 的 project/env 传给
// Runtime，agent/跳流/信令都落到对应租户。
func TestLocalSinkPassesTenant(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	sink := NewLocalSink(rt)
	err := sink.Ingest(context.Background(), &ingestpb.Batch{
		AgentId: "kam1", Host: "kam-host", Project: "demo", Env: "lab",
		Sip: []*ingestpb.SipRecord{{CallId: "c1", TsMs: 100, Method: "INVITE", IsRequest: true,
			SrcIp: "10.0.0.1", Raw: "INVITE sip:x SIP/2.0\r\n\r\n"}},
		Streams: []*ingestpb.StreamDelta{{SrcIp: "10.0.0.1", DstIp: "10.0.0.2", SrcPort: 1, DstPort: 2,
			Ssrc: 5, Packets: 3, FirstTsMs: 100, LastTsMs: 200}},
	})
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := st.ListMsgsByCall("c1")
	if err != nil || len(msgs) != 1 || msgs[0].Project != "demo" || msgs[0].Env != "lab" {
		t.Fatalf("信令租户错误: %+v err=%v", msgs, err)
	}
	if hs, err := st.ListHopStreams("demo", "lab", "kam1"); err != nil || len(hs) != 1 || hs[0].Packets != 3 {
		t.Fatalf("跳流租户错误: %+v err=%v", hs, err)
	}
	if ags, err := st.ListAgentsByTenant("demo", "lab"); err != nil || len(ags) != 1 || ags[0].Host != "kam-host" {
		t.Fatalf("agent 租户错误: %+v err=%v", ags, err)
	}
}
