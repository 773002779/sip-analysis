package server

import (
	"context"
	"net"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"siptrace/internal/config"
	"siptrace/internal/ingestpb"
)

// startGRPCTestClient 在 bufconn 上起真实 gRPC server 并返回客户端。
// grpc.NewClient 是惰性的：dialer 在首个 RPC 时才被调用，因此无需显式等待。
func startGRPCTestClient(t *testing.T, rt *Runtime) ingestpb.IngestClient {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	ingestpb.RegisterIngestServer(srv, NewGRPC(rt))
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("创建 gRPC 客户端失败: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return ingestpb.NewIngestClient(conn)
}

func TestGRPCSendIngests(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	cli := startGRPCTestClient(t, rt)

	ack, err := cli.Send(context.Background(), &ingestpb.Batch{
		AgentId: "kam1", Host: "kam-host", Project: "default", Env: "default", SentAtMs: 1000,
		Sip: []*ingestpb.SipRecord{{CallId: "c1", TsMs: 100, Method: "INVITE", IsRequest: true,
			SrcIp: "10.0.0.1", Raw: "INVITE sip:x SIP/2.0\r\n\r\n"}},
		Streams: []*ingestpb.StreamDelta{{SrcIp: "10.0.0.1", DstIp: "10.0.0.2", SrcPort: 1, DstPort: 2,
			Ssrc: 5, Packets: 3, FirstTsMs: 100, LastTsMs: 200}},
	})
	if err != nil {
		t.Fatalf("Send 失败: %v", err)
	}
	if ack.GetAccepted() != 2 {
		t.Fatalf("accepted=%d，应为 2", ack.GetAccepted())
	}
	msgs, err := st.ListMsgsByCall("c1")
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 || msgs[0].Hop != "kam1" || msgs[0].SrcIP != "10.0.0.1" {
		t.Fatalf("msgs=%+v", msgs)
	}
	if hs, err := st.ListHopStreams("default", "default", "kam1"); err != nil || len(hs) != 1 || hs[0].Packets != 3 ||
		hs[0].SrcIP != "10.0.0.1" || hs[0].DstIP != "10.0.0.2" || hs[0].SSRC != 5 {
		t.Fatalf("hs=%+v err=%v", hs, err)
	}
	ags, err := st.ListAgents()
	if err != nil {
		t.Fatal(err)
	}
	if len(ags) != 1 || ags[0].Host != "kam-host" {
		t.Fatalf("agents=%+v", ags)
	}
}

func TestGRPCSendAccumulatesStreams(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	cli := startGRPCTestClient(t, rt)

	delta := &ingestpb.StreamDelta{SrcIp: "10.0.0.1", DstIp: "10.0.0.2", SrcPort: 1, DstPort: 2,
		Ssrc: 5, Packets: 3, FirstTsMs: 100, LastTsMs: 200}
	for i := 0; i < 2; i++ {
		if _, err := cli.Send(context.Background(), &ingestpb.Batch{
			AgentId: "kam1", Project: "default", Env: "default", Streams: []*ingestpb.StreamDelta{delta},
		}); err != nil {
			t.Fatalf("第 %d 次 Send 失败: %v", i+1, err)
		}
	}
	hs, err := st.ListHopStreams("default", "default", "kam1")
	if err != nil {
		t.Fatal(err)
	}
	if len(hs) != 1 || hs[0].Packets != 6 {
		t.Fatalf("跳流未累加：%+v", hs)
	}
	if hs[0].FirstTs != 100 || hs[0].LastTs != 200 {
		t.Fatalf("时间窗=%d..%d", hs[0].FirstTs, hs[0].LastTs)
	}
}

func TestGRPCSendRejectsEmptyAgent(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	_, err := NewGRPC(rt).Send(context.Background(), &ingestpb.Batch{})
	if err == nil {
		t.Fatal("空 agent_id 应返回错误")
	}
	if !strings.Contains(err.Error(), "agent_id") {
		t.Fatalf("错误信息应为中文且含 agent_id：%v", err)
	}
}

// TestGRPCSendValidatesAgentID I5：agent_id 必须是 [A-Za-z0-9._-]、非空且
// 不超过 64 字节；非法值在落库前拒绝并返回中文错误。
func TestGRPCSendValidatesAgentID(t *testing.T) {
	rt := NewRuntime(openTestStore(t), testServerConfig())
	svc := NewGRPC(rt)
	cases := map[string]string{
		"超长":   strings.Repeat("a", config.MaxAgentIDLen+1),
		"斜杠":   "kam/1",
		"空格":   "kam 1",
		"中文":   "采集点",
		"控制字符": "kam\t1",
	}
	for name, id := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := svc.Send(context.Background(), &ingestpb.Batch{AgentId: id}); err == nil {
				t.Fatalf("非法 agent_id %q 应返回错误", id)
			} else if !strings.Contains(err.Error(), "agent_id") {
				t.Fatalf("错误信息应为中文且含 agent_id：%v", err)
			}
		})
	}
	// 合法字符集（大写字母、数字、点、下划线、连字符）应接受；空批次仍登记 agent。
	ack, err := svc.Send(context.Background(), &ingestpb.Batch{AgentId: "FS1.kam_1-a", Project: "default", Env: "default"})
	if err != nil {
		t.Fatalf("合法 agent_id 不应被拒绝: %v", err)
	}
	if ack.GetAccepted() != 0 {
		t.Fatalf("空批 accepted=%d，应为 0", ack.GetAccepted())
	}
}

// TestGRPCSendTenantIsolation：同名 agent 在不同租户下各自登记/聚合，
// 信令与跳流带租户落库；非法租户名在落库前拒绝。
func TestGRPCSendTenantIsolation(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	cli := startGRPCTestClient(t, rt)

	batch := func(project, env string) *ingestpb.Batch {
		return &ingestpb.Batch{
			AgentId: "kam1", Host: "kam-host", Project: project, Env: env,
			Sip: []*ingestpb.SipRecord{{CallId: "c1", TsMs: 100, Method: "INVITE", IsRequest: true,
				Raw: "INVITE sip:x SIP/2.0\r\n\r\n"}},
			Streams: []*ingestpb.StreamDelta{{SrcIp: "10.0.0.1", DstIp: "10.0.0.2", SrcPort: 1, DstPort: 2,
				Ssrc: 5, Packets: 3, FirstTsMs: 100, LastTsMs: 200}},
		}
	}
	if _, err := cli.Send(context.Background(), batch("demo", "lab")); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Send(context.Background(), batch("test", "stage")); err != nil {
		t.Fatal(err)
	}
	for _, tenant := range [][2]string{{"demo", "lab"}, {"test", "stage"}} {
		ags, err := st.ListAgentsByTenant(tenant[0], tenant[1])
		if err != nil || len(ags) != 1 || ags[0].Host != "kam-host" {
			t.Fatalf("%v agent 错误: %+v err=%v", tenant, ags, err)
		}
		if hs, err := st.ListHopStreams(tenant[0], tenant[1], "kam1"); err != nil || len(hs) != 1 || hs[0].Packets != 3 {
			t.Fatalf("%v 跳流错误: %+v err=%v", tenant, hs, err)
		}
	}
	msgs, err := st.ListMsgsByCall("c1")
	if err != nil || len(msgs) != 2 {
		t.Fatalf("应有两租户各一条信令，got %d err=%v", len(msgs), err)
	}
	seen := map[string]bool{}
	for _, m := range msgs {
		seen[m.Project+"/"+m.Env] = true
	}
	if !seen["demo/lab"] || !seen["test/stage"] {
		t.Fatalf("信令租户未落库: %+v", msgs)
	}

	// 非法租户：空、非法字符、超长都应在落库前拒绝。
	bad := []struct {
		project, env string
		want         string
	}{
		{"", "lab", "project"},
		{"demo", "", "env"},
		{"de mo", "lab", "project"},
		{"demo", "实验", "env"},
		{"demo", strings.Repeat("a", config.MaxAgentIDLen+1), "env"},
	}
	for _, c := range bad {
		if _, err := cli.Send(context.Background(), batch(c.project, c.env)); err == nil {
			t.Fatalf("非法租户 %q/%q 应报错", c.project, c.env)
		} else if !strings.Contains(err.Error(), c.want) {
			t.Fatalf("错误信息应含 %s：%v", c.want, err)
		}
	}
}
