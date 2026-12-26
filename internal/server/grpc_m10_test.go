package server

import (
	"context"
	"testing"

	"siptrace/internal/config"
	"siptrace/internal/ingestpb"
)

// TestGRPCHeartbeatTenantOverride 验证心跳登记运行态与控制台归属热覆盖（M10/M12）：
// 未登记租户的心跳被拒绝；控制台改归属（agent_overrides）后心跳与批次立即按
// 新租户生效并下发。
func TestGRPCHeartbeatTenantOverride(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	svc := NewGRPC(rt)

	// 0. 未登记租户（other/prod）心跳应被拒绝（M12 采集准入）。
	if _, err := svc.Heartbeat(context.Background(), &ingestpb.HeartbeatReq{
		AgentId: "fs-node-1", Host: "host-a", Project: "other", Env: "prod", Status: "capturing",
	}); err == nil {
		t.Fatal("未登记租户的心跳应被拒绝")
	}

	// 1. 已登记租户的心跳正常：agents 表立即可见运行态。
	ack, err := svc.Heartbeat(context.Background(), &ingestpb.HeartbeatReq{
		AgentId:  "fs-node-1",
		Host:     "host-a",
		Project:  "default",
		Env:      "default",
		Iface:    "eth0",
		Bpf:      "udp",
		Status:   "capturing",
		Version:  "m10",
		LocalIps: []string{"172.20.0.20"},
		DetectedComponents: []*ingestpb.DetectedComponent{
			{Ip: "172.20.0.10", Name: "kamailio", Role: "sip-proxy", Ports: []int32{5060}},
			{Ip: "172.20.0.20", Name: "freeswitch", Role: "b2bua", Ports: []int32{5060, 5080}, Evidence: "进程 freeswitch"},
		},
	})
	if err != nil {
		t.Fatalf("Heartbeat failed: %v", err)
	}
	if ack.Project != "default" || ack.Env != "default" {
		t.Fatalf("ack=%+v", ack)
	}
	agents, err := st.ListAgentsByTenant("default", "default")
	if err != nil || len(agents) != 1 || agents[0].Iface != "eth0" || agents[0].Status != "capturing" {
		t.Fatalf("agents=%+v err=%v", agents, err)
	}

	// 2. 控制台修改归属到 projB/prod 后，下一次 Heartbeat 与 Send 立即按覆盖归属生效并下发。
	if err := st.EnsureProjectEnv("projB", "prod", 100); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.ReassignAgent("fs-node-1", "projB", "prod", "admin", 200); err != nil {
		t.Fatal(err)
	}
	ack2, err := svc.Heartbeat(context.Background(), &ingestpb.HeartbeatReq{
		AgentId: "fs-node-1", Host: "host-a", Project: "default", Env: "default", Iface: "eth0", Status: "capturing",
	})
	if err != nil || ack2.Project != "projB" || ack2.Env != "prod" {
		t.Fatalf("改归属后 HeartbeatAck 应下发 projB/prod: %+v err=%v", ack2, err)
	}
	sendAck, err := svc.Send(context.Background(), &ingestpb.Batch{
		AgentId: "fs-node-1", Host: "host-a", Project: "default", Env: "default",
		Sip: []*ingestpb.SipRecord{{CallId: "c-override", TsMs: 1000, Method: "INVITE", IsRequest: true, SrcIp: "1.1.1.1", DstIp: "2.2.2.2", DstPort: 5060}},
	})
	if err != nil || sendAck.Project != "projB" || sendAck.Env != "prod" {
		t.Fatalf("改归属后 Send Ack 应返回 projB/prod: %+v err=%v", sendAck, err)
	}
	// 验证消息直接落入覆盖后的租户 projB/prod
	msgs, err := st.ListMsgsByCall("c-override")
	if err != nil || len(msgs) != 1 || msgs[0].Project != "projB" || msgs[0].Env != "prod" || msgs[0].Hop != "fs-node-1" {
		t.Fatalf("批次应落入覆盖后的租户 projB/prod: %+v err=%v", msgs, err)
	}
}

// TestGRPCSendTenantNotRegistered 未登记租户的批次直接拒绝（M12）。
func TestGRPCSendTenantNotRegistered(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	svc := NewGRPC(rt)
	if _, err := svc.Send(context.Background(), &ingestpb.Batch{
		AgentId: "kam-x", Project: "nope", Env: "nope",
		Sip: []*ingestpb.SipRecord{{CallId: "c1", TsMs: 1, Method: "INVITE", IsRequest: true}},
	}); err == nil {
		t.Fatal("未登记租户的批次应被拒绝")
	}
}

// TestHeartbeatCaptureDisabled 停止采集标记经心跳下发（M12）。
func TestHeartbeatCaptureDisabled(t *testing.T) {
	st := openTestStore(t)
	cfg := testServerConfig()
	cfg.Topology.Components = []config.Component{
		{Name: "known-proxy", Role: config.RoleSIPProxy, IPs: []string{"172.20.0.10"}},
	}
	rt := NewRuntime(st, cfg)
	svc := NewGRPC(rt)

	req := &ingestpb.HeartbeatReq{AgentId: "fs-node-1", Host: "host-a", Project: "default", Env: "default", Status: "capturing"}
	ack, err := svc.Heartbeat(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if ack.CaptureDisabled {
		t.Fatal("默认应未停采")
	}
	if _, err := st.SetAgentCaptureDisabled("default", "default", "fs-node-1", true); err != nil {
		t.Fatal(err)
	}
	ack, err = svc.Heartbeat(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !ack.CaptureDisabled {
		t.Fatal("停采后 HeartbeatAck 应下发 capture_disabled=true")
	}
	if _, err := st.SetAgentCaptureDisabled("default", "default", "fs-node-1", false); err != nil {
		t.Fatal(err)
	}
	ack, err = svc.Heartbeat(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if ack.CaptureDisabled {
		t.Fatal("恢复后 HeartbeatAck 应下发 capture_disabled=false")
	}
}
