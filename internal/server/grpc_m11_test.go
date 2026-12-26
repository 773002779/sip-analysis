package server

import (
	"context"
	"testing"
	"time"

	"siptrace/internal/config"
	"siptrace/internal/ingestpb"
	"siptrace/internal/rules"
	"siptrace/internal/store"
)

func TestSingleAgentMultiComponentIngestHeartbeatAndRuleOverride(t *testing.T) {
	st := openTestStore(t)
	cfg := testServerConfig()
	cfg.Topology.Components = []config.Component{
		{Name: "kamailio", Role: config.RoleSIPProxy, IPs: []string{"172.20.0.10"}, SIPPorts: []int{5060}, AgentID: "host-all-1"},
		{Name: "freeswitch", Role: config.RoleB2BUA, IPs: []string{"172.20.0.10"}, SIPPorts: []int{5080}, AgentID: "host-all-1"},
		{Name: "rtpengine", Role: config.RoleMediaRelay, IPs: []string{"172.20.0.11"}, AgentID: "host-all-1"},
	}
	rt := NewRuntime(st, cfg)
	svc := NewGRPC(rt)

	// 1. 单 Agent 上报心跳：收到服务端下发的 3 个组件分流规则
	ack, err := svc.Heartbeat(context.Background(), &ingestpb.HeartbeatReq{
		AgentId: "host-all-1", Host: "host-prod", Project: "default", Env: "default",
		Iface: "any", Status: "capturing", LocalIps: []string{"172.20.0.10", "172.20.0.11"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(ack.AssignedComponents) != 3 {
		t.Fatalf("应下发 3 个组件分流规则，got %d: %+v", len(ack.AssignedComponents), ack.AssignedComponents)
	}

	// 2. 单物理 Agent host-all-1 上报同一通话分别属于 kamailio 与 freeswitch 的 SIP + rtpengine 媒体流
	now := time.Now().UnixMilli()
	raw404 := "SIP/2.0 404 Not Found\r\nVia: SIP/2.0/UDP 172.20.0.10:5080;branch=z9hG4bK1\r\nFrom: <sip:1001@demo>;tag=1\r\nTo: <sip:1002@demo>;tag=2\r\nCall-ID: call-multi-1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
	rawInv := "INVITE sip:1002@172.20.0.10:5080 SIP/2.0\r\nVia: SIP/2.0/UDP 172.20.0.10:5060;branch=z9hG4bK0\r\nFrom: <sip:1001@demo>;tag=0\r\nTo: <sip:1002@demo>\r\nCall-ID: call-multi-1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"

	if _, err := svc.Send(context.Background(), &ingestpb.Batch{
		AgentId: "host-all-1", Host: "host-prod", Project: "default", Env: "default",
		Sip: []*ingestpb.SipRecord{
			{CallId: "call-multi-1", TsMs: now, Method: "INVITE", IsRequest: true, SrcIp: "172.20.0.1", DstIp: "172.20.0.10", DstPort: 5060, Raw: rawInv, Component: "kamailio"},
			{CallId: "call-multi-1", TsMs: now + 20, Method: "INVITE", IsRequest: true, SrcIp: "172.20.0.10", DstIp: "172.20.0.10", DstPort: 5080, Raw: rawInv, Component: "freeswitch"},
			{CallId: "call-multi-1", TsMs: now + 40, Status: "404 Not Found", IsRequest: false, SrcIp: "172.20.0.10", DstIp: "172.20.0.10", DstPort: 5060, Raw: raw404, Component: "kamailio"},
		},
		Streams: []*ingestpb.StreamDelta{
			{SrcIp: "172.20.0.11", DstIp: "172.20.0.1", SrcPort: 16384, DstPort: 20000, Ssrc: 1234, Packets: 100, Lost: 0, Component: "rtpengine"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	msgs, err := st.ListMsgsByCall("call-multi-1")
	if err != nil || len(msgs) != 3 {
		t.Fatalf("应落库 3 条分组件信令: %+v err=%v", msgs, err)
	}
	hops := map[string]int{}
	for _, m := range msgs {
		hops[m.Hop]++
	}
	if hops["kamailio"] != 2 || hops["freeswitch"] != 1 {
		t.Fatalf("信令应按组件分别落 hop: %+v", hops)
	}

	// 3. 覆盖度应把 3 个组件全部计为已采集（即使只部署了 1 个物理 Agent）
	cov := rt.coverageOf("default", "default", []rules.HopView{{Hop: "kamailio"}, {Hop: "freeswitch"}})
	if cov == nil || len(cov.Missing) != 0 || len(cov.Collecting) != 3 {
		t.Fatalf("单 Agent 托管 3 组件应全覆盖: %+v", cov)
	}

	// 4. 规则知识库覆盖停用 R-SIG-02 后，收尾评估应跳过 R-SIG-02
	if err := rt.FinalizeNow("call-multi-1"); err != nil {
		t.Fatal(err)
	}
	_, _, _, _, findingsBefore, err := st.CallFull("call-multi-1")
	if err != nil {
		t.Fatal(err)
	}
	hasSIG02 := false
	for _, f := range findingsBefore {
		if f.RuleID == "R-SIG-02" {
			hasSIG02 = true
		}
	}
	if !hasSIG02 {
		t.Fatalf("停用前 404 通话应命中 R-SIG-02: %+v", findingsBefore)
	}

	if _, err := st.UpsertRuleKB(store.KBEntry{
		Project: "default", BuiltinID: "R-SIG-02", Enabled: false,
	}); err != nil {
		t.Fatal(err)
	}
	if err := rt.FinalizeNow("call-multi-1"); err != nil {
		t.Fatal(err)
	}
	_, _, _, _, findingsAfter, err := st.CallFull("call-multi-1")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findingsAfter {
		if f.RuleID == "R-SIG-02" {
			t.Fatalf("停用 R-SIG-02 后收尾不应再产出 R-SIG-02: %+v", findingsAfter)
		}
	}
}
