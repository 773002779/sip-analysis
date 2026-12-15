package topology

import (
	"strings"
	"testing"

	"siptrace/internal/config"
	"siptrace/internal/store"
)

func labInventory() *Inventory {
	return NewInventory([]config.Component{
		{Name: "ua-a", Role: "endpoint", IPs: []string{"10.0.0.1"}},
		{Name: "kamailio", Role: "sip-proxy", IPs: []string{"10.0.0.2"}},
		{Name: "freeswitch", Role: "b2bua", IPs: []string{"10.0.0.3"}},
		{Name: "rtpengine", Role: "media-relay", IPs: []string{"10.0.0.4"}},
	})
}

func TestInventoryLookup(t *testing.T) {
	inv := labInventory()
	if got := inv.NodeID("10.0.0.1"); got != "ua-a" {
		t.Fatalf("IP 应映射组件名: %q", got)
	}
	if got := inv.NodeID("9.9.9.9"); got != "9.9.9.9" {
		t.Fatalf("未登记 IP 应原样返回: %q", got)
	}
	if got := inv.NodeID(""); got != "" {
		t.Fatalf("空 IP 应返回空: %q", got)
	}
	if inv.Role("kamailio") != config.RoleSIPProxy {
		t.Fatalf("角色查询异常: %q", inv.Role("kamailio"))
	}
	if inv.Role("nosuch") != RoleUnknown {
		t.Fatal("未知组件应为 unknown")
	}
	if inv.MediaCapable("kamailio") {
		t.Fatal("sip-proxy 不应参与媒体比较")
	}
	if !inv.MediaCapable("rtpengine") {
		t.Fatal("media-relay 应参与媒体比较")
	}
	if !inv.MediaCapable("nosuch") {
		t.Fatal("未知角色保持旧行为（参与）")
	}
	if !inv.IsRelayIP("10.0.0.4") {
		t.Fatal("rtpengine IP 属中继白名单")
	}
	if inv.IsRelayIP("10.0.0.1") {
		t.Fatal("endpoint IP 不属中继白名单")
	}
}

func TestBuildNodesEdgesAndProblem(t *testing.T) {
	inv := labInventory()
	msgs := []store.MsgRow{
		{CallID: "c1", Ts: 100, Method: "INVITE", IsRequest: true, SrcIP: "10.0.0.1", Hop: "kamailio"},
		{CallID: "c1", Ts: 150, Method: "INVITE", IsRequest: true, SrcIP: "10.0.0.2", Hop: "freeswitch"},
		{CallID: "c1", Ts: 200, Status: "200 OK", SrcIP: "10.0.0.3", Hop: "freeswitch"},
	}
	streams := []store.StreamRow{
		{CallID: "c1", SrcIP: "10.0.0.4", DstIP: "10.0.0.1", Packets: 90, Lost: 10, FirstTs: 300, LastTs: 900},
		{CallID: "c1", SrcIP: "10.0.0.4", DstIP: "10.0.0.1", Packets: 5, FirstTs: 300, LastTs: 900}, // 同向聚合
	}
	findings := []FindingRef{
		{RuleID: "R-MEDIA-03", Hop: "ua-b", PeerHop: "rtpengine", SrcIP: "10.0.0.4", DstIP: "10.0.0.1",
			Segment: "rtpengine→ua-b", Problem: true},
	}
	g := Build(inv, msgs, nil, streams, findings)

	if len(g.Nodes) != 4 { // ua-a, kamailio, freeswitch, rtpengine
		t.Fatalf("节点数异常: %+v", g.Nodes)
	}
	// 首条消息同时触及 ua-a/kamailio（tie=100ms），按名字序稳定排序；
	// 全部节点入序且顺序确定即可（横向布局依据）。
	if len(g.Order) != 4 || g.Order[2] != "freeswitch" || g.Order[3] != "rtpengine" {
		t.Fatalf("节点顺序异常: %v", g.Order)
	}
	if len(g.Signaling) != 2 { // ua-a→kamailio 与 kamailio→freeswitch（freeswitch 自采集点跳过）
		t.Fatalf("信令边数异常: %+v", g.Signaling)
	}
	if g.Signaling[0].From != "ua-a" || g.Signaling[0].To != "kamailio" || g.Signaling[0].Count != 1 {
		t.Fatalf("信令边内容异常: %+v", g.Signaling[0])
	}
	if len(g.Media) != 1 { // 双向两条中只有 rtpengine→ua-a（同向聚合一条）
		t.Fatalf("媒体边数异常: %+v", g.Media)
	}
	if g.Media[0].Packets != 95 || g.Media[0].Lost != 10 {
		t.Fatalf("媒体边聚合异常: %+v", g.Media[0])
	}
	if !g.Media[0].Problem {
		t.Fatalf("问题结论对应媒体边应标红: %+v", g.Media[0])
	}
	var uaNode *Node
	for i := range g.Nodes {
		if g.Nodes[i].ID == "ua-a" {
			uaNode = &g.Nodes[i]
		}
	}
	if uaNode == nil || !uaNode.Problem {
		t.Fatalf("问题节点应标红: %+v", g.Nodes)
	}
}

func TestBuildLadderDedupByObserver(t *testing.T) {
	inv := labInventory()
	msgs := []store.MsgRow{
		// 发送方自己的采集点（src 组件 == hop）不出阶梯事件：由下一跳补上。
		{CallID: "c1", Ts: 100, Method: "INVITE", IsRequest: true, SrcIP: "10.0.0.1", Hop: "ua-a"},
		{CallID: "c1", Ts: 110, Method: "INVITE", IsRequest: true, SrcIP: "10.0.0.1", Hop: "kamailio"},
		{CallID: "c1", Ts: 200, Status: "200 OK", SrcIP: "10.0.0.3", Hop: "freeswitch"}, // 自采集点：跳过
		{CallID: "c1", Ts: 260, Status: "200 OK", SrcIP: "10.0.0.3", Hop: "kamailio"},    // 回程观测：成事件
	}
	l := BuildLadder(inv, msgs, nil)
	// 发送方自己的采集点（src 组件 == hop）不产出事件：由下一跳的观测补上。
	if len(l.Events) != 2 {
		t.Fatalf("只应保留跨组件观测: %+v", l.Events)
	}
	if l.Events[0].From != "ua-a" || l.Events[0].To != "kamailio" || l.Events[0].Label != "INVITE" {
		t.Fatalf("事件内容异常: %+v", l.Events[0])
	}
	if l.Events[1].From != "freeswitch" || l.Events[1].To != "kamailio" || l.Events[1].Label != "200 OK" {
		t.Fatalf("回程事件内容异常: %+v", l.Events[1])
	}
	if l.DurationMs != 150 { // 事件跨度 110..260
		t.Fatalf("时长异常: %d", l.DurationMs)
	}
}

func TestBuildCoverage(t *testing.T) {
	comps := []config.Component{
		{Name: "ua-a", Role: "endpoint", IPs: []string{"10.0.0.1"}},
		{Name: "kamailio", Role: "sip-proxy", IPs: []string{"10.0.0.10"}},
		{Name: "ua-b", Role: "endpoint", IPs: []string{"10.0.0.2"}},
	}
	// 部分采集：只有 kamailio 有 agent，本通话也只观测到它。
	cov := BuildCoverage(comps, []string{"kamailio"}, []string{"kamailio"})
	if len(cov.Expected) != 3 || len(cov.Collecting) != 1 || cov.Collecting[0] != "kamailio" {
		t.Fatalf("覆盖面字段异常: %+v", cov)
	}
	if len(cov.Missing) != 2 || cov.Missing[0] != "ua-a" || cov.Missing[1] != "ua-b" {
		t.Fatalf("未采集组件异常: %v", cov.Missing)
	}
	if !strings.Contains(cov.Text, "1/3") || !strings.Contains(cov.Text, "未采集") {
		t.Fatalf("覆盖面文本异常: %q", cov.Text)
	}
	note := cov.UncoveredNote()
	if !strings.Contains(note, "未发现故障") || !strings.Contains(note, "不在判定范围") {
		t.Fatalf("未覆盖说明异常: %q", note)
	}
	// 全覆盖：无 Missing、无说明，文本声明全链路已采集。
	cov = BuildCoverage(comps, []string{"ua-a", "kamailio", "ua-b"}, []string{"ua-a", "kamailio"})
	if len(cov.Missing) != 0 || cov.UncoveredNote() != "" {
		t.Fatalf("全覆盖不应有缺口: %+v", cov)
	}
	if !strings.Contains(cov.Text, "3 个组件均已采集") {
		t.Fatalf("全覆盖文本异常: %q", cov.Text)
	}
	// 无拓扑清单：不产出覆盖语义。
	if cov := BuildCoverage(nil, []string{"x"}, []string{"x"}); cov.Text != "" || cov.UncoveredNote() != "" {
		t.Fatalf("空清单不应产出覆盖文本: %+v", cov)
	}
}
