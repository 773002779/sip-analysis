package correlate

import "testing"

func TestGroupsB2BUASwap(t *testing.T) {
	calls := []Summary{
		{CallID: "a1", From: "sip:100@10.0.0.1", To: "sip:200@10.0.0.2", StartedAt: 1000, Hops: []string{"kam1"}},
		{CallID: "b1", From: "sip:200@10.0.0.2", To: "sip:100@10.0.0.1", StartedAt: 1200, Hops: []string{"fs1"}},
		{CallID: "c1", From: "sip:300@10.0.0.3", To: "sip:400@10.0.0.4", StartedAt: 5000, Hops: []string{"kam1"}},
	}
	gs := Groups(calls, 2000)
	if len(gs) != 2 {
		t.Fatalf("应 2 组，got %d: %+v", len(gs), gs)
	}
	if gs[0].GroupID != "a1" || len(gs[0].Members) != 2 {
		t.Fatalf("B2BUA 组=%+v", gs[0])
	}
	if gs[1].GroupID != "c1" || len(gs[1].Members) != 1 {
		t.Fatalf("单腿组=%+v", gs[1])
	}
}

func TestGroupsWindowAndSameHopRule(t *testing.T) {
	// 超出时间窗不合并
	if gs := Groups([]Summary{
		{CallID: "a", From: "sip:1@a", To: "sip:2@b", StartedAt: 1000, Hops: []string{"k"}},
		{CallID: "b", From: "sip:2@b", To: "sip:1@a", StartedAt: 9000, Hops: []string{"f"}},
	}, 2000); len(gs) != 2 {
		t.Fatalf("超窗不应合并：%+v", gs)
	}
	// 同一 hop 上出现互换对且互为唯一伙伴：canonical 部署（FS 一台 agent 同时
	// 观测 A/B 腿）必须能合组，旧的 sameHop 排除已放宽。
	if gs := Groups([]Summary{
		{CallID: "a", From: "sip:1@a", To: "sip:2@b", StartedAt: 1000, Hops: []string{"k"}},
		{CallID: "b", From: "sip:2@b", To: "sip:1@a", StartedAt: 1100, Hops: []string{"k"}},
	}, 2000); len(gs) != 1 {
		t.Fatalf("同一 hop 且互为唯一伙伴应合并：%+v", gs)
	}
	// 多个竞争互换候选（a 同时可配 b/c）：不满足唯一伙伴，保守不并。
	if gs := Groups([]Summary{
		{CallID: "a", From: "sip:1@a", To: "sip:2@b", StartedAt: 1000, Hops: []string{"k"}},
		{CallID: "b", From: "sip:2@b", To: "sip:1@a", StartedAt: 1100, Hops: []string{"k"}},
		{CallID: "c", From: "sip:2@b", To: "sip:1@a", StartedAt: 1200, Hops: []string{"k"}},
	}, 2000); len(gs) != 3 {
		t.Fatalf("多竞争候选不应合并：%+v", gs)
	}
}

// TestGroupsDeterministic 验证输入顺序不影响输出：组按 GroupID 升序，成员按
// (StartedAt, CallID) 升序，组 ID 恒取组内字典序最小的 Call-ID。
func TestGroupsDeterministic(t *testing.T) {
	calls := []Summary{
		{CallID: "b1", From: "sip:200@10.0.0.2", To: "sip:100@10.0.0.1", StartedAt: 1200, Hops: []string{"fs1"}},
		{CallID: "a1", From: "sip:100@10.0.0.1", To: "sip:200@10.0.0.2", StartedAt: 1000, Hops: []string{"kam1"}},
		{CallID: "c1", From: "sip:300@10.0.0.3", To: "sip:400@10.0.0.4", StartedAt: 5000, Hops: []string{"kam1"}},
	}
	reversed := []Summary{calls[2], calls[1], calls[0]}
	g1, g2 := Groups(calls, 2000), Groups(reversed, 2000)
	if len(g1) != len(g2) {
		t.Fatalf("组数不稳定：%d vs %d", len(g1), len(g2))
	}
	for i := range g1 {
		if g1[i].GroupID != g2[i].GroupID || len(g1[i].Members) != len(g2[i].Members) {
			t.Fatalf("组 %d 不稳定：%+v vs %+v", i, g1[i], g2[i])
		}
		for j := range g1[i].Members {
			if g1[i].Members[j].CallID != g2[i].Members[j].CallID {
				t.Fatalf("组 %d 成员 %d 不稳定：%q vs %q", i, j,
					g1[i].Members[j].CallID, g2[i].Members[j].CallID)
			}
		}
	}
	if g1[0].GroupID != "a1" || g1[0].Members[0].CallID != "a1" || g1[0].Members[1].CallID != "b1" {
		t.Fatalf("最早起始者应为组 ID 且成员有序：%+v", g1[0])
	}
}

// TestGroupsB2BUASameDirectionFSRewrite 覆盖 FreeSWITCH B2BUA：B 腿保留
// 主被叫用户，只把 From 的 host 改成 FS 自己的地址、To 加注册端口。
// 这不是 URI 互换，但属于同一呼叫的两条腿。
func TestGroupsB2BUASameDirectionFSRewrite(t *testing.T) {
	calls := []Summary{
		{CallID: "a-leg", From: "sip:1001@172.20.0.10", To: "sip:1002@172.20.0.10", StartedAt: 1000, Hops: []string{"ua-a"}},
		{CallID: "b-leg", From: "sip:1001@172.20.0.20", To: "sip:1002@172.20.0.10:5060", StartedAt: 1300, Hops: []string{"ua-b"}},
	}
	gs := Groups(calls, 2000)
	if len(gs) != 1 || len(gs[0].Members) != 2 {
		t.Fatalf("FS B2BUA 同向改写应合组：%+v", gs)
	}
	if gs[0].GroupID != "a-leg" { // 字典序最小
		t.Fatalf("GroupID=%q", gs[0].GroupID)
	}
}

// TestGroupsSameDirectionSameHostNotGrouped：同一终端对同一被叫的快速重试
// 用户部分相同、host 也相同，不能当成 B2BUA 合组。
func TestGroupsSameDirectionSameHostNotGrouped(t *testing.T) {
	calls := []Summary{
		{CallID: "try1", From: "sip:1001@172.20.0.10", To: "sip:1002@172.20.0.10", StartedAt: 1000, Hops: []string{"ua-a"}},
		{CallID: "try2", From: "sip:1001@172.20.0.10", To: "sip:1002@172.20.0.10", StartedAt: 1500, Hops: []string{"ua-a"}},
	}
	if gs := Groups(calls, 2000); len(gs) != 2 {
		t.Fatalf("同 host 重试不应合组：%+v", gs)
	}
}

// TestGroupsSameDirectionToHostOnly：只有 To 的 host 被改写（例如被叫注册在
// 另一个网段/端口）也应能合组。
func TestGroupsSameDirectionToHostOnly(t *testing.T) {
	calls := []Summary{
		{CallID: "a", From: "sip:1001@fs.example", To: "sip:1002@fs.example", StartedAt: 1000},
		{CallID: "b", From: "sip:1001@fs.example", To: "sip:1002@172.21.0.3:5060", StartedAt: 1100},
	}
	if gs := Groups(calls, 2000); len(gs) != 1 {
		t.Fatalf("To host 改写应合组：%+v", gs)
	}
}

// TestGroupsSameDirectionAmbiguous：一个 A 腿同时能配两条同向 B 腿时，
// 不满足“互为唯一伙伴”，保守不并。
func TestGroupsSameDirectionAmbiguous(t *testing.T) {
	calls := []Summary{
		{CallID: "a", From: "sip:1@10.0.0.1", To: "sip:2@10.0.0.2", StartedAt: 1000},
		{CallID: "b", From: "sip:1@10.0.0.9", To: "sip:2@10.0.0.2", StartedAt: 1100},
		{CallID: "c", From: "sip:1@10.0.0.8", To: "sip:2@10.0.0.2", StartedAt: 1200},
	}
	if gs := Groups(calls, 2000); len(gs) != 3 {
		t.Fatalf("多候选同向腿不应合组：%+v", gs)
	}
}

func TestSplitURI(t *testing.T) {
	cases := []struct{ in, user, host string }{
		{"sip:1001@172.20.0.10", "1001", "172.20.0.10"},
		{"sip:1001@172.20.0.10:5060", "1001", "172.20.0.10"},
		{"sip:1002@172.21.0.3:5060;transport=udp", "1002", "172.21.0.3"},
		{"sips:Alice@EXAMPLE.com", "alice", "example.com"},
		{"tel:+8613800000000", "", "+8613800000000"},
		{"sip:[::1]:5060", "", "::1"},
	}
	for _, c := range cases {
		u, h := splitURI(c.in)
		if u != c.user || h != c.host {
			t.Errorf("splitURI(%q)=(%q,%q)，期望 (%q,%q)", c.in, u, h, c.user, c.host)
		}
	}
}

func TestGroupsIDLexicographic(t *testing.T) {
	calls := []Summary{
		{CallID: "z9", From: "sip:100@10.0.0.1", To: "sip:200@10.0.0.2", StartedAt: 1000, Hops: []string{"kam1"}},
		{CallID: "a1", From: "sip:200@10.0.0.2", To: "sip:100@10.0.0.1", StartedAt: 1100, Hops: []string{"fs1"}},
	}
	gs := Groups(calls, 2000)
	if len(gs) != 1 {
		t.Fatalf("应合并为 1 组，got %+v", gs)
	}
	if gs[0].GroupID != "a1" {
		t.Fatalf("组 ID 应取字典序最小（a1），got %q", gs[0].GroupID)
	}
	// 成员仍按 (StartedAt, CallID) 输出：z9 起始更早。
	if len(gs[0].Members) != 2 || gs[0].Members[0].CallID != "z9" || gs[0].Members[1].CallID != "a1" {
		t.Fatalf("成员顺序=%+v", gs[0].Members)
	}
}
