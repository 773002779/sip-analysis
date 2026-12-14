package rules

import (
	"strings"
	"testing"

	"siptrace/internal/dialog"
	"siptrace/internal/rtp"
	"siptrace/internal/sip"
)

// hopView 构造单 hop 观测视图（brief 提供的最小构造，不带 Call-ID）。
func hopView(hop string, msgs []*sip.Message, streams []rtp.StreamStats) HopView {
	return HopView{Hop: hop, Call: &dialog.Call{State: dialog.StateEnded, Msgs: msgs}, Streams: streams}
}

// runRule 按 RuleID 执行注册表中的规则（返回 nil 表示未命中）。
func runRule(t *testing.T, id string, in Input) *Finding {
	t.Helper()
	for _, r := range registry {
		if r.ID == id {
			return r.Run(in)
		}
	}
	t.Fatalf("规则 %s 未注册", id)
	return nil
}

func TestHop01SignalingMissing(t *testing.T) {
	mk := func(method, cseq string) *sip.Message {
		return &sip.Message{Method: method, IsRequest: true, CSeqMethod: cseq}
	}
	k := hopView("kam1", []*sip.Message{mk("INVITE", "INVITE"), mk("BYE", "BYE")}, nil)
	f := hopView("fs1", []*sip.Message{mk("INVITE", "INVITE")}, nil) // BYE 未到 FS
	inp := Input{Call: &dialog.Call{State: dialog.StateEnded}, Hops: []HopView{k, f}}
	found := runRule(t, "R-HOP-01", inp)
	if found == nil || !strings.Contains(found.Text, "BYE") || !strings.Contains(found.Text, "fs1") {
		t.Fatalf("R-HOP-01=%+v", found)
	}
	if found.Severity != SeverityImportant {
		t.Fatalf("R-HOP-01 应为重要，got %q", found.Severity)
	}
	if len(found.Evidence) == 0 || found.Evidence[0].Type != "msg" ||
		!strings.Contains(found.Evidence[0].Ref, "hop:kam1") || !strings.Contains(found.Evidence[0].Ref, "fs1") {
		t.Fatalf("R-HOP-01 证据=%+v 应指向 hop 段", found.Evidence)
	}
}

func TestHop02MediaMissing(t *testing.T) {
	fwd := rtp.StreamStats{SrcIP: "10.0.0.1", SrcPort: 16384, DstIP: "10.0.0.2", DstPort: 20000, Packets: 100, LastTs: 300}
	rev := rtp.StreamStats{SrcIP: "10.0.0.2", SrcPort: 20000, DstIP: "10.0.0.1", DstPort: 16384, Packets: 100, LastTs: 300}
	inp := Input{
		Call: &dialog.Call{State: dialog.StateEnded},
		Hops: []HopView{hopView("kam1", nil, []rtp.StreamStats{fwd, rev}), hopView("fs1", nil, []rtp.StreamStats{fwd})},
	}
	found := runRule(t, "R-HOP-02", inp)
	if found == nil || !strings.Contains(found.Text, "kam1") || !strings.Contains(found.Text, "fs1") {
		t.Fatalf("R-HOP-02=%+v", found)
	}
	if found.Severity != SeverityCritical {
		t.Fatalf("R-HOP-02 应为严重，got %q", found.Severity)
	}
	if len(found.Evidence) == 0 || found.Evidence[0].Type != "stream" ||
		!strings.Contains(found.Evidence[0].Ref, "hop:kam1→fs1") {
		t.Fatalf("R-HOP-02 证据=%+v 应为 hop:kam1→fs1", found.Evidence)
	}
}

func TestHopRulesSingleHopSilent(t *testing.T) {
	inp := Input{Call: &dialog.Call{}, Hops: []HopView{hopView("kam1", nil, nil)}}
	if f := runRule(t, "R-HOP-01", inp); f != nil {
		t.Fatalf("单 hop 不应报 R-HOP-01: %+v", f)
	}
	if f := runRule(t, "R-HOP-02", inp); f != nil {
		t.Fatalf("单 hop 不应报 R-HOP-02: %+v", f)
	}
}

// TestHopRulesDuplicateHopViews 同一 hop 的多条视图（B2BUA 每成员一条）必须按
// DISTINCT hop 聚合：不得因 len(in.Hops) 大于 distinct hop 数而误报该 hop
// “未观测到”，也不得在同一 hop 的两条视图之间自比出媒体缺失。
func TestHopRulesDuplicateHopViews(t *testing.T) {
	mk := func(method, cseq string) *sip.Message {
		return &sip.Message{Method: method, IsRequest: true, CSeqMethod: cseq}
	}
	x := rtp.StreamStats{SrcIP: "10.0.0.1", SrcPort: 16384, DstIP: "10.0.0.2", DstPort: 20000, Packets: 100, LastTs: 300}
	v1 := hopView("fs1", []*sip.Message{mk("INVITE", "INVITE")}, []rtp.StreamStats{x})
	v1.Call.CallID = "a1"
	v2 := hopView("fs1", []*sip.Message{mk("INVITE", "INVITE")}, nil) // 同 hop 另一成员（无流）
	v2.Call.CallID = "b1"
	inp := Input{Call: &dialog.Call{State: dialog.StateEnded, CallID: "a1"}, Hops: []HopView{v1, v2}}

	f := runRule(t, "R-HOP-01", inp)
	if f != nil {
		if strings.Contains(f.Text, "fs1 未观测到") {
			t.Fatalf("同一 hop 多视图不应报告 fs1 缺失：%+v", f)
		}
		t.Fatalf("同一 hop 多视图不应报 R-HOP-01：%+v", f)
	}
	if f := runRule(t, "R-HOP-02", inp); f != nil {
		t.Fatalf("同一 hop 多视图不应自比出 R-HOP-02：%+v", f)
	}
}
