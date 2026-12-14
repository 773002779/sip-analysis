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

// reqMsg 构造已解析的请求消息（跨 hop 测试用）。
func reqMsg(method, cseq string) *sip.Message {
	return &sip.Message{Method: method, IsRequest: true, CSeqMethod: cseq}
}

// callWithID 构造带 Call-ID 的通话状态（视图作用域测试用）。
func callWithID(id string) *dialog.Call {
	return &dialog.Call{State: dialog.StateEnded, CallID: id}
}

// viewWithID 构造带 Call-ID 的 hop 视图。
func viewWithID(hop, callID string, msgs []*sip.Message) HopView {
	v := hopView(hop, msgs, nil)
	v.Call.CallID = callID
	return v
}

var (
	inviteByeMsgs  = []*sip.Message{reqMsg("INVITE", "INVITE"), reqMsg("BYE", "BYE")}
	inviteOnlyMsgs = []*sip.Message{reqMsg("INVITE", "INVITE")}
)

// TestHop01ResponseOnlyHopSilent：采集可见性产物不是丢失证据。某 hop 的视图
// 只有响应（最早消息不是 INVITE 请求）或 Call.Msgs 为空时，收尾引擎仍会产出
// 非空 Call；该 hop 必须同时从"预期 hop 集"与比较两侧排除，不得报每个请求
// 都在此 hop 缺失。
func TestHop01ResponseOnlyHopSilent(t *testing.T) {
	cases := map[string][]*sip.Message{
		"只有响应": {
			{Method: "INVITE", IsRequest: false, CSeqMethod: "INVITE"},
			{Method: "BYE", IsRequest: false, CSeqMethod: "BYE"},
		},
		"空 Msgs": nil,
	}
	for name, fsMsgs := range cases {
		t.Run(name, func(t *testing.T) {
			inp := Input{
				Call: &dialog.Call{State: dialog.StateEnded},
				Hops: []HopView{
					hopView("kam1", inviteByeMsgs, nil),
					hopView("fs1", fsMsgs, nil), // 无请求：不能作为"预期 hop"
				},
			}
			if f := runRule(t, "R-HOP-01", inp); f != nil {
				t.Fatalf("无请求的 hop 不应计入预期 hop / 不应报缺失：%+v", f)
			}
		})
	}
}

// TestHop01CallIDScoping 钉住视图作用域：跨 hop 比较只在同一 Call-ID 的视图
// 之间进行。若 hopViewsForCall 的作用域被移除，B2BUA 子测试会报
// "BYE 在 kam1 观测到、fs1 未观测到"式假阳性而失败。
func TestHop01CallIDScoping(t *testing.T) {
	t.Run("同 Call-ID 跨 hop 仍比较", func(t *testing.T) {
		inp := Input{Call: callWithID("c1"), Hops: []HopView{
			viewWithID("kam1", "c1", inviteByeMsgs),
			viewWithID("fs1", "c1", inviteOnlyMsgs), // BYE 未到 FS
		}}
		f := runRule(t, "R-HOP-01", inp)
		if f == nil || !strings.Contains(f.Text, "BYE") || !strings.Contains(f.Text, "fs1") {
			t.Fatalf("同 Call-ID 跨 hop 应报 BYE 缺失于 fs1：%+v", f)
		}
	})

	t.Run("B2BUA 对端腿不比较", func(t *testing.T) {
		// a1@kam1 是本通话腿（INVITE+BYE）；b1@fs1 是对端腿（另一通话，
		// 只有 INVITE）。按 Call-ID 收窄后仅剩 kam1 一个 hop，必须静默——
		// 否则对端腿的 INVITE 会让 BYE "看起来"在本通话的 fs1 缺失。
		inp := Input{Call: callWithID("a1"), Hops: []HopView{
			viewWithID("kam1", "a1", inviteByeMsgs),
			viewWithID("fs1", "b1", inviteOnlyMsgs),
		}}
		if f := runRule(t, "R-HOP-01", inp); f != nil {
			t.Fatalf("B2BUA 对端腿不应参与本通话比较：%+v", f)
		}
	})

	t.Run("同 hop 不同 Call-ID 不比较", func(t *testing.T) {
		inp := Input{Call: callWithID("a1"), Hops: []HopView{
			viewWithID("fs1", "a1", inviteByeMsgs),
			viewWithID("fs1", "b1", inviteOnlyMsgs),
		}}
		if f := runRule(t, "R-HOP-01", inp); f != nil {
			t.Fatalf("同一 hop 的不同 Call-ID 视图不应互相补/缺：%+v", f)
		}
	})

	t.Run("同 hop 同 Call-ID 多视图取并集", func(t *testing.T) {
		// fs1 两条同 Call-ID 视图：一条 INVITE+BYE、一条仅 INVITE。BYE
		// 在该 hop 已观测到（并集），不得报告 fs1 缺失。
		inp := Input{Call: callWithID("c1"), Hops: []HopView{
			viewWithID("kam1", "c1", inviteByeMsgs),
			viewWithID("fs1", "c1", inviteByeMsgs),
			viewWithID("fs1", "c1", inviteOnlyMsgs),
		}}
		if f := runRule(t, "R-HOP-01", inp); f != nil {
			t.Fatalf("同 hop 同 Call-ID 多视图应取并集：%+v", f)
		}
	})
}

// TestHopViewsForCallScoping 聚焦 hopViewsForCall 的回退边界。
func TestHopViewsForCallScoping(t *testing.T) {
	t.Run("有 ID 但无匹配返回 nil", func(t *testing.T) {
		inp := Input{Call: callWithID("c1"), Hops: []HopView{
			viewWithID("kam1", "a1", inviteByeMsgs),
			viewWithID("fs1", "b1", inviteOnlyMsgs),
		}}
		if got := hopViewsForCall(inp); got != nil {
			t.Fatalf("无匹配 Call-ID 应返回 nil（不得回退全量），got %d 条", len(got))
		}
	})
	t.Run("全部视图无 Call-ID 保留全量回退", func(t *testing.T) {
		inp := Input{Call: callWithID("c1"), Hops: []HopView{
			hopView("kam1", inviteByeMsgs, nil),
			hopView("fs1", inviteOnlyMsgs, nil),
		}}
		if got := hopViewsForCall(inp); len(got) != 2 {
			t.Fatalf("ID-less 旧数据/裸构造应保留全量回退，got %d 条", len(got))
		}
	})
	t.Run("通话无 Call-ID 时返回全量", func(t *testing.T) {
		inp := Input{Call: &dialog.Call{}, Hops: []HopView{
			viewWithID("kam1", "a1", inviteByeMsgs),
			viewWithID("fs1", "b1", inviteOnlyMsgs),
		}}
		if got := hopViewsForCall(inp); len(got) != 2 {
			t.Fatalf("通话无 Call-ID 无法收敛时应返回全量，got %d 条", len(got))
		}
	})
}
