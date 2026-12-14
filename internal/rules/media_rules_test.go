package rules

import (
	"testing"

	"siptrace/internal/media"
	"siptrace/internal/rtp"
	"siptrace/internal/sip"
)

// mkAnsweredInput 用状态机真实构造已应答通话输入（R-MEDIA-04 用）：
// INVITE + 200 OK → StateAnswered（复用 signal_test.go 的 mkInput）。
func mkAnsweredInput() Input {
	return mkInput(
		&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "m4", Ts: 0},
		&sip.Message{Status: "200 OK", CSeqMethod: "INVITE", CallID: "m4", Ts: 100},
	)
}

// mkRingingInput INVITE + 180 → StateRinging（R-MEDIA-04 负例用）。
func mkRingingInput() Input {
	return mkInput(
		&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "m4n", Ts: 0},
		&sip.Message{Status: "180 Ringing", CSeqMethod: "INVITE", CallID: "m4n", Ts: 100},
	)
}

// LegsForUnknown 返回一条腿（其流方向有一方为空以触发未知流判定）。
func LegsForUnknown() []media.LegRow {
	return []media.LegRow{{CallID: "c", LocalEP: "a:1", RemoteEP: "b:2"}}
}

func TestMediaRules(t *testing.T) {
	tests := []struct {
		name string
		in   Input
		want []string
	}{
		// R-MEDIA-01 高丢包：10/100 = 10% > 5% 且包数 ≥50
		{"高丢包", Input{Streams: []rtp.StreamStats{{
			SrcIP: "a", DstIP: "b", Packets: 100, Lost: 10,
		}}}, []string{"R-MEDIA-01"}},
		{"低丢包不报", Input{Streams: []rtp.StreamStats{{
			Packets: 100, Lost: 1,
		}}}, nil},
		// R-MEDIA-02 高抖动（阈值 50ms）
		{"高抖动", Input{Streams: []rtp.StreamStats{{
			SrcIP: "a", DstIP: "b", Packets: 100, MaxJitterMs: 200,
		}}}, []string{"R-MEDIA-02"}},
		// 50ms 阈值下 60ms 应命中（旧 150ms 校准值下不命中）
		{"抖动 60ms 超阈值", Input{Streams: []rtp.StreamStats{{
			Packets: 100, MaxJitterMs: 60,
		}}}, []string{"R-MEDIA-02"}},
		{"抖动低于阈值不报", Input{Streams: []rtp.StreamStats{{
			Packets: 100, MaxJitterMs: 40,
		}}}, nil},
		// R-MEDIA-03 单向语音：forward 有带包流，reverse 无
		{"单向语音", Input{
			Legs:    []media.LegRow{{CallID: "c", LocalEP: "a:1", RemoteEP: "b:2"}},
			Streams: []rtp.StreamStats{{SrcIP: "a", SrcPort: 1, DstIP: "b", DstPort: 2, Packets: 50}},
		}, []string{"R-MEDIA-03"}},
		{"双向流不报", Input{
			Legs: []media.LegRow{{CallID: "c", LocalEP: "a:1", RemoteEP: "b:2"}},
			Streams: []rtp.StreamStats{
				{SrcIP: "a", SrcPort: 1, DstIP: "b", DstPort: 2, Packets: 50},
				{SrcIP: "b", SrcPort: 2, DstIP: "a", DstPort: 1, Packets: 50},
			},
		}, nil},
		// R-MEDIA-04 无媒体流：已应答 + 有腿 + 无流
		{"无媒体流", Input{
			Call: mkAnsweredInput().Call,
			Legs: []media.LegRow{{CallID: "c", LocalEP: "a:1", RemoteEP: "b:2"}},
		}, []string{"R-MEDIA-04"}},
		// 有任意流（即使端点与腿不精确相等，如 NAT 改写）即视为媒体存在
		{"有流即非无媒体", Input{
			Call: mkAnsweredInput().Call,
			Legs: []media.LegRow{{CallID: "c", LocalEP: "a:1", RemoteEP: "b:2"}},
			Streams: []rtp.StreamStats{{
				SrcIP: "9.9.9.9", SrcPort: 9, DstIP: "b", DstPort: 2, Packets: 5,
			}},
		}, nil},
		{"无媒体流未应答不报", Input{
			Call: mkRingingInput().Call,
			Legs: []media.LegRow{{CallID: "c", LocalEP: "a:1", RemoteEP: "b:2"}},
		}, nil},
		// R-MEDIA-05 编解码不匹配（offer/answer 均非空且不同）
		{"编解码不匹配", Input{
			Legs: []media.LegRow{{CallID: "c", LocalEP: "a:1", RemoteEP: "b:2",
				OfferCodec: "PCMA/8000", AnswerCodec: "PCMU/8000"}},
		}, []string{"R-MEDIA-05"}},
		{"编解码一致不报", Input{
			Legs: []media.LegRow{{CallID: "c", LocalEP: "a:1", RemoteEP: "b:2",
				OfferCodec: "PCMA/8000", AnswerCodec: "PCMA/8000"}},
		}, nil},
		// 空值守卫：answer 侧无 rtpmap（Task 4 已知问题）不应误报
		{"编解码空值不报", Input{
			Legs: []media.LegRow{{CallID: "c", LocalEP: "a:1", RemoteEP: "b:2",
				OfferCodec: "PCMA/8000", AnswerCodec: ""}},
		}, nil},
		// R-MEDIA-06 未知流：流两端都不触碰任何腿端点
		{"未知流", Input{Streams: []rtp.StreamStats{{
			SrcIP: "9.9.9.9", SrcPort: 9, DstIP: "8.8.8.8", DstPort: 8, Packets: 5,
		}}, Legs: LegsForUnknown()}, []string{"R-MEDIA-06"}},
		// NAT 改写流：目的端点仍是腿端点 → 已知（由 R-NAT-02 覆盖，不重复报未知流）
		{"NAT 流触碰腿端点不报未知", Input{Streams: []rtp.StreamStats{{
			SrcIP: "9.9.9.9", SrcPort: 9, DstIP: "b", DstPort: 2, Packets: 5,
		}}, Legs: LegsForUnknown()}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := evalSubset(tt.in, "R-MEDIA")
			if len(got) != len(tt.want) {
				t.Fatalf("got %d 条 %v, want %v", len(got), ids(got), tt.want)
			}
			for i, id := range tt.want {
				if got[i].RuleID != id {
					t.Errorf("got[%d]=%s want %s", i, got[i].RuleID, id)
				}
			}
		})
	}
}

// TestMediaFindingDetails 钉住简报规定的文本/级别/置信度/证据引用格式。
func TestMediaFindingDetails(t *testing.T) {
	tests := []struct {
		name     string
		in       Input
		ruleID   string
		wantText string
		wantSev  string
		wantConf float64
		wantEv   []Evidence // 期望证据（Type+Ref 逐一比对）
	}{
		{"R-MEDIA-01 详情", Input{Streams: []rtp.StreamStats{{
			SrcIP: "a", DstIP: "b", Packets: 100, Lost: 10,
		}}},
			"R-MEDIA-01", "RTP 丢包率 10%（10/100）", SeverityImportant, 0.9,
			[]Evidence{{Type: "stream", Ref: "s:0"}}},
		{"R-MEDIA-01 丢包超 15% 升严重", Input{Streams: []rtp.StreamStats{{
			SrcIP: "a", DstIP: "b", Packets: 100, Lost: 20,
		}}},
			"R-MEDIA-01", "RTP 丢包率 20%（20/100）", SeverityCritical, 0.9,
			[]Evidence{{Type: "stream", Ref: "s:0"}}},
		{"R-MEDIA-02 详情", Input{Streams: []rtp.StreamStats{{
			SrcIP: "a", DstIP: "b", Packets: 100, MaxJitterMs: 200,
		}}},
			"R-MEDIA-02", "抖动峰值 200ms", SeverityImportant, 0.85,
			[]Evidence{{Type: "stream", Ref: "s:0"}}},
		{"R-MEDIA-03 详情", Input{
			Legs:    []media.LegRow{{CallID: "c", LocalEP: "a:1", RemoteEP: "b:2"}},
			Streams: []rtp.StreamStats{{SrcIP: "a", SrcPort: 1, DstIP: "b", DstPort: 2, Packets: 50}},
		},
			"R-MEDIA-03", "媒体腿单向（无反向流）", SeverityCritical, 0.9,
			[]Evidence{{Type: "stream", Ref: "s:0"}}},
		{"R-MEDIA-04 详情", Input{
			Call: mkAnsweredInput().Call,
			Legs: []media.LegRow{{CallID: "c", LocalEP: "a:1", RemoteEP: "b:2"}},
		},
			"R-MEDIA-04", "协商成功但无 RTP 流", SeverityCritical, 0.9,
			[]Evidence{{Type: "leg", Ref: "l:0"}}},
		{"R-MEDIA-05 详情", Input{
			Legs: []media.LegRow{{CallID: "c", LocalEP: "a:1", RemoteEP: "b:2",
				OfferCodec: "PCMA/8000", AnswerCodec: "PCMU/8000"}},
		},
			"R-MEDIA-05", "编解码不一致 offer/answer", SeverityImportant, 0.85,
			[]Evidence{{Type: "leg", Ref: "l:0"}}},
		{"R-MEDIA-06 详情", Input{
			Legs:    LegsForUnknown(),
			Streams: []rtp.StreamStats{{SrcIP: "9.9.9.9", SrcPort: 9, DstIP: "8.8.8.8", DstPort: 8, Packets: 5}},
		},
			"R-MEDIA-06", "未关联到任何通话的 RTP 流", SeverityInfo, 0.6,
			[]Evidence{{Type: "stream", Ref: "s:0"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got *Finding
			for _, f := range evalSubset(tt.in, "R-MEDIA") {
				if f.RuleID == tt.ruleID {
					got = &f
					break
				}
			}
			if got == nil {
				t.Fatalf("规则 %s 未命中", tt.ruleID)
			}
			if got.Text != tt.wantText {
				t.Errorf("Text=%q want %q", got.Text, tt.wantText)
			}
			if got.Severity != tt.wantSev {
				t.Errorf("Severity=%q want %q", got.Severity, tt.wantSev)
			}
			if got.Confidence != tt.wantConf {
				t.Errorf("Confidence=%v want %v", got.Confidence, tt.wantConf)
			}
			if got.Category != "媒体质量" {
				t.Errorf("Category=%q want 媒体质量", got.Category)
			}
			if len(got.Evidence) != len(tt.wantEv) {
				t.Fatalf("Evidence=%d 条 want %d", len(got.Evidence), len(tt.wantEv))
			}
			for i, ev := range got.Evidence {
				if ev.Type != tt.wantEv[i].Type || ev.Ref != tt.wantEv[i].Ref {
					t.Errorf("Evidence[%d]=%+v want %+v", i, ev, tt.wantEv[i])
				}
			}
		})
	}
}
