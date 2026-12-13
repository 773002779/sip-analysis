package rules

import (
	"testing"

	"siptrace/internal/media"
	"siptrace/internal/rtp"
	"siptrace/internal/sip"
)

// NAT/SDP 类规则表驱动测试（复用 engine_test.go 的 evalSubset/ids）。
// 输入按流水线实际填充形态构造：SDPOfferAddr 为 offer 会话级 c= 地址，
// Msgs[].SrcIP 为包源 IP（Task 12 流水线赋值，M1 零值）。
func TestNATRules(t *testing.T) {
	tests := []struct {
		name string
		in   Input
		want []string // 期望命中的 RuleID（按注册顺序）
	}{
		// R-NAT-01：SDP c= 地址 ≠ 首 INVITE 源 IP（典型 NAT：私网 c= 对公网源）
		{"SDP 地址与源 IP 不一致", Input{
			Msgs: []*sip.Message{{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE",
				CallID: "nat1", SrcIP: "192.168.1.5"}},
			SDPOfferAddr: "10.0.0.1",
		}, []string{"R-NAT-01"}},
		{"SDP 地址与源 IP 一致不报", Input{
			Msgs: []*sip.Message{{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE",
				CallID: "nat1n", SrcIP: "10.0.0.1"}},
			SDPOfferAddr: "10.0.0.1",
		}, nil},
		// 空值守卫：无 offer 地址（流水线未提取到 SDP）不判
		{"无 offer 地址不报", Input{
			Msgs: []*sip.Message{{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE",
				CallID: "nat1e", SrcIP: "10.0.0.1"}},
		}, nil},
		// 空值守卫：SrcIP 未赋值（M1 零值，Task 12 前流水线不填）不判
		{"源 IP 未赋值不报", Input{
			Msgs: []*sip.Message{{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE",
				CallID: "nat1z", SrcIP: ""}},
			SDPOfferAddr: "10.0.0.1",
		}, nil},
		// R-NAT-02：流源 IP 不在任一腿两端点 host 集中
		{"RTP 源地址不符", Input{
			Legs: []media.LegRow{{CallID: "nat2", LocalEP: "10.0.0.1:16384", RemoteEP: "10.0.0.2:16384"}},
			Streams: []rtp.StreamStats{{SrcIP: "192.168.1.9", SrcPort: 5000,
				DstIP: "10.0.0.2", DstPort: 16384, Packets: 10}},
		}, []string{"R-NAT-02"}},
		// 两个方向源的 host 均在腿端点中（LocalEP/RemoteEP 各占一侧）不报
		{"RTP 源地址在端点中不报", Input{
			Legs: []media.LegRow{{CallID: "nat2n", LocalEP: "10.0.0.1:16384", RemoteEP: "10.0.0.2:16384"}},
			Streams: []rtp.StreamStats{
				{SrcIP: "10.0.0.1", SrcPort: 16384, DstIP: "10.0.0.2", DstPort: 16384, Packets: 10},
				{SrcIP: "10.0.0.2", SrcPort: 16384, DstIP: "10.0.0.1", DstPort: 16384, Packets: 10},
			},
		}, nil},
		// 空值守卫：无腿（无 SDP 参照）不判
		{"无腿不判源地址", Input{
			Streams: []rtp.StreamStats{{SrcIP: "192.168.1.9", Packets: 10}},
		}, nil},
		// R-NAT-03：answer 侧 m= port=0（对端拒收媒体）
		{"媒体端口 0", Input{
			Legs: []media.LegRow{{CallID: "nat3", LocalEP: "10.0.0.1:16384", RemoteEP: "10.0.0.2:0"}},
		}, []string{"R-NAT-03"}},
		{"正常端口不报", Input{
			Legs: []media.LegRow{{CallID: "nat3n", LocalEP: "10.0.0.1:16384", RemoteEP: "10.0.0.2:16384"}},
		}, nil},
		// 空端点（answer 未到，RemoteEP=""）无端口可言，不报
		{"空端点不报端口 0", Input{
			Legs: []media.LegRow{{CallID: "nat3e", LocalEP: "10.0.0.1:16384", RemoteEP: ""}},
		}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := evalSubset(tt.in, "R-NAT")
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

// TestNATFindingDetails 钉住简报规定的文本/级别/置信度/证据引用格式。
func TestNATFindingDetails(t *testing.T) {
	tests := []struct {
		name     string
		in       Input
		ruleID   string
		wantText string
		wantSev  string
		wantConf float64
		wantEv   []Evidence // 期望证据（Type+Ref 逐一比对）
	}{
		{"R-NAT-01 详情", Input{
			Msgs: []*sip.Message{{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE",
				CallID: "nd1", SrcIP: "192.168.1.5"}},
			SDPOfferAddr: "10.0.0.1",
		}, "R-NAT-01", "SDP 连接地址 10.0.0.1 与信令源 IP 192.168.1.5 不一致",
			SeverityImportant, 0.85, []Evidence{{Type: "msg", Ref: "i:0"}}},
		{"R-NAT-02 详情", Input{
			Legs:    []media.LegRow{{CallID: "nd2", LocalEP: "10.0.0.1:16384", RemoteEP: "10.0.0.2:16384"}},
			Streams: []rtp.StreamStats{{SrcIP: "192.168.1.9", Packets: 10}},
		}, "R-NAT-02", "RTP 源地址 192.168.1.9 未在 SDP 声明端点中",
			SeverityImportant, 0.85, []Evidence{{Type: "stream", Ref: "s:0"}}},
		{"R-NAT-03 详情", Input{
			Legs: []media.LegRow{{CallID: "nd3", LocalEP: "10.0.0.1:16384", RemoteEP: "10.0.0.2:0"}},
		}, "R-NAT-03", "对端置 port=0（拒收媒体）",
			SeverityInfo, 0.8, []Evidence{{Type: "leg", Ref: "l:0"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got *Finding
			for _, f := range evalSubset(tt.in, "R-NAT") {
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
			if got.Category != "NAT/SDP" {
				t.Errorf("Category=%q want NAT/SDP", got.Category)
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
