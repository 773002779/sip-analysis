package rules

import (
	"testing"

	"siptrace/internal/dialog"
	"siptrace/internal/sip"
)

// 中断类规则表驱动测试。通话状态经 dialog.Tracker.FeedAt（signal_test.go
// 的 mkInput）构造真实状态机流转；R-INT-03 依赖 StartedAt/EndedAt，
// 由 FeedAt 按 Msgs[].Ts 落值。
func TestInterruptRules(t *testing.T) {
	tests := []struct {
		name string
		in   Input
		want []string // 期望命中的 RuleID（按注册顺序）
	}{
		// R-INT-01：已应答（2xx-to-INVITE）+ StateEnded + 无 BYE → 异常中断
		{"无 BYE 中断", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "i1", Ts: 0},
			&sip.Message{Status: "200 OK", CSeqMethod: "INVITE", CallID: "i1", Ts: 100},
			&sip.Message{Status: "500 Server Internal Error", CSeqMethod: "INVITE", CallID: "i1", Ts: 5000},
		), []string{"R-INT-01"}},
		// 负例：正常 BYE 挂断（BYE 存在即非"异常中断"）
		{"正常 BYE 挂断不报", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "i1n", Ts: 0},
			&sip.Message{Status: "200 OK", CSeqMethod: "INVITE", CallID: "i1n", Ts: 100},
			&sip.Message{Method: "BYE", IsRequest: true, CSeqMethod: "BYE", CallID: "i1n", Ts: 30000},
			&sip.Message{Status: "200 OK", CSeqMethod: "BYE", CallID: "i1n", Ts: 30100},
		), nil},
		// 负例：未应答即失败（StateEnded 但无 2xx-to-INVITE）
		{"未应答即失败不报", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "i1e", Ts: 0},
			&sip.Message{Status: "404 Not Found", CSeqMethod: "INVITE", CallID: "i1e", Ts: 100},
		), nil},
		// 负例：已应答但未结束（StateAnswered）
		{"已应答未结束不报", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "i1z", Ts: 0},
			&sip.Message{Status: "200 OK", CSeqMethod: "INVITE", CallID: "i1z", Ts: 100},
		), nil},
		// R-INT-02：BYE 发起方记录（BYE 的 From 地址）
		{"BYE 发起方", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "i2", Ts: 0},
			&sip.Message{Status: "200 OK", CSeqMethod: "INVITE", CallID: "i2", Ts: 100},
			&sip.Message{Method: "BYE", IsRequest: true, CSeqMethod: "BYE", CallID: "i2",
				FromURI: "sip:200@10.0.0.2", Ts: 30000},
			&sip.Message{Status: "200 OK", CSeqMethod: "BYE", CallID: "i2", Ts: 30100},
		), []string{"R-INT-02"}},
		// 空值守卫：BYE 无 From 地址报不出主体，不判
		{"BYE 无 FromURI 不报", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "i2n", Ts: 0},
			&sip.Message{Method: "BYE", IsRequest: true, CSeqMethod: "BYE", CallID: "i2n", Ts: 100},
		), nil},
		// R-INT-03：应答后 1.5s 即结束（<2s 阈值）
		{"通话过短", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "i3", Ts: 0},
			&sip.Message{Status: "200 OK", CSeqMethod: "INVITE", CallID: "i3", Ts: 1000},
			&sip.Message{Method: "BYE", IsRequest: true, CSeqMethod: "BYE", CallID: "i3", Ts: 1500},
		), []string{"R-INT-03"}},
		// 负例：通话 30s 属正常时长
		{"通话时正常不报", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "i3n", Ts: 0},
			&sip.Message{Status: "200 OK", CSeqMethod: "INVITE", CallID: "i3n", Ts: 1000},
			&sip.Message{Method: "BYE", IsRequest: true, CSeqMethod: "BYE", CallID: "i3n", Ts: 30000},
		), nil},
		// 负例：未结束（仍 StateAnswered）不判时长
		{"未结束不报时长", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "i3e", Ts: 0},
			&sip.Message{Status: "200 OK", CSeqMethod: "INVITE", CallID: "i3e", Ts: 100},
		), nil},
		// 零值守卫：裸构造（起止时间未落零值）不判时长；信令判据满足仍可判 R-INT-01
		{"零值起止时间不报时长", Input{
			Call: &dialog.Call{CallID: "i3z", State: dialog.StateEnded},
			Msgs: []*sip.Message{
				{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "i3z"},
				{Status: "200 OK", CSeqMethod: "INVITE", CallID: "i3z"},
			},
		}, []string{"R-INT-01"}},
		// 组合：无 BYE 中断且时长过短 → 双结论（按注册顺序）
		{"无 BYE 且过短", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "i4", Ts: 0},
			&sip.Message{Status: "200 OK", CSeqMethod: "INVITE", CallID: "i4", Ts: 100},
			&sip.Message{Status: "500 Server Internal Error", CSeqMethod: "INVITE", CallID: "i4", Ts: 1500},
		), []string{"R-INT-01", "R-INT-03"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := evalSubset(tt.in, "R-INT")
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

// TestInterruptFindingDetails 钉住简报规定的文本/级别/置信度/证据引用格式。
func TestInterruptFindingDetails(t *testing.T) {
	tests := []struct {
		name     string
		in       Input
		ruleID   string
		wantText string
		wantSev  string
		wantConf float64
		wantEv   []Evidence // 期望证据（Type+Ref 逐一比对）
	}{
		{"R-INT-01 详情", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "d1", Ts: 0},
			&sip.Message{Status: "200 OK", CSeqMethod: "INVITE", CallID: "d1", Ts: 100},
			&sip.Message{Status: "500 Server Internal Error", CSeqMethod: "INVITE", CallID: "d1", Ts: 5000},
		), "R-INT-01", "通话异常中断（无 BYE）", SeverityCritical, 0.85,
			[]Evidence{{Type: "msg", Ref: "i:2"}}},
		{"R-INT-02 详情", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "d2", Ts: 0},
			&sip.Message{Status: "200 OK", CSeqMethod: "INVITE", CallID: "d2", Ts: 100},
			&sip.Message{Method: "BYE", IsRequest: true, CSeqMethod: "BYE", CallID: "d2",
				FromURI: "sip:200@10.0.0.2", Ts: 30000},
			&sip.Message{Status: "200 OK", CSeqMethod: "BYE", CallID: "d2", Ts: 30100},
		), "R-INT-02", "由 sip:200@10.0.0.2 发起 BYE", SeverityInfo, 0.9,
			[]Evidence{{Type: "msg", Ref: "i:2"}}},
		{"R-INT-03 详情", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "d3", Ts: 0},
			&sip.Message{Status: "200 OK", CSeqMethod: "INVITE", CallID: "d3", Ts: 1000},
			&sip.Message{Method: "BYE", IsRequest: true, CSeqMethod: "BYE", CallID: "d3", Ts: 1500},
		), "R-INT-03", "通话仅 1.5s", SeverityImportant, 0.7,
			[]Evidence{{Type: "msg", Ref: "i:2"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got *Finding
			for _, f := range evalSubset(tt.in, "R-INT") {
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
			if got.Category != "通话中断" {
				t.Errorf("Category=%q want 通话中断", got.Category)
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
