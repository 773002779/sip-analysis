package rules

import (
	"testing"
	"time"

	"siptrace/internal/dialog"
	"siptrace/internal/sip"
)

// mkInput 用对话状态机（FeedAt）构造真实状态的通话输入：
// 规则依赖 Call.State（Trying/Ringing/…），裸构造零值状态无法覆盖 R-SIG-01。
func mkInput(msgs ...*sip.Message) Input {
	tr := dialog.NewTracker()
	var c *dialog.Call
	for _, m := range msgs {
		c = tr.FeedAt(m, time.UnixMilli(m.Ts))
	}
	if c == nil { // 非 INVITE 开局被状态机忽略：退回裸构造
		c = &dialog.Call{CallID: "r1"}
		c.Msgs = msgs
	}
	return Input{Call: c, Msgs: msgs}
}

func TestSignalRules(t *testing.T) {
	tests := []struct {
		name string
		in   Input
		want []string // 期望命中的 RuleID（按注册顺序）
	}{
		{"INVITE 超时无响应", mkInput(&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "r1"}), []string{"R-SIG-01"}},
		{"404 拒绝", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "r1"},
			&sip.Message{Status: "404 Not Found", CSeqMethod: "INVITE", CallID: "r1"}), []string{"R-SIG-02"}},
		{"重传", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "x"},
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "x"}), []string{"R-SIG-03"}},
		// 跨 hop 采集的同一条消息不是重传：hop 不同 → 不报 R-SIG-03
		{"跨 hop 同消息不算重传", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "h1", Hop: "kam1"},
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "h1", Hop: "fs1"}), nil},
		// 同一 hop 内重复仍按原语义计重传（3 条 → 2 次重传）
		{"同 hop 重传仍计数", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "h2", Hop: "kam1"},
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "h2", Hop: "kam1"},
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "h2", Hop: "kam1"}), []string{"R-SIG-03"}},
		{"建立慢", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "r4", Ts: 0},
			&sip.Message{Status: "200 OK", CSeqMethod: "INVITE", CallID: "r4", Ts: 4000}), []string{"R-SIG-04"}},
		{"1xx 后停滞", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "r5", Ts: 0},
			&sip.Message{Status: "180 Ringing", CSeqMethod: "INVITE", CallID: "r5", Ts: 0},
			&sip.Message{Method: "BYE", IsRequest: true, CSeqMethod: "BYE", CallID: "r5", Ts: 40000}), []string{"R-SIG-05"}},
		// 负例：对话层豁免码（401/487）与正常快流程不应命中任何信令规则
		{"401 挑战不告警", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "n1"},
			&sip.Message{Status: "401 Unauthorized", CSeqMethod: "INVITE", CallID: "n1"}), nil},
		{"487 取消不告警", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "n2"},
			&sip.Message{Status: "180 Ringing", CSeqMethod: "INVITE", CallID: "n2"},
			&sip.Message{Method: "CANCEL", IsRequest: true, CSeqMethod: "CANCEL", CallID: "n2"},
			&sip.Message{Status: "487 Request Terminated", CSeqMethod: "INVITE", CallID: "n2"}), nil},
		{"快速应答无结论", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "n3", Ts: 0},
			&sip.Message{Status: "180 Ringing", CSeqMethod: "INVITE", CallID: "n3", Ts: 500},
			&sip.Message{Status: "200 OK", CSeqMethod: "INVITE", CallID: "n3", Ts: 1500}), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := evalSubset(tt.in, "R-SIG")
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

// TestSignalFindingDetails 钉住简报规定的文本/级别/置信度/证据引用格式。
func TestSignalFindingDetails(t *testing.T) {
	tests := []struct {
		name     string
		in       Input
		ruleID   string
		wantText string
		wantSev  string
		wantConf float64
		wantRefs []string // 期望证据 Ref 列表（Type 固定 "msg"）
	}{
		{"R-SIG-01 详情", mkInput(&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "r1"}),
			"R-SIG-01", "呼叫未收到最终响应（超时）", SeverityImportant, 0.9, []string{"i:0"}},
		{"R-SIG-02 详情", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "r1"},
			&sip.Message{Status: "404 Not Found", CSeqMethod: "INVITE", CallID: "r1"}),
			"R-SIG-02", "呼叫被 404 拒绝", SeverityImportant, 0.95, []string{"i:1"}},
		{"R-SIG-03 详情", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "x"},
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "x"}),
			"R-SIG-03", "信令重传 2 次", SeverityInfo, 0.8, []string{"i:0", "i:1"}},
		// 同 hop 三次出现：仍按出现次数出结论（3 条 → 文本 "3 次"，证据含全部 3 条）
		{"R-SIG-03 同 hop 三次详情", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "x3", Hop: "kam1"},
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "x3", Hop: "kam1"},
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "x3", Hop: "kam1"}),
			"R-SIG-03", "信令重传 3 次", SeverityInfo, 0.8, []string{"i:0", "i:1", "i:2"}},
		{"R-SIG-04 详情", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "r4", Ts: 0},
			&sip.Message{Status: "200 OK", CSeqMethod: "INVITE", CallID: "r4", Ts: 4000}),
			"R-SIG-04", "呼叫建立耗时 4s", SeverityInfo, 0.7, []string{"i:0", "i:1"}},
		{"R-SIG-05 详情", mkInput(
			&sip.Message{Method: "INVITE", IsRequest: true, CSeqMethod: "INVITE", CallID: "r5", Ts: 0},
			&sip.Message{Status: "180 Ringing", CSeqMethod: "INVITE", CallID: "r5", Ts: 0},
			&sip.Message{Method: "BYE", IsRequest: true, CSeqMethod: "BYE", CallID: "r5", Ts: 40000}),
			"R-SIG-05", "180 后 40s 无后续消息", SeverityImportant, 0.75, []string{"i:1", "i:2"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got *Finding
			for _, f := range evalSubset(tt.in, "R-SIG") {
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
			if got.Category != "信令" {
				t.Errorf("Category=%q want 信令", got.Category)
			}
			if len(got.Evidence) != len(tt.wantRefs) {
				t.Fatalf("Evidence=%d 条 want %v", len(got.Evidence), tt.wantRefs)
			}
			for i, ev := range got.Evidence {
				if ev.Type != "msg" || ev.Ref != tt.wantRefs[i] {
					t.Errorf("Evidence[%d]=%+v want {msg %s}", i, ev, tt.wantRefs[i])
				}
			}
		})
	}
}
