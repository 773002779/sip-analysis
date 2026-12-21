package rules

import (
	"testing"

	"siptrace/internal/sip"
)

func customFindings() []Finding {
	return []Finding{
		{RuleID: "R-MEDIA-03", Severity: SeverityCritical, Confidence: 0.9, Problem: true,
			Text: "媒体单向", Hop: "ua-b", PeerHop: "natsim"},
		{RuleID: "R-HOP-02", Severity: SeverityCritical, Confidence: 0.9, Problem: true,
			Text: "跨 hop 无媒体", Hop: "ua-b", PeerHop: "natsim"},
	}
}

func TestEvaluateCustomConditions(t *testing.T) {
	rs := []CustomRule{
		{ID: "C-0001", Severity: SeverityImportant, Confidence: 0.9, Problem: true,
			RuleIDs: []string{"R-MEDIA-03", "R-HOP-02"}, Text: "已知案例", Cause: "NAT 会话过期", Enabled: true},
		{ID: "C-0002", Severity: SeverityImportant, Confidence: 0.9, Problem: true,
			RuleIDs: []string{"R-MEDIA-03"}, Segment: "x→y", Text: "段不匹配", Cause: "c", Enabled: true},
		{ID: "C-0003", Severity: SeverityImportant, Confidence: 0.9, Problem: true,
			RuleIDs: []string{"R-MEDIA-03"}, SIPCode: "404", Text: "码不匹配", Cause: "c", Enabled: true},
		{ID: "C-0004", Severity: SeverityInfo, Confidence: 0.9,
			RuleIDs: []string{"R-NOPE"}, Text: "禁用规则", Cause: "c", Enabled: false},
	}
	segments := []string{"natsim→ua-b", "natsim→ua-b"}
	got := EvaluateCustom(rs, customFindings(), segments, "")
	if len(got) != 1 {
		t.Fatalf("只有 C-0001 应命中（段/码/禁用条件全不满足），实际 %d: %+v", len(got), got)
	}
	if got[0].RuleID != "C-0001" || got[0].Cause != "NAT 会话过期" || !got[0].Problem {
		t.Fatalf("命中结论字段异常: %+v", got[0])
	}
	if got[0].Hop != "ua-b" || got[0].PeerHop != "natsim" {
		t.Fatalf("组件归属应沿用命中结论: %+v", got[0])
	}
}

func TestEvaluateCustomIdempotentAndCode(t *testing.T) {
	// 已有同 ID 结论：不重复产出（重收尾幂等）。
	fs := customFindings()
	fs = append(fs, Finding{RuleID: "C-0001", Category: "custom", Text: "旧产出"})
	rs := []CustomRule{{ID: "C-0001", RuleIDs: []string{"R-MEDIA-03"},
		Text: "t", Cause: "c", Enabled: true, Problem: true}}
	if got := EvaluateCustom(rs, fs, nil, ""); len(got) != 0 {
		t.Fatalf("同 ID 已存在应跳过, 实际 %v", got)
	}

	// 响应码匹配：404 命中。
	rs = []CustomRule{{ID: "C-0002", RuleIDs: []string{"R-MEDIA-03"},
		SIPCode: "404", Text: "t", Cause: "c", Enabled: true, Problem: true}}
	fs = customFindings()
	if got := EvaluateCustom(rs, fs, nil, "404"); len(got) != 1 {
		t.Fatalf("404 应命中, 实际 %v", got)
	}
	if got := EvaluateCustom(rs, fs, nil, "488"); len(got) != 0 {
		t.Fatalf("488 不应命中, 实际 %v", got)
	}
}

func TestFinalSIPCode(t *testing.T) {
	msgs := []*sip.Message{
		{IsRequest: true, Method: "INVITE"},
		{IsRequest: false, Status: "100 Trying"},
		{IsRequest: false, Status: "488 Not Acceptable"},
		{IsRequest: true, Method: "ACK"},
	}
	if code := FinalSIPCode(msgs); code != "488" {
		t.Fatalf("最终响应码应为 488, 实际 %q", code)
	}
	if code := FinalSIPCode(nil); code != "" {
		t.Fatalf("无消息应为空串, 实际 %q", code)
	}
}

func TestValidateCustomRule(t *testing.T) {
	ok := CustomRule{Title: "NAT 老化", Severity: SeverityImportant, Confidence: 0.9, Problem: true,
		RuleIDs: []string{"R-MEDIA-07"}, Text: "UDP NAT 会话老化", SIPCode: "488"}
	if err := ValidateCustomRule(ok); err != nil {
		t.Fatalf("合法规则应通过: %v", err)
	}
	for _, tc := range []struct {
		name string
		r    CustomRule
	}{
		{"标题为空", CustomRule{Title: "  ", Severity: SeverityInfo, Text: "x", RuleIDs: []string{"R-1"}}},
		{"结论文本为空", CustomRule{Title: "t", Severity: SeverityInfo, Text: " ", RuleIDs: []string{"R-1"}}},
		{"级别非法", CustomRule{Title: "t", Severity: "致命", Text: "x", RuleIDs: []string{"R-1"}}},
		{"置信度为负", CustomRule{Title: "t", Severity: SeverityInfo, Confidence: -0.1, Text: "x", RuleIDs: []string{"R-1"}}},
		{"置信度越界", CustomRule{Title: "t", Severity: SeverityInfo, Confidence: 1.5, Text: "x", RuleIDs: []string{"R-1"}}},
		{"没有任何条件", CustomRule{Title: "t", Severity: SeverityInfo, Text: "x"}},
		{"响应码 99 位数不足", CustomRule{Title: "t", Severity: SeverityInfo, Text: "x", SIPCode: "99"}},
		{"响应码 099 首位为零", CustomRule{Title: "t", Severity: SeverityInfo, Text: "x", SIPCode: "099"}},
		{"响应码 1234 位数超出", CustomRule{Title: "t", Severity: SeverityInfo, Text: "x", SIPCode: "1234"}},
	} {
		if err := ValidateCustomRule(tc.r); err == nil {
			t.Fatalf("%s 应被拒绝", tc.name)
		}
	}
	// 只给组件段、或只给响应码，也算有匹配条件。
	if err := ValidateCustomRule(CustomRule{Title: "t", Severity: SeverityInfo, Text: "x", Segment: "a→b"}); err != nil {
		t.Fatalf("只给组件段应通过: %v", err)
	}
	if err := ValidateCustomRule(CustomRule{Title: "t", Severity: SeverityInfo, Text: "x", SIPCode: "503"}); err != nil {
		t.Fatalf("只给响应码应通过: %v", err)
	}
}
