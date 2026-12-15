package analysis

import (
	"testing"

	"siptrace/internal/dialog"
	"siptrace/internal/rules"
	"siptrace/internal/sip"
)

func TestCoveredByRules(t *testing.T) {
	fs := []rules.Finding{
		{RuleID: "R-SIG-04", Severity: rules.SeverityInfo, Confidence: 0.9, Problem: false},
	}
	if CoveredByRules(fs) {
		t.Fatal("非问题结论不算覆盖")
	}
	fs = append(fs, rules.Finding{RuleID: "R-MEDIA-03", Severity: rules.SeverityCritical, Confidence: 0.5, Problem: true})
	if CoveredByRules(fs) {
		t.Fatal("低置信度问题结论不算已定位")
	}
	fs = append(fs, rules.Finding{RuleID: "R-HOP-02", Severity: rules.SeverityCritical, Confidence: 0.7, Problem: true})
	if !CoveredByRules(fs) {
		t.Fatal("定位型规则（跨采集点不对称观测）置信度达标应算已定位")
	}
}

// TestCoveredByRulesSymptomOnly 症状型规则（拒绝码/丢包率）只陈述现象，
// 不构成根因定位——即使置信度很高也不算已覆盖，问题通话应送 AI。
func TestCoveredByRulesSymptomOnly(t *testing.T) {
	fs := []rules.Finding{
		{RuleID: "R-SIG-02", Severity: rules.SeverityImportant, Confidence: 0.95, Problem: true},
		{RuleID: "R-MEDIA-01", Severity: rules.SeverityCritical, Confidence: 0.95, Problem: true},
	}
	if CoveredByRules(fs) {
		t.Fatal("症状型规则不算已定位：证据不足时交给 AI，优先准确率")
	}
	// 人工确认的自定义规则自带根因，天然算已定位。
	fs = append(fs, rules.Finding{RuleID: "C-0001", Category: "custom", Confidence: 0.9, Problem: true})
	if !CoveredByRules(fs) {
		t.Fatal("自定义规则（人工确认根因）应算已定位")
	}
}

func TestAnalyzeCustomFindingUsesOwnCause(t *testing.T) {
	fs := []rules.Finding{{
		RuleID: "C-0001", Category: "custom", Severity: rules.SeverityImportant,
		Confidence: 0.9, Text: "已知案例现象", Cause: "人工确认：NAT 会话过期",
		Problem: true, Hop: "ua-b", PeerHop: "natsim",
	}}
	res := Analyze(nil, fs, nil)
	if res.Primary == nil {
		t.Fatalf("自定义规则结论应产出根因: %+v", res)
	}
	if res.Primary.Cause != "人工确认：NAT 会话过期" {
		t.Fatalf("自带根因应被采用: %+v", res.Primary)
	}
	if res.Primary.Segment != "natsim→ua-b" {
		t.Fatalf("组件段异常: %q", res.Primary.Segment)
	}
	if len(res.Primary.Chain) != 2 {
		t.Fatalf("因果链应包含症状→根因: %+v", res.Primary.Chain)
	}
}

func TestCauseForUsesOwnCause(t *testing.T) {
	f := rules.Finding{RuleID: "AI-01", Severity: rules.SeverityImportant, Confidence: 0.6,
		Text: "AI 结论", Cause: "mock 根因", Problem: true, Hop: "x"}
	got := CauseFor(f, nil)
	if got == "" || !contains(got, "mock 根因") {
		t.Fatalf("AI/自定义结论应沿用自带根因: %q", got)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || indexOf(s, sub) >= 0)
}
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// TestSummaryForProblemCallWithoutFindings 状态机判定异常但规则无问题结论
// （如 3xx 重定向未被 R-SIG-02 覆盖）时，摘要必须带失败码且不能再出现
// “未发现故障”——列表标红与文字描述要一致。
func TestSummaryForProblemCallWithoutFindings(t *testing.T) {
	call := &dialog.Call{
		CallID: "c1", State: dialog.StateEnded, HasProblem: true,
		Msgs: []*sip.Message{
			{IsRequest: true, Method: "INVITE"},
			{IsRequest: false, Status: "302 Moved Temporarily"},
		},
	}
	res := Analyze(call, nil, nil)
	if res.Primary != nil {
		t.Fatalf("无问题结论不应产出根因假设: %+v", res.Primary)
	}
	if !contains(res.Summary, "302") {
		t.Fatalf("摘要应带失败响应码: %q", res.Summary)
	}
	if contains(res.Summary, "未发现故障") {
		t.Fatalf("异常通话摘要不能再说未发现故障: %q", res.Summary)
	}
}

// 正常结束通话（无问题）仍返回提示级摘要。
func TestSummaryForNormalCall(t *testing.T) {
	call := &dialog.Call{CallID: "c2", State: dialog.StateEnded}
	if got := Analyze(call, nil, nil).Summary; !contains(got, "未发现故障") {
		t.Fatalf("正常通话摘要异常: %q", got)
	}
}
