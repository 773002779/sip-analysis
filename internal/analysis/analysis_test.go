package analysis

import (
	"testing"

	"siptrace/internal/rules"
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
		t.Fatal("置信度达阈值的 Problem 结论应算已定位")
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
