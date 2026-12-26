package rules

import (
	"strings"
	"testing"
)

// TestCatalogCoversAllRegisteredRules 强制校验：registry 中每一条内置规则在
// catalog 中都有非空自然语言元数据，且 catalog 不含幽灵条目。
func TestCatalogCoversAllRegisteredRules(t *testing.T) {
	cat := Catalog()
	if len(cat) != len(registry) {
		t.Fatalf("catalog 条数(%d) 与 registry 条数(%d) 不一致", len(cat), len(registry))
	}
	seen := map[string]bool{}
	for _, m := range cat {
		if seen[m.ID] {
			t.Fatalf("catalog 存在重复规则 ID: %s", m.ID)
		}
		seen[m.ID] = true
		if m.Name == "" || m.Category == "" || m.Severity == "" || m.Condition == "" || m.Explanation == "" || m.Advice == "" {
			t.Fatalf("规则 %s 的自然语言元数据不完整: %+v", m.ID, m)
		}
	}
	for _, r := range registry {
		if !seen[r.ID] {
			t.Fatalf("内置规则 %s 缺少 catalog 自然语言描述", r.ID)
		}
	}
}

func TestDescribeCustomRule(t *testing.T) {
	got := DescribeCustomRule(CustomRule{
		ID:       "C-0001",
		Title:    "NAT 单通 486",
		Severity: SeverityImportant,
		Problem:  true,
		RuleIDs:  []string{"R-MEDIA-03", "R-SIG-02"},
		Segment:  "natsim→ua-b",
		SIPCode:  "486",
		Text:     "被叫忙且存在单通",
		Cause:    "NAT 未开启回程映射",
	})
	for _, want := range []string{"单通（仅单向媒体流）", "R-MEDIA-03", "呼叫被返回错误响应码", "natsim→ua-b", "486", "被叫忙且存在单通", "NAT 未开启回程映射"} {
		if !strings.Contains(got, want) {
			t.Fatalf("自然语言描述缺少 %q: %s", want, got)
		}
	}
}
