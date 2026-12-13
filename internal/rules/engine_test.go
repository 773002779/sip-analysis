package rules

import (
	"testing"

	"siptrace/internal/rtp"
)

func TestEvaluateEmptyInput(t *testing.T) {
	// 空输入不应崩溃且不产生误报
	got := Evaluate(Input{})
	if len(got) != 0 {
		t.Errorf("空输入产生 %d 条结论", len(got))
	}
}

func TestEvaluateRunsRegisteredRules(t *testing.T) {
	// 注册一条测试规则验证引擎执行路径
	old := registry
	registry = append(registry, Rule{ID: "R-TEST-00", Run: func(in Input) *Finding {
		if len(in.Streams) > 0 && in.Streams[0].Lost > 0 {
			return &Finding{RuleID: "R-TEST-00", Category: "媒体质量", Severity: SeverityImportant,
				Text: "测试规则命中", Evidence: []Evidence{{Type: "stream", Ref: "0", Ts: 1}}}
		}
		return nil
	}})
	defer func() { registry = old }()
	got := Evaluate(Input{Streams: []rtp.StreamStats{{Lost: 3}}})
	if len(got) != 1 || got[0].RuleID != "R-TEST-00" {
		t.Fatalf("got=%+v", got)
	}
}
