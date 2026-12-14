package rules

import (
	"encoding/json"
	"strings"
	"testing"

	"siptrace/internal/rtp"
)

// evalSubset 只跑 registry 中 ID 前缀匹配的规则（测试用：
// 单任务测试避免其它任务注册的规则干扰断言）。
func evalSubset(in Input, prefix string) []Finding {
	out := make([]Finding, 0)
	for _, r := range registry {
		if !strings.HasPrefix(r.ID, prefix) {
			continue
		}
		if f := r.Run(in); f != nil {
			out = append(out, *f)
		}
	}
	return out
}

// ids 提取结论列表的 RuleID（断言用）。
func ids(fs []Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.RuleID)
	}
	return out
}

func TestEvaluateEmptyInput(t *testing.T) {
	// 空输入不应崩溃且不产生误报
	got := Evaluate(Input{})
	if len(got) != 0 {
		t.Errorf("空输入产生 %d 条结论", len(got))
	}
}

// TestEvidenceJSONLowercaseKeys 钉住证据 JSON 的规格小写键（type/ref/ts）。
func TestEvidenceJSONLowercaseKeys(t *testing.T) {
	b, err := json.Marshal([]Evidence{{Type: "msg", Ref: "i:1", Ts: 1}})
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"type":"msg","ref":"i:1","ts":1}]`
	if string(b) != want {
		t.Errorf("Evidence JSON=%s want %s", b, want)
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
