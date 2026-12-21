package ai

import (
	"fmt"
	"strings"
	"unicode"
)

// MaxSymptomRunes 是用户现象的长度上限（按字符；接口层超限拒绝，不截断）。
const MaxSymptomRunes = 2000

// Validate 用环境组件清单对账 component 与 segment：不在清单里的组件名清空并
// 返回告警（调用方记日志）；segment 按 → 拆分，任一段不在清单则整个清空。
// knownComponent 为 nil（环境没有组件清单）时不对账。
func Validate(d Diagnosis, knownComponent func(string) bool) (Diagnosis, []string) {
	if knownComponent == nil {
		return d, nil
	}
	var warns []string
	if d.Component != "" && !knownComponent(d.Component) {
		warns = append(warns, fmt.Sprintf("AI 给出的组件 %q 不在该环境组件清单中，已清空", d.Component))
		d.Component = ""
	}
	if d.Segment != "" {
		for _, part := range strings.Split(d.Segment, "→") {
			if part = strings.TrimSpace(part); part == "" || !knownComponent(part) {
				warns = append(warns, fmt.Sprintf("AI 给出的组件段 %q 含清单外组件，已清空", d.Segment))
				d.Segment = ""
				break
			}
		}
	}
	return d, warns
}

// SanitizeSymptom 清洗用户报告的故障现象：去控制字符（保留换行与制表）、
// 去首尾空白。不截断——长度上限由接口层校验。
func SanitizeSymptom(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
