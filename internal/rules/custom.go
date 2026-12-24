package rules

import (
	"errors"
	"regexp"
	"sort"
	"strings"

	"siptrace/internal/sip"
)

// CustomRule 是知识库反馈闭环生成的数据规则（存库、收尾时运行加载）：
// 条件为「内置规则命中集合 + 组件段 + 最终响应码」，全部满足则产出一条
// 自带根因的结论。评估由 server 收尾侧驱动（组件段需 analysis.SegmentOf
// 计算，规则包不依赖分析包）；与内置规则并行，无需改代码重新编译。
type CustomRule struct {
	Project    string   `json:"project"`  // 所属项目（空=default；各项目独立编号）
	ID         string   `json:"id"`         // 自定义规则 ID，如 C-0001（项目内唯一）
	Title      string   `json:"title"`
	Severity   string   `json:"severity"`   // info|important|critical
	Confidence float64  `json:"confidence"`
	Problem    bool     `json:"problem"`
	RuleIDs    []string `json:"ruleIds"`    // 需全部命中的内置规则 ID
	Segment    string   `json:"segment"`    // 组件段精确匹配（空=不限）
	SIPCode    string   `json:"sipCode"`    // 最终响应码匹配（空=不限）
	Text       string   `json:"text"`       // 结论文本
	Cause      string   `json:"cause"`      // 根因（人工确认）
	Enabled    bool     `json:"enabled"`
	CreatedAt  int64    `json:"createdAt"`
}

// RuleIDsKey 返回规则的触发键（rule_ids 排序拼接 + segment + sip_code）：
// 全局/项目两层同键时项目规则遮蔽全局规则（M9 覆盖语义的判定依据）。
func (r CustomRule) RuleIDsKey() string {
	ids := append([]string(nil), r.RuleIDs...)
	sort.Strings(ids)
	return strings.Join(ids, ",") + "|" + r.Segment + "|" + r.SIPCode
}

// EvaluateCustom 评估自定义规则：findings/segments 一一对应（segments 由
// 调用方计算），finalCode 是通话的最终响应码（无则空串）。
// 条件全满足产出一条结论（同一规则 ID 已在 findings 里则不重复产出，
// 重收尾幂等）。
func EvaluateCustom(rs []CustomRule, findings []Finding, segments []string, finalCode string) []Finding {
	if len(rs) == 0 || len(findings) == 0 {
		return nil
	}
	have := map[string]bool{}
	for _, f := range findings {
		have[f.RuleID] = true
	}
	var out []Finding
	for _, r := range rs {
		if !r.Enabled || have[r.ID] {
			continue
		}
		if !matchCustom(r, findings, segments, finalCode) {
			continue
		}
		f := Finding{
			RuleID: r.ID, Category: "custom",
			Severity: r.Severity, Confidence: r.Confidence,
			Text: r.Text, Cause: r.Cause, Problem: r.Problem,
		}
		// 组件归属沿用首条相关结论的观测点，保证段/节点标注可用。
		for i, src := range findings {
			if idIn(r.RuleIDs, src.RuleID) ||
				(r.Segment != "" && i < len(segments) && segments[i] == r.Segment) {
				f.Hop, f.PeerHop, f.SrcIP, f.DstIP = src.Hop, src.PeerHop, src.SrcIP, src.DstIP
				break
			}
		}
		out = append(out, f)
	}
	return out
}

// matchCustom 校验全部条件：RuleIDs 全命中、段精确匹配任一结论、响应码相等。
func matchCustom(r CustomRule, findings []Finding, segments []string, finalCode string) bool {
	for _, id := range r.RuleIDs {
		if !idIn(findingsRuleIDs(findings), id) {
			return false
		}
	}
	if r.Segment != "" {
		hit := false
		for i := range findings {
			if i < len(segments) && segments[i] == r.Segment {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	if r.SIPCode != "" && r.SIPCode != finalCode {
		return false
	}
	return true
}

func findingsRuleIDs(fs []Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.RuleID)
	}
	return out
}

func idIn(ids []string, id string) bool {
	for _, v := range ids {
		if v == id {
			return true
		}
	}
	return false
}

// FinalSIPCode 取通话的最终响应码：最后一条非 1xx 响应的状态码数字。
// 无响应（全请求/无消息）返回空串。
func FinalSIPCode(msgs []*sip.Message) string {
	code := ""
	for _, m := range msgs {
		if m.IsRequest || m.Status == "" || strings.HasPrefix(m.Status, "1") {
			continue
		}
		code = strings.TrimSpace(strings.SplitN(m.Status, " ", 2)[0])
	}
	return code
}


// sipCodePattern 匹配 SIP 响应码：3 位数字（1xx–6xx）。
var sipCodePattern = regexp.MustCompile(`^[1-6]\d\d$`)

// ValidateCustomRule 校验管理台提交的自定义规则：标题与结论文本必填，严重级别
// 与置信度取值合法，并且至少要有一个匹配条件——无条件的规则会对所有带结论
// 的通话生效，等于把同一个根因安到每一通电话上。
func ValidateCustomRule(r CustomRule) error {
	if strings.TrimSpace(r.Title) == "" {
		return errors.New("title 不能为空")
	}
	if strings.TrimSpace(r.Text) == "" {
		return errors.New("text 不能为空")
	}
	switch r.Severity {
	case SeverityCritical, SeverityImportant, SeverityInfo:
	default:
		return errors.New("severity 须为 严重、重要 或 提示")
	}
	if r.Confidence < 0 || r.Confidence > 1 {
		return errors.New("confidence 须在 0 到 1 之间")
	}
	if len(r.RuleIDs) == 0 && r.Segment == "" && r.SIPCode == "" {
		return errors.New("至少需要一个匹配条件（ruleIds、segment 或 sipCode）")
	}
	if r.SIPCode != "" && !sipCodePattern.MatchString(r.SIPCode) {
		return errors.New("sipCode 须为 3 位 SIP 响应码")
	}
	return nil
}
