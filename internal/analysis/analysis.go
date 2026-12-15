// Package analysis 把规则现象提升为可执行的根因假设：故障域（组件）、
// 故障段（A→B）、因果链、证据与下一步排查动作。
//
// 设计边界：规则负责“看到了什么”，本包负责“最可能是什么、在哪一段、
// 下一步查什么”。不访问数据库、不发网络请求，输入全部来自规则结论与
// 组件清单，因此可确定性单测；LLM 深度分析在 internal/ai 中消费同一份
// 结论结构。
package analysis

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"siptrace/internal/dialog"
	"siptrace/internal/rules"
	"siptrace/internal/topology"
)

// Hypothesis 是一条根因假设。
type Hypothesis struct {
	Title      string           `json:"title"`
	Cause      string           `json:"cause"`
	Component  string           `json:"component"` // 责任/故障域组件
	Segment    string           `json:"segment"`   // "A→B" 或单组件
	Confidence float64          `json:"confidence"`
	Severity   string           `json:"severity"`
	RuleIDs    []string         `json:"ruleIds"`
	Chain      []string         `json:"chain"`     // 症状 → 机理 → 影响
	Evidence   []rules.Evidence `json:"evidence"`
	NextSteps  []string         `json:"nextSteps"`
}

// Result 是一次通话的根因分析结果。
type Result struct {
	Summary string       `json:"summary"`
	Primary *Hypothesis  `json:"primary"`
	All     []Hypothesis `json:"all"`
	Source  string       `json:"source"` // rule（确定性分析）| ai
}

// Analyze 从规则结论生成根因假设。只把 Problem=true 的结论当作故障；
// 纯提示级观察（BYE 发起方、建立耗时）不产生根因。
func Analyze(call *dialog.Call, findings []rules.Finding, inv *topology.Inventory) Result {
	res := Result{All: []Hypothesis{}, Source: "rule"}
	var problems []rules.Finding
	for _, f := range findings {
		if f.Problem {
			problems = append(problems, f)
		}
	}
	if len(problems) == 0 {
		res.Summary = summaryFor(call)
		return res
	}
	sort.SliceStable(problems, func(i, j int) bool {
		ri, rj := rank(problems[i].Severity), rank(problems[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return problems[i].Confidence > problems[j].Confidence
	})
	seen := map[string]bool{}
	for _, f := range problems {
		h := hypothesis(f, inv, problems)
		if h == nil {
			continue
		}
		k := h.Title + "|" + h.Segment
		if seen[k] {
			continue
		}
		seen[k] = true
		res.All = append(res.All, *h)
	}
	if len(res.All) > 0 {
		p := res.All[0]
		res.Primary = &p
		res.Summary = p.Title
		if p.Segment != "" {
			res.Summary += "（" + p.Segment + "）"
		}
	} else {
		res.Summary = summaryFor(call)
	}
	return res
}

// summaryFor 无规则级问题结论时的摘要。HasProblem 为真（状态机/组同步判定
// 异常）时不能再说“未发现故障”——标红与文字必须一致；能从信令里取到失败
// 响应码就带上，3xx 等未被 R-SIG-02 覆盖的失败也能给出可读结论。
func summaryFor(call *dialog.Call) string {
	if call == nil {
		return "未发现故障"
	}
	if call.HasProblem {
		if code := finalFailCode(call); code > 0 {
			return "呼叫以 " + strconv.Itoa(code) + " 结束（状态机判定异常，规则未产出问题结论）"
		}
		return "状态机判定异常（规则未产出问题结论）"
	}
	if call.State == dialog.StateEnded {
		return "未发现故障（仅提示级观察）"
	}
	return "未发现故障"
}

// finalFailCode 从对话信令里找最后一个 >=300 的最终响应码（0 = 无）。
// 状态机 HasProblem 只在非豁免的 >=300 上置位，因此走到这里的码即失败码。
func finalFailCode(call *dialog.Call) int {
	code := 0
	for _, m := range call.Msgs {
		if m == nil || m.IsRequest {
			continue
		}
		if c := statusOf(m.Status); c >= 300 {
			code = c
		}
	}
	return code
}

func hypothesis(f rules.Finding, inv *topology.Inventory, all []rules.Finding) *Hypothesis {
	seg := segmentOf(f, inv)
	comp := componentOf(f, inv)
	base := Hypothesis{
		Severity: f.Severity, Confidence: f.Confidence,
		RuleIDs: []string{f.RuleID}, Evidence: f.Evidence, Segment: seg, Component: comp,
	}
	switch f.RuleID {
	case "R-HOP-02":
		base.Title = "媒体段缺失"
		base.Cause = "RTP 在 " + inv.NodeName(f.PeerHop) + " 有观测、到 " + inv.NodeName(f.Hop) +
			" 侧消失：媒体在 " + seg + " 链路上被丢弃或阻断（中间设备丢包、NAT/防火墙策略、路由不通）"
		base.Chain = []string{
			"症状：" + f.Text,
			"机理：发送侧网卡有包、接收侧网卡无包，断点在两跳之间的转发路径",
			"影响：单向语音/无声，信令可能仍正常",
		}
		base.NextSteps = []string{
			"在 " + inv.NodeName(f.Hop) + " 侧抓包确认该五元组是否到达（tcpdump -ni eth0 udp）",
			"检查 " + seg + " 之间的 NAT/防火墙会话表与丢包计数",
			"用两侧 agent 的 pcap 证据环核对最后一包的到达时间",
		}
		base.Confidence = bump(f.Confidence, 0.05)
	case "R-HOP-01":
		method := hopMethod(f.Text)
		base.Title = "信令段丢失"
		base.Cause = "请求 " + method + " 在 " + inv.NodeName(f.PeerHop) + " 观测到、到 " +
			inv.NodeName(f.Hop) + " 未观测到：信令在 " + seg + " 丢失或未被转发"
		base.Chain = []string{
			"症状：" + f.Text,
			"机理：发送侧已发出，接收侧没有收到该事务",
			"影响：呼叫停在中间状态或对端等待超时",
		}
		base.NextSteps = []string{
			"检查 " + inv.NodeName(f.PeerHop) + " 到 " + inv.NodeName(f.Hop) + " 之间的转发规则/路由/ACL",
			"在接收侧确认是否收到同 Call-ID/CSeq 的报文",
			"若为 ACK 丢失，核对 200 OK 重传与最终拆链时间",
		}
		base.Confidence = bump(f.Confidence, 0.05)
	case "R-MEDIA-03":
		base.Title = "媒体单向"
		base.Cause = "该媒体腿只有单方向有 RTP（缺失方向 " + seg + "）；发送侧未发、中途丢弃还是接收侧丢弃，需两侧抓包确认"
		base.Chain = []string{
			"症状：" + f.Text,
			"机理：SDP 协商的双向端口只观测到一条流",
			"影响：单通/无声",
		}
		base.NextSteps = []string{
			"在缺失方向两端抓包确认最后一包出现在哪一跳",
			"核对 SDP c=/m= 与 NAT/中继改写后的实际地址端口",
			"确认发送侧是否真正启动发流",
		}
		base.Confidence = bump(f.Confidence, 0.0)
	case "R-MEDIA-07":
		base.Title = "媒体中途中断"
		base.Cause = "RTP 在通话结束前停止收包；常见于 NAT/防火墙 UDP 会话老化或单侧路径中断，需以最后一包时间定位"
		base.Chain = []string{
			"症状：" + f.Text,
			"机理：流曾经活跃但提前停止，而信令直到挂断都正常",
			"影响：通话中途单通/无声",
		}
		base.NextSteps = []string{
			"在各采集点核对该五元组最后一包的到达时间，定位停止点",
			"检查 NAT/防火墙的 UDP 会话超时配置",
			"确认 RTP 没有走旁路导致中间设备提前回收映射",
		}
	case "R-MEDIA-08":
		base.Title = "DTMF 协商缺失"
		comp := comp
		if comp == "" {
			comp = inv.NodeName(f.Hop)
		}
		base.Component = comp
		base.Cause = "被叫侧 answer 未包含 telephone-event（RFC2833）：DTMF 无法透传，IVR/按键业务会失败"
		base.Chain = []string{
			"症状：" + f.Text,
			"机理：offer 支持 RFC2833，但 answer 把 telephone-event 去掉了",
			"影响：按键无响应，语音可能正常",
		}
		base.NextSteps = []string{
			"检查 " + comp + " 的 SDP 编码配置（是否剥离 telephone-event/2833）",
			"确认终端/网关是否改写 SDP 编码列表",
			"必要时改用 SIP INFO 或带内 DTMF 作为兜底",
		}
	case "R-SIG-02":
		code := statusOf(f.Text)
		base.Title = "呼叫被 " + strconv.Itoa(code) + " 拒绝"
		// 只陈述能从观测确证的：拒绝发生在哪个组件段、响应码是多少。
		// 具体原因（路由/策略/资源/编码协商等）证据不足，不作断言，
		// 交给组件日志或 AI 深度诊断——优先准确率而不是诊断率。
		base.Cause = "拒绝由 " + comp + "（" + seg + "）生成；具体原因需结合该组件日志确认，或交给 AI 深度诊断"
		base.Chain = []string{
			"症状：" + f.Text,
			"机理：拒绝由 " + comp + " 生成，呼叫未进入媒体阶段",
			"影响：呼叫建立失败",
		}
		base.NextSteps = []string{
			"查看 " + comp + " 该时刻的日志与原因说明",
			"核对拒绝方收到请求的上下文（路由/鉴权/SDP）",
		}
		base.Confidence = bump(f.Confidence, 0.0)
	case "R-SIG-01", "R-SIG-05":
		base.Title = "呼叫建立超时"
		base.Cause = inv.NodeName(f.Hop) + " 发出请求后未收到最终响应，或 1xx 后长期无进展：下一跳未响应/响应丢失"
		base.Chain = []string{
			"症状：" + f.Text,
			"机理：请求已发出，但对端没有回最终响应",
			"影响：呼叫建立失败或长时间振铃",
		}
		base.NextSteps = []string{"检查下一跳服务健康与负载", "核对请求是否到达下一跳（逐跳抓包）", "检查响应是否在回程被丢弃"}
	case "R-MEDIA-01", "R-MEDIA-02":
		base.Title = "媒体质量异常"
		base.Cause = seg + " 方向出现丢包/抖动；具体瓶颈（网络拥塞、链路质量、设备限速）需结合链路指标确认"
		base.Chain = []string{"症状：" + f.Text, "机理：RTP 统计出现持续丢包/高抖动", "影响：断续、杂音或机器人声"}
		base.NextSteps = []string{"检查 " + seg + " 链路的带宽/丢包/队列指标", "核对是否与并发量相关", "确认采集点设备是否有丢包计数"}
	case "R-MEDIA-04":
		base.Title = "协商成功但无媒体"
		base.Cause = "SDP 协商完成，但 " + inv.NodeName(f.Hop) + " 侧没有观测到任何 RTP：媒体路径未建立或被完全阻断"
		base.Chain = []string{"症状：" + f.Text, "机理：信令成功但没有任何 RTP 流", "影响：完全无声"}
		base.NextSteps = []string{"检查媒体端口是否被防火墙阻断", "核对 SDP 地址是否可达", "检查终端/中继是否启动发流"}
	case "R-MEDIA-05":
		base.Title = "编解码不一致"
		base.Cause = "offer/answer 编码不一致，可能导致转码失败或单通"
		base.NextSteps = []string{"核对双方 profile 与编码优先级", "检查是否强制转码"}
	case "R-MEDIA-06":
		base.Title = "未知 RTP 流"
		base.Cause = "存在未关联到任何通话腿的 RTP 流：可能是旁路媒体、错配端口或残留会话"
		base.NextSteps = []string{"核对五元组与 SDP 是否一致", "检查是否有其他业务共用端口段"}
	case "R-NAT-02":
		base.Title = "媒体源地址与 SDP 不一致"
		base.Cause = "RTP 实际源地址不在 SDP 声明端点中：NAT 改写或媒体旁路，回程可能不可达"
		base.NextSteps = []string{"核对 NAT/中继改写后的地址端口", "确认 SDP c= 与实际发包地址"}
	case "R-NAT-01":
		base.Title = "SDP 地址与信令源不一致"
		base.Cause = "offer 的 SDP 连接地址与信令源 IP 不同：NAT 或媒体中继改写（中继场景属正常形态）"
		base.NextSteps = []string{"确认该地址是否为已知中继", "核对 NAT 映射与 SDP 改写策略"}
	case "R-INT-01":
		base.Title = "对话未正常结束"
		base.Cause = "已应答但未观测到 BYE：对话超时拆链或单侧异常释放"
		base.Chain = []string{"症状：" + f.Text, "机理：缺少 BYE 事务", "影响：资源悬挂、计费异常"}
		base.NextSteps = []string{"检查双方挂断流程与超时定时器", "确认 BYE 是否在链路上丢失", "检查会话资源是否释放"}
	case "R-INT-03":
		base.Title = "通话建立后立即结束"
		base.Cause = "呼叫建立后 2s 内结束：被叫拒接、媒体失败或策略拆线"
		base.NextSteps = []string{"查看挂断方与原因码", "核对媒体是否建立", "检查业务侧策略"}
	default:
		base.Title = f.RuleID
		base.Cause = f.Text
		if f.Cause != "" { // 自定义规则/AI 结论自带根因：直接采用
			base.Title = f.Text
			base.Cause = f.Cause
			base.Chain = []string{"症状：" + f.Text, "根因：" + f.Cause}
		}
	}
	if base.Component == "" {
		base.Component = inv.NodeName(f.Hop)
	}
	if len(base.NextSteps) == 0 {
		base.NextSteps = []string{"结合信令/媒体证据与组件日志进一步确认"}
	}
	return &base
}

// CauseFor 返回单条结论的根因摘要（落库 diagnoses.cause 用）。
func CauseFor(f rules.Finding, inv *topology.Inventory) string {
	h := hypothesis(f, inv, nil)
	if h == nil {
		return ""
	}
	if h.Segment != "" {
		return h.Cause + "（" + h.Segment + "）"
	}
	return h.Cause
}

// coveredConfidence 是「规则已准确定位」的置信度阈值：Problem 结论达到该值
// 才有可能视为已覆盖（还要满足 localizationRules）。
const coveredConfidence = 0.7

// localizationRules 是「确定性定位故障点」的规则集：它们的结论建立在跨采集点
// 不对称观测上（A 有 B 无 → 断点在 A→B 之间），观测本身即定位。其余规则
// （拒绝码、丢包率、中途中断等）只陈述症状——看到什么，不构成根因定位：
// 这类问题通话应交给 AI 推测（优先准确率而不是诊断率）。自定义规则
// （category=custom）是人工确认过的根因，天然算已定位。
var localizationRules = map[string]bool{
	"R-HOP-01": true, "R-HOP-02": true, "R-MEDIA-03": true,
}

// CoveredByRules 判断内置规则（含自定义规则）是否已准确定位问题：
// Problem 且置信度达标，且结论来自定位型规则或人工确认的自定义规则。
// 返回 false 时，未定位的问题通话才会送 AI 推测根因。
func CoveredByRules(findings []rules.Finding) bool {
	for _, f := range findings {
		if !f.Problem || f.Confidence < coveredConfidence {
			continue
		}
		if localizationRules[f.RuleID] || f.Category == "custom" {
			return true
		}
	}
	return false
}

// SegmentOf 返回结论的组件段（"A→B" 或单组件），落库/UI 展示用。
func SegmentOf(f rules.Finding, inv *topology.Inventory) string {
	return segmentOf(f, inv)
}

// segmentOf 计算结论的组件段：跨 hop 结论用 A→B；有端点用 IP→组件 映射；
// 信令结论用“响应/请求来源 → 观测 hop”；否则退回观测 hop。
func segmentOf(f rules.Finding, inv *topology.Inventory) string {
	if f.PeerHop != "" {
		from, to := inv.NodeName(f.PeerHop), inv.NodeName(f.Hop)
		if from != "" && to != "" && from != to {
			return from + "→" + to
		}
	}
	if f.SrcIP != "" && f.DstIP != "" {
		from, to := inv.NodeID(f.SrcIP), inv.NodeID(f.DstIP)
		if from != "" && to != "" && from != to {
			return from + "→" + to
		}
	}
	if f.SrcIP != "" && f.Hop != "" {
		from, to := inv.NodeID(f.SrcIP), inv.NodeName(f.Hop)
		if from != "" && to != "" && from != to {
			return from + "→" + to
		}
		return from
	}
	if f.Hop != "" {
		return inv.NodeName(f.Hop)
	}
	return ""
}

func componentOf(f rules.Finding, inv *topology.Inventory) string {
	if f.PeerHop != "" {
		if n := inv.NodeName(f.Hop); n != "" {
			return n
		}
	}
	media := strings.HasPrefix(f.RuleID, "R-MEDIA") || f.RuleID == "R-NAT-02"
	if media && f.DstIP != "" {
		if id := inv.NodeID(f.DstIP); id != "" {
			return id
		}
	}
	if f.SrcIP != "" {
		if id := inv.NodeID(f.SrcIP); id != "" {
			return id
		}
	}
	if f.Hop != "" {
		return inv.NodeName(f.Hop)
	}
	return ""
}

func rank(sev string) int {
	switch sev {
	case rules.SeverityCritical:
		return 3
	case rules.SeverityImportant:
		return 2
	case rules.SeverityInfo:
		return 1
	}
	return 0
}

func bump(c, d float64) float64 {
	c += d
	if c > 0.99 {
		return 0.99
	}
	return c
}

// statusOf 从“呼叫被 488 拒绝”提取状态码；失败返回 0。
func statusOf(text string) int {
	fs := strings.Fields(text)
	for _, f := range fs {
		if n, err := strconv.Atoi(f); err == nil && n >= 100 && n < 700 {
			return n
		}
	}
	return 0
}

// hopMethod 从 R-HOP-01 的结论文本提取方法名（"信令 ACK（CSeq ACK）在 hop…"）。
func hopMethod(text string) string {
	rest := strings.TrimPrefix(text, "信令 ")
	if i := strings.IndexAny(rest, " （("); i > 0 {
		return rest[:i]
	}
	return rest
}

// FormatPercent 供调试/日志使用的百分比格式。
func FormatPercent(v float64) string {
	return fmt.Sprintf("%.1f%%", v)
}
