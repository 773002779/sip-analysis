package rules

import (
	"fmt"
	"strings"
)

// RuleMeta 是内置诊断规则的自然语言元数据（供管理台以非技术语言完整展示）。
type RuleMeta struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Category    string  `json:"category"`
	Severity    string  `json:"severity"`
	Confidence  float64 `json:"confidence"`
	Problem     bool    `json:"problem"`
	Condition   string  `json:"condition"`   // 触发条件（自然语言）
	Explanation string  `json:"explanation"` // 故障含义与影响说明
	Advice      string  `json:"advice"`      // 排查建议
}

// catalog 是全部 21 条内置规则的自然语言目录，顺序按分类组织便于阅读。
var catalog = []RuleMeta{
	// ---- 信令（5 条）----
	{
		ID:          "R-SIG-01",
		Name:        "呼叫无最终响应",
		Category:    "信令",
		Severity:    SeverityImportant,
		Confidence:  0.9,
		Problem:     true,
		Condition:   "主叫发出 INVITE 呼叫请求后，全程未收到任何最终响应（既未收到 2xx 接通，也未收到 4xx/5xx/6xx 拒绝）。",
		Explanation: "呼叫请求可能在中途丢失、被防火墙拦截，或对端服务无响应导致呼叫超时失败。",
		Advice:      "结合时间流查看 INVITE 到达的最后一个组件，核查该组件到下一跳的 5060 端口连通性与路由配置。",
	},
	{
		ID:          "R-SIG-02",
		Name:        "呼叫被返回错误响应码",
		Category:    "信令",
		Severity:    SeverityImportant,
		Confidence:  0.95,
		Problem:     true,
		Condition:   "通话收到 4xx/5xx/6xx 错误最终响应（排除正常的 401/407 鉴权质询与主叫主动取消的 487）。",
		Explanation: "例如 404 空号/路由不存在、486 被叫忙、403 拒绝、503 服务不可用等，直接导致呼叫建立失败。",
		Advice:      "对照发出错误响应码的组件与状态行原因短语，核查号码路由、中继鉴权或被叫端在线状态。",
	},
	{
		ID:          "R-SIG-03",
		Name:        "SIP 报文发生重传",
		Category:    "信令",
		Severity:    SeverityInfo,
		Confidence:  0.8,
		Problem:     false,
		Condition:   "在同一采集点观测到内容完全相同的 SIP 报文重复发送。",
		Explanation: "UDP 传输下出现信令丢包或对端处理响应偏慢，触发 SIP 定时器重发（属于提示信息，不单独判定为故障）。",
		Advice:      "若伴随接通慢或超时，检查网络丢包、MTU 分片及代理/FreeSWITCH 处理耗时。",
	},
	{
		ID:          "R-SIG-04",
		Name:        "呼叫接通耗时过长",
		Category:    "信令",
		Severity:    SeverityInfo,
		Confidence:  0.7,
		Problem:     false,
		Condition:   "从发出 INVITE 到收到 2xx 接通响应的时间间隔超过 3 秒。",
		Explanation: "用户主观感受振铃或接通等待偏久（属于提示信息，常见于久振未接、跨网重传或后端寻址耗时）。",
		Advice:      "对比各跳时间差（+Δt），判断延迟发生在信令转发阶段还是被叫振铃阶段。",
	},
	{
		ID:          "R-SIG-05",
		Name:        "振铃后长时间无后续进展",
		Category:    "信令",
		Severity:    SeverityImportant,
		Confidence:  0.75,
		Problem:     true,
		Condition:   "收到 180 振铃（Ringing）响应后，超过 30 秒未出现任何后续信令（既未 200 接通也未取消/挂断）。",
		Explanation: "被叫终端可能已异常卡死、漏发 200 OK，或振铃后的状态回传链路中断。",
		Advice:      "检查被叫终端日志及 180 振铃之后的 Contact/Record-Route 路由是否可达。",
	},

	// ---- 媒体质量（8 条）----
	{
		ID:          "R-MEDIA-01",
		Name:        "媒体流丢包率过高",
		Category:    "媒体质量",
		Severity:    SeverityImportant,
		Confidence:  0.9,
		Problem:     true,
		Condition:   "单条 RTP 媒体流达到统计样本门槛（≥50 包）且丢包率超过 5%（超过 15% 自动升为「严重」级别）。",
		Explanation: "明显网络丢包会造成通话听感断续、字句缺失、杂音或卡顿。",
		Advice:      "在媒体拓扑图对比相邻跳同一方向流的丢包变化，定位丢包首次突增的链路段或 NAT/防火墙限速策略。",
	},
	{
		ID:          "R-MEDIA-02",
		Name:        "媒体流网络抖动过大",
		Category:    "媒体质量",
		Severity:    SeverityImportant,
		Confidence:  0.85,
		Problem:     true,
		Condition:   "RTP 媒体流的最大网络抖动超过 50ms。",
		Explanation: "链路排队拥塞或无线/WAN 波动会导致语音延迟、变速、机械音，严重时触发抖动缓冲区丢包。",
		Advice:      "检查高抖动所在网段的带宽利用率、QoS/DSCP 队列保障，或核对终端侧网络质量。",
	},
	{
		ID:          "R-MEDIA-03",
		Name:        "单通（仅单向媒体流）",
		Category:    "媒体质量",
		Severity:    SeverityCritical,
		Confidence:  0.9,
		Problem:     true,
		Condition:   "通话已完成 SDP 媒体协商，但某条媒体腿上只观测到单个方向的 RTP 流量，完全缺少反方向回流。",
		Explanation: "典型「单通」故障（一方听得到，另一方完全听不到），最常见于 NAT 穿越失败、防火墙单向放行或对称 NAT 未开启中继改写。",
		Advice:      "在媒体拓扑图核查缺失方向最后出现的节点，重点检查 NAT 映射、SDP c= 地址改写与 RTPengine 双向转发策略。",
	},
	{
		ID:          "R-MEDIA-04",
		Name:        "已接通但全程无媒体流",
		Category:    "媒体质量",
		Severity:    SeverityCritical,
		Confidence:  0.9,
		Problem:     true,
		Condition:   "通话信令已 200 OK 接通且完成了 SDP 媒体协商，但全程未抓到任何 RTP 媒体包。",
		Explanation: "通话双方均听不到声音（双向无声），通常源于 UDP 媒体端口被防火墙拦截、SDP 地址不可达或编解码协商异常。",
		Advice:      "核对 Offer/Answer SDP 中的 IP 与端口是否一致，检查中间防火墙及 RTPengine 端口段放行规则。",
	},
	{
		ID:          "R-MEDIA-05",
		Name:        "音频编码协商不匹配",
		Category:    "媒体质量",
		Severity:    SeverityImportant,
		Confidence:  0.85,
		Problem:     true,
		Condition:   "主叫 Offer SDP 提供的音频编码集合与被叫 Answer SDP 选定的编码没有交集。",
		Explanation: "双方无法用同一种音频编码解码媒体，通常表现为接通无声、快速挂机或 488 拒绝。",
		Advice:      "检查 B2BUA/代理的编码转码（transcoding）或编码过滤白名单配置，确保两端存在公共编码（如 PCMU/PCMA）。",
	},
	{
		ID:          "R-MEDIA-06",
		Name:        "存在未归属到协商腿的 RTP 流",
		Category:    "媒体质量",
		Severity:    SeverityInfo,
		Confidence:  0.6,
		Problem:     false,
		Condition:   "观测到的 RTP 流 IP/端口未匹配到本通话任何 SDP 协商记录的媒体腿。",
		Explanation: "常见于中间组件做了 NAT/媒体端口改写、采集覆盖不全或串入其它并发流（属于提示观察）。",
		Advice:      "核对组件清单 IP 归属及 SDP 改写节点两侧抓包是否完整。",
	},
	{
		ID:          "R-MEDIA-07",
		Name:        "通话中途媒体流提前中断",
		Category:    "媒体质量",
		Severity:    SeverityImportant,
		Confidence:  0.8,
		Problem:     true,
		Condition:   "通话总时长达到 10 秒以上，但 RTP 媒体流在挂断前 5 秒以上即已停止发包。",
		Explanation: "通话尚未挂断但语音突然静默，常见于 NAT 映射超时、网络闪断、静音抑制（VAD）触发或终端异常停发。",
		Advice:      "检查 NAT UDP 会话保活超时、终端是否误开激进 VAD，以及中断时刻前后的网络抖动/丢包情况。",
	},
	{
		ID:          "R-MEDIA-08",
		Name:        "DTMF 按键能力协商不一致",
		Category:    "媒体质量",
		Severity:    SeverityInfo,
		Confidence:  0.8,
		Problem:     true,
		Condition:   "主叫 Offer SDP 声明了 telephone-event（RFC 2833/4733 按键事件），但某一跳的应答 SDP 未包含对应能力。",
		Explanation: "通话语音本身通常正常，但用户在 IVR 菜单中按数字键可能无反应或错乱。",
		Advice:      "检查 B2BUA/代理是否透传 telephone-event 编码，或统一两端的 DTMF 模式（RFC 2833 / SIP INFO）。",
	},

	// ---- 通话中断（3 条）----
	{
		ID:          "R-INT-01",
		Name:        "通话异常掉话（缺少 BYE）",
		Category:    "通话中断",
		Severity:    SeverityCritical,
		Confidence:  0.85,
		Problem:     true,
		Condition:   "通话已 200 OK 接通，但在未收到任何 BYE 挂断请求的情况下结束（超过空闲超时）。",
		Explanation: "非正常挂机，可能是网络突然断开、终端/服务器崩溃、或 BYE 路由不可达导致的异常掉话。",
		Advice:      "核查最后活跃时间前后的信令连通性、NAT 会话表及 B2BUA/终端的会话定时器（Session-Timers）配置。",
	},
	{
		ID:          "R-INT-02",
		Name:        "记录挂机发起方",
		Category:    "通话中断",
		Severity:    SeverityInfo,
		Confidence:  0.9,
		Problem:     false,
		Condition:   "通话正常收到 BYE 请求并结束，记录主动发起挂机的一方。",
		Explanation: "用于区分主叫挂机还是被叫挂机，属于通话过程事实记录，不代表故障。",
		Advice:      "结合业务诉求判断是否符合预期挂机方。",
	},
	{
		ID:          "R-INT-03",
		Name:        "通话超短（不足 2 秒即结束）",
		Category:    "通话中断",
		Severity:    SeverityImportant,
		Confidence:  0.7,
		Problem:     true,
		Condition:   "通话从建立到结束的总持续时间短于 2 秒。",
		Explanation: "常见于接通瞬断、编解码不兼容、单通后用户立即挂机或自动应答设备/测试号秒挂。",
		Advice:      "结合媒体流与最后响应码，排查是接通无声导致用户秒挂还是信令异常拆线。",
	},

	// ---- NAT / SDP（3 条）----
	{
		ID:          "R-NAT-01",
		Name:        "SDP 媒体地址与信令源 IP 不一致",
		Category:    "NAT/SDP",
		Severity:    SeverityImportant,
		Confidence:  0.85,
		Problem:     true,
		Condition:   "非中继组件发出的 INVITE 中，SDP c= 声明的媒体 IP 与该 INVITE 的实际网络层源 IP 不一致。",
		Explanation: "终端位于 NAT 后且未启用 ICE/rport/外网地址改写，可能导致对端把 RTP 发往不可达的内网 IP 造成单通。",
		Advice:      "在 Kamailio/RTPengine/FreeSWITCH 上启用 SIP/SDP NAT 修正（fix_nated_sdp / RTPengine media-relay）。",
	},
	{
		ID:          "R-NAT-02",
		Name:        "RTP 实际源地址不在 SDP 协商端点内",
		Category:    "NAT/SDP",
		Severity:    SeverityImportant,
		Confidence:  0.85,
		Problem:     true,
		Condition:   "实际抓到的 RTP 流源 IP 不在双方 SDP 声明的任何媒体地址集合中。",
		Explanation: "说明中间存在未登记的 NAT 设备、媒体中继改写或对称 NAT 端口/IP 漂移，容易引发对端丢包或回程不通。",
		Advice:      "核对组件清单是否遗漏 NAT/中继 IP，并确认 RTPengine 是否开启了对称学习（symmetric）与正确下发自适应地址。",
	},
	{
		ID:          "R-NAT-03",
		Name:        "媒体腿端口为 0（流被停用/拒绝）",
		Category:    "NAT/SDP",
		Severity:    SeverityInfo,
		Confidence:  0.8,
		Problem:     false,
		Condition:   "SDP 媒体描述行（m=）出现端口 0，按协议规范表示该媒体流被停用或拒绝。",
		Explanation: "正常重协商（如保持音乐、视频关闭）也可能出现端口 0，作为提示信息供排查无声时参考。",
		Advice:      "若该流为主音频流，检查发起 re-INVITE/200 OK 的一侧为何将音频端口置 0。",
	},

	// ---- 跨组件链路（2 条）----
	{
		ID:          "R-HOP-01",
		Name:        "跨组件信令在中间链路丢失",
		Category:    "跨组件链路",
		Severity:    SeverityImportant,
		Confidence:  0.8,
		Problem:     true,
		Condition:   "同一条 SIP 请求在部分采集点被观测到，但在其它必经采集点缺失。",
		Explanation: "信令在相邻两个采集点之间的网络/防火墙/代理处发生丢包或被策略丢弃。",
		Advice:      "在信令时间流对照该请求最后出现与首次缺失的相邻组件，排查中间网络丢包或 ACL 限制。",
	},
	{
		ID:          "R-HOP-02",
		Name:        "跨组件媒体流在中间链路丢失",
		Category:    "跨组件链路",
		Severity:    SeverityCritical,
		Confidence:  0.85,
		Problem:     true,
		Condition:   "同一条 RTP 媒体流在部分媒体组件可见，但在另一媒体组件完全未观测到。",
		Explanation: "媒体包在两个相邻媒体组件之间被防火墙、NAT 或路由黑洞阻断。",
		Advice:      "在媒体拓扑图查看断流两侧的组件段，重点核查中间 UDP 端口段放行策略与路由走向。",
	},
}

// Catalog 返回全部内置诊断规则的自然语言元数据副本。
func Catalog() []RuleMeta {
	out := make([]RuleMeta, len(catalog))
	copy(out, catalog)
	return out
}

// MetaByID 按规则编号查询内置规则元数据。
func MetaByID(id string) (RuleMeta, bool) {
	for _, m := range catalog {
		if m.ID == id {
			return m, true
		}
	}
	return RuleMeta{}, false
}

// DescribeCustomRule 将已有自定义规则翻译为通顺的自然语言描述，便于管理台直观展示。
func DescribeCustomRule(r CustomRule) string {
	var conds []string
	if len(r.RuleIDs) > 0 {
		names := make([]string, 0, len(r.RuleIDs))
		for _, id := range r.RuleIDs {
			if m, ok := MetaByID(id); ok {
				names = append(names, fmt.Sprintf("「%s（%s）」", m.Name, id))
			} else {
				names = append(names, id)
			}
		}
		conds = append(conds, "同时命中 "+strings.Join(names, " 且 "))
	}
	if s := strings.TrimSpace(r.Segment); s != "" {
		conds = append(conds, fmt.Sprintf("故障组件段位于 %s", s))
	}
	if code := strings.TrimSpace(r.SIPCode); code != "" {
		conds = append(conds, fmt.Sprintf("最终 SIP 响应码为 %s", code))
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("当通话%s时，", strings.Join(conds, "，且")))
	if r.Problem {
		b.WriteString(fmt.Sprintf("判定为「%s」级问题", r.Severity))
	} else {
		b.WriteString(fmt.Sprintf("记录「%s」级提示", r.Severity))
	}
	if t := strings.TrimSpace(r.Text); t != "" {
		b.WriteString("，结论：" + t)
	}
	if c := strings.TrimSpace(r.Cause); c != "" {
		b.WriteString("；根因说明：" + c)
	}
	b.WriteString("。")
	return b.String()
}
