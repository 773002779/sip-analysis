// NAT/SDP 类规则（R-NAT-01..03）：以 SDP 声明地址与实际信令/媒体源地址的
// 一致性为依据的诊断。SDPOfferAddr 由流水线自 offer SDP 提取；信令源 IP
// 依赖 sip.Message.SrcIP（M2 流水线喂包赋值，零值时规则自然不触发——
// 与 R-SIG-04/05 的 Ts 同模式）。
package rules

import (
	"strconv"
	"strings"
)

// categoryNAT NAT/SDP 类规则的统一分类（diagnoses.category 入库值，
// 与 Task 8 规格 Finding.Category 注释的取值集对齐）。
const categoryNAT = "NAT/SDP"

func init() {
	register(Rule{ID: "R-NAT-01", Run: ruleNat01})
	register(Rule{ID: "R-NAT-02", Run: ruleNat02})
	register(Rule{ID: "R-NAT-03", Run: ruleNat03})
}

// ruleNat01 SDP 地址与实际源 IP 不一致：offer 会话级 c= 地址（SDPOfferAddr）
// 与承载它的首 INVITE 实际源 IP（SrcIP）不同。
//
// 中继白名单：c= 地址属于 media-relay/b2bua 组件时，这是 rtpengine/SBC
// 的正常改写（信令源与媒体锚点本就不同），不报 NAT 异常——否则 B 侧每个
// 正常通话都会带一条“重要”噪声。
func ruleNat01(in Input) *Finding {
	if in.SDPOfferAddr == "" {
		return nil
	}
	inv := firstInvite(in.Msgs)
	if inv < 0 || in.Msgs[inv].SrcIP == "" {
		return nil
	}
	if in.Msgs[inv].SrcIP == in.SDPOfferAddr {
		return nil
	}
	if in.RelayIPs[in.SDPOfferAddr] {
		return nil // 已知媒体中继/B2BUA：SDP 改写属正常形态
	}
	return &Finding{
		RuleID: "R-NAT-01", Category: categoryNAT,
		Severity: SeverityImportant, Confidence: 0.85,
		Text:     "SDP 连接地址 " + in.SDPOfferAddr + " 与信令源 IP " + in.Msgs[inv].SrcIP + " 不一致",
		Evidence: []Evidence{msgEvidence(in.Msgs[inv], inv)},
		Hop:      in.Msgs[inv].Hop, SrcIP: in.Msgs[inv].SrcIP, DstIP: in.SDPOfferAddr,
		Problem: true,
	}
}

// ruleNat02 RTP 实际源地址 ≠ SDP 声明地址：流的 SrcIP 不落在任一腿两端点的
// IP 集（LocalEP/RemoteEP 的 host 部分）内——实际媒体源与协商地址不符
// （NAT 地址重写或旁路流）。取首个命中流。无腿不判：无 SDP 参照
// 无从比对（与 R-MEDIA-06 同理由）。
func ruleNat02(in Input) *Finding {
	if len(in.Legs) == 0 {
		return nil
	}
	declared := map[string]bool{} // SDP 声明的端点 IP 集（空端点不计入）
	for _, l := range in.Legs {
		for _, ep := range []string{l.LocalEP, l.RemoteEP} {
			if h := hostOf(ep); h != "" {
				declared[h] = true
			}
		}
	}
	if len(declared) == 0 {
		return nil // 端点全为空：无可用声明地址
	}
	for si, s := range in.Streams {
		if s.SrcIP == "" || declared[s.SrcIP] {
			continue
		}
		return &Finding{
			RuleID: "R-NAT-02", Category: categoryNAT,
			Severity: SeverityImportant, Confidence: 0.85,
			Text:     "RTP 源地址 " + s.SrcIP + " 未在 SDP 声明端点中",
			Evidence: []Evidence{streamEvidence(s, si)},
			Hop:      s.Hop, SrcIP: s.SrcIP, DstIP: s.DstIP, Problem: true,
		}
	}
	return nil
}

// ruleNat03 媒体端口异常：任一腿端点端口为 0（answer 侧 m= port=0，对端
// 拒收媒体——通话被搁置/无媒体意图）。与 R-MEDIA-04 的区分：本规则指向
// SDP 层显式 port=0，而非"协商成功但无流"。取首个命中腿；空端点无端口
// 可言不判（portOf 对空端点返回 -1）。
func ruleNat03(in Input) *Finding {
	for li, l := range in.Legs {
		if portOf(l.LocalEP) == 0 || portOf(l.RemoteEP) == 0 {
			return &Finding{
				RuleID: "R-NAT-03", Category: categoryNAT,
				Severity: SeverityInfo, Confidence: 0.8,
				Text:     "对端置 port=0（拒收媒体）",
				Evidence: []Evidence{legEvidence(li)},
				Hop:      l.Hop,
			}
		}
	}
	return nil
}

// hostOf 取 "ip:port" 端点的 host 部分（最后一个冒号之前；无冒号原样返回，
// 空串返回空）。
func hostOf(ep string) string {
	if i := strings.LastIndexByte(ep, ':'); i >= 0 {
		return ep[:i]
	}
	return ep
}

// portOf 取 "ip:port" 端点的端口；空端点/无冒号/非数字返回 -1，
// 与合法端口 0 区分（ruleNat03 精确判 ":0"）。
func portOf(ep string) int {
	i := strings.LastIndexByte(ep, ':')
	if i < 0 {
		return -1
	}
	n, err := strconv.Atoi(ep[i+1:])
	if err != nil {
		return -1
	}
	return n
}
