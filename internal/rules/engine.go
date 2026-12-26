// Package rules 提供规则引擎：以单通话聚合（信令 + 媒体腿 + RTP 流）为输入，
// 产出诊断结论（Finding）。规则经 register 注册进包级 registry，
// Evaluate 按注册顺序跑全部规则；流水线经 RulesEngine 抽象依赖注入使用。
package rules

import (
	"fmt"

	"siptrace/internal/dialog"
	"siptrace/internal/media"
	"siptrace/internal/rtp"
	"siptrace/internal/sip"
)

// 严重级别常量（M2 统一取值，入库 diagnoses.severity）。
const (
	SeverityCritical  = "严重"
	SeverityImportant = "重要"
	SeverityInfo      = "提示"
)

// Input 是一次规则评估的输入：单通话的完整聚合。
type Input struct {
	Call         *dialog.Call      // 对话信令状态（含 Msgs）
	Legs         []media.LegRow    // 该通话的媒体腿（含 Offer/Answer 编码拆分）
	Streams      []rtp.StreamStats // 归属到该通话的 RTP 流统计
	Msgs         []*sip.Message    // 信令消息原文
	SDPOfferAddr string            // offer SDP 会话级地址（媒体地址类规则用，Task 12）
	StreamIPs    []string          // RTP 流端去重 IP 列表（媒体地址类规则用，Task 12）
	Hops         []HopView         // 各 hop 的观测视图（见 HopView：同一 Hop 可有多条，规则须按 Hop 聚合/DISTINCT 计数）
	// MediaHops 标记哪些 hop 应当看到媒体（信令代理为 false）。nil 表示
	// 未提供拓扑角色，保持 M3 行为（所有 hop 参与 R-HOP-02）。
	MediaHops map[string]bool
	// RelayIPs 是媒体中继/B2BUA 的地址集合：SDP c= 落在这些地址上属正常
	// 中继改写，R-NAT-01 不再报 NAT 不一致。
	RelayIPs map[string]bool
	// BuiltinOverrides 是规则知识库对内置 21 条规则的项目/全局覆盖（M11）：
	// 键为规则 ID（如 R-SIG-01）；Enabled=false 时收尾引擎直接跳过该规则评估，
	// Severity/Problem/Cause 覆盖默认产出。
	BuiltinOverrides map[string]BuiltinOverride
}

// BuiltinOverride 表示对单条内置规则的运行时覆盖参数（来自规则知识库两层继承）。
type BuiltinOverride struct {
	Enabled  bool
	Severity string // 空串表示沿用默认
	Problem  *bool  // nil 表示沿用默认
	Cause    string // 非空表示附加/覆盖默认根因说明
}

// HopView 是单 hop 的一次观测视图（跨 hop 规则用，M3 Task 7 规则消费）。
//
// 同一 Hop 可能对应多条视图：B2BUA 组内每个成员（不同 Call-ID）在该 hop
// 各产生一条（Hop 相同、Call 不同）。规则必须按 Hop 聚合（例如合并同 Hop
// 的 Legs/Streams），并以 DISTINCT Hop 计数；不得假设 Hop 唯一，也不得
// 依赖切片顺序——收尾引擎按 (Hop, Call.CallID) 稳定排序后传入。
type HopView struct {
	Hop     string
	Call    *dialog.Call
	Legs    []media.LegRow
	Streams []rtp.StreamStats
}

// Summarize 构造诊断摘要文本（分级计数），供 calls.diag_summary。
// 文本格式与 M2 一致；无结论返回空串（空摘要即"无诊断"）。
func Summarize(fs []Finding) string {
	var crit, imp, info int
	for _, f := range fs {
		switch f.Severity {
		case SeverityCritical:
			crit++
		case SeverityImportant:
			imp++
		case SeverityInfo:
			info++
		}
	}
	if len(fs) == 0 {
		return ""
	}
	return fmt.Sprintf("%d 条诊断（%d 严重 / %d 重要 / %d 提示）", len(fs), crit, imp, info)
}

// StreamIPs 汇总流端去重 IP（保持出现顺序），供规则输入 StreamIPs。
func StreamIPs(stats []rtp.StreamStats) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, s := range stats {
		for _, ip := range []string{s.SrcIP, s.DstIP} {
			if ip == "" {
				continue
			}
			if _, ok := seen[ip]; ok {
				continue
			}
			seen[ip] = struct{}{}
			out = append(out, ip)
		}
	}
	return out
}

// Evidence 是结论引用的证据片段（规格统一小写 JSON 键）。
type Evidence struct {
	Type string `json:"type"` // pcap|msg|stream|leg
	Ref  string `json:"ref"`  // 定位（如消息序号或流标识）
	Ts   int64  `json:"ts"`   // unix 毫秒
}

// Finding 是一条规则结论。
//
// Hop/PeerHop/SrcIP/DstIP 用于组件归属：规则只填原始观测，组件名映射在
// server 收尾层完成（规则包不依赖拓扑清单）。Problem 表示该结论是否构成
// 通话故障——提示级观察（BYE 发起方、建立耗时）为 false，媒体/信令异常
// 即使级别为“提示”（如 DTMF 未协商）也可为 true。
type Finding struct {
	RuleID     string
	Category   string
	Severity   string
	Confidence float64
	Text       string
	Evidence   []Evidence
	Hop        string // 观测/责任 hop（agent_id，通常即组件名）
	PeerHop    string // 跨 hop 结论的另一端（缺失侧/对端）
	SrcIP      string // 相关端点（媒体方向或信令源）
	DstIP      string
	Problem    bool
	Cause      string // 自带根因（自定义规则/AI 结论）；空则由 analysis 映射
}

// RulesEngine 是规则引擎抽象：给定通话聚合输入，返回诊断结论。
// Task 8 实现注册表 + 真实 Evaluate；流水线经依赖注入使用。
type RulesEngine interface {
	Evaluate(inp Input) []Finding
}

// NullEngine 是空实现：不产出任何结论。
// 默认注入给流水线，保证无规则时整条链路仍可跑通。
type NullEngine struct{}

func (NullEngine) Evaluate(Input) []Finding { return nil }

// Rule 是一条注册规则。
type Rule struct {
	ID  string
	Run func(in Input) *Finding // 命中返回 *Finding，未命中返回 nil
}

var registry []Rule

func register(r Rule) { registry = append(registry, r) }

// Evaluate 跑全部注册规则，返回命中结论（支持按规则知识库覆盖跳过停用规则或覆盖级别/根因）。
func Evaluate(in Input) []Finding {
	out := make([]Finding, 0)
	for _, r := range registry {
		if ov, ok := in.BuiltinOverrides[r.ID]; ok && !ov.Enabled {
			continue
		}
		if f := r.Run(in); f != nil {
			if ov, ok := in.BuiltinOverrides[r.ID]; ok {
				if ov.Severity != "" {
					f.Severity = ov.Severity
				}
				if ov.Problem != nil {
					f.Problem = *ov.Problem
				}
				if ov.Cause != "" {
					f.Cause = ov.Cause
				}
			}
			out = append(out, *f)
		}
	}
	return out
}
