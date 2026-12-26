// Package metrics 提供 agent 级 Prometheus 指标：包分类计数、规则命中、
// 活跃 RTP 流与攒批大小观测。全部注册在默认注册表（prometheus.DefaultRegisterer），
// web 侧经 promhttp 暴露 /metrics，流水线各分流/收尾点调用埋点 helper。
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
)

var (
	packetsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "siptrace_packets_total",
			Help: "按分类累计处理的包数（kind: sip|rtp|other|dropped_parse）",
		},
		[]string{"kind"},
	)
	ruleHitsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "siptrace_rule_hits_total",
			Help: "规则命中累计（rule_id × severity，低基数：规则 ID × 3 级）",
		},
		[]string{"rule_id", "severity"},
	)
	activeStreams = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "siptrace_active_streams",
			Help: "收尾时点的活跃 RTP 流数（流表快照长度）",
		},
	)
	flushBatchSize = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "siptrace_flush_batch_size",
			Help:    "信令攒批入库的批大小分布",
			Buckets: []float64{0, 1, 2, 4, 8, 16, 32, 64, 128},
		},
	)
	agentQueueDepth = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "siptrace_agent_queue_depth",
			Help: "agent 发送队列当前深度",
		},
	)
	agentBatches = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "siptrace_agent_batches_total",
			Help: "agent 已入队批次总数",
		},
	)
	agentDroppedBatches = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "siptrace_agent_dropped_batches_total",
			Help: "agent 队列满丢弃批次总数",
		},
	)
	agentSendErrors = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "siptrace_agent_send_errors_total",
			Help: "agent 上报失败（重试耗尽）总数",
		},
	)
	aiRequests = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "siptrace_ai_requests_total",
			Help: "AI 根因分析请求总数（status: ok|error）",
		},
		[]string{"status"},
	)
	aiTokensTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "siptrace_ai_tokens_total",
			Help: "AI 大模型 Token 消耗累计（project × type: prompt|completion）",
		},
		[]string{"project", "type"},
	)
	// ---- M8：HEP 入口 / 包上送 / 服务端证据 ----
	hepDgramTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "siptrace_hep_dgram_total",
			Help: "HEP3 UDP 报文处理结果（result: ok|malformed|unknown_cid|non_sip|rtcp_ok|rtcp_bad|rate_limited）",
		},
		[]string{"result"},
	)
	agentPacketsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "siptrace_agent_packets_total",
			Help: "agent 原始包上送结果（result: ok|rate_limited|queue_full）",
		},
		[]string{"result"},
	)
	evidenceWrittenBytes = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "siptrace_evidence_written_bytes_total",
			Help: "服务端证据环写入字节累计（project,env,agent）",
		},
		[]string{"project", "env", "agent"},
	)
	evidenceRateLimited = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "siptrace_evidence_rate_limited_total",
			Help: "server 侧每 agent 收包限流丢弃字节数（agent）",
		},
		[]string{"agent"},
	)
)

func init() {
	prometheus.MustRegister(packetsTotal, ruleHitsTotal, activeStreams, flushBatchSize,
		agentQueueDepth, agentBatches, agentDroppedBatches, agentSendErrors, aiRequests, aiTokensTotal,
		hepDgramTotal, agentPacketsTotal, evidenceWrittenBytes, evidenceRateLimited)
}

// IncAIRequests 递增 siptrace_ai_requests_total{status}（ok|error）。
func IncAIRequests(status string) {
	aiRequests.WithLabelValues(status).Inc()
}

// AddAITokens 累加某项目的大模型 Token 消耗（type: prompt|completion）。
func AddAITokens(project, kind string, n int64) {
	if n <= 0 {
		return
	}
	if project == "" {
		project = "default"
	}
	aiTokensTotal.WithLabelValues(project, kind).Add(float64(n))
}

// IncPackets 递增 siptrace_packets_total{kind}（kind: sip|rtp|other|dropped_parse）。
func IncPackets(kind string) {
	packetsTotal.WithLabelValues(kind).Inc()
}

// IncRuleHits 递增 siptrace_rule_hits_total{rule_id, severity}（每条 finding 一次）。
func IncRuleHits(ruleID, severity string) {
	ruleHitsTotal.WithLabelValues(ruleID, severity).Inc()
}

// SetActiveStreams 设置活跃 RTP 流数（finalize 从流表快照长度取值）。
func SetActiveStreams(n int) {
	activeStreams.Set(float64(n))
}

// ObserveFlushBatchSize 观测一次信令攒批入库的批大小。
func ObserveFlushBatchSize(n int) {
	flushBatchSize.Observe(float64(n))
}

// SetAgentQueueDepth 设置 agent 发送队列当前深度（入队/丢弃后刷新）。
func SetAgentQueueDepth(n int) {
	agentQueueDepth.Set(float64(n))
}

// IncAgentBatches 递增 agent 已入队批次总数。
func IncAgentBatches() {
	agentBatches.Inc()
}

// IncAgentDroppedBatches 递增 agent 因队列满丢弃的批次总数。
func IncAgentDroppedBatches() {
	agentDroppedBatches.Inc()
}

// IncAgentSendErrors 递增 agent 上报失败（重试耗尽）总数。
func IncAgentSendErrors() {
	agentSendErrors.Inc()
}

// IncHEPDgram 递增 siptrace_hep_dgram_total{result}。
func IncHEPDgram(result string) {
	hepDgramTotal.WithLabelValues(result).Inc()
}

// IncAgentPackets 递增 siptrace_agent_packets_total{result}（ok|rate_limited|queue_full）。
func IncAgentPackets(result string) {
	agentPacketsTotal.WithLabelValues(result).Inc()
}

// AddEvidenceWritten 累加服务端证据环写入字节（project,env,agent 维度）。
func AddEvidenceWritten(project, env, agent string, n int) {
	evidenceWrittenBytes.WithLabelValues(project, env, agent).Add(float64(n))
}

// AddEvidenceRateLimited 累加 server 侧某 agent 被限流丢弃的字节数。
func AddEvidenceRateLimited(agent string, n int) {
	evidenceRateLimited.WithLabelValues(agent).Add(float64(n))
}
