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
)

func init() {
	prometheus.MustRegister(packetsTotal, ruleHitsTotal, activeStreams, flushBatchSize)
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
