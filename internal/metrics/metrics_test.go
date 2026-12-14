package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// dumpMetrics 经 promhttp 渲染默认注册表的一次 /metrics 输出
// （httptest Recorder，不占真端口），取文本包含性断言用。
func dumpMetrics() string {
	h := promhttp.HandlerFor(prometheus.DefaultGatherer, promhttp.HandlerOpts{})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return w.Body.String()
}

func TestRegistryExposed(t *testing.T) {
	// vec 指标只有在存在序列后才出现在聚合输出（空 vec 无 family），
	// 先触碰各埋点创建序列再检查指标名。
	IncPackets("sip")
	IncRuleHits("R-TEST", "提示")
	ObserveFlushBatchSize(1)
	SetAgentQueueDepth(1)
	IncAgentBatches()
	IncAgentDroppedBatches()
	IncAgentSendErrors()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, mf := range mfs {
		names[mf.GetName()] = true
	}
	for _, want := range []string{
		"siptrace_packets_total",
		"siptrace_rule_hits_total",
		"siptrace_active_streams",
		"siptrace_flush_batch_size",
		"siptrace_agent_queue_depth",
		"siptrace_agent_batches_total",
		"siptrace_agent_dropped_batches_total",
		"siptrace_agent_send_errors_total",
	} {
		if !names[want] {
			t.Errorf("缺少指标 %s", want)
		}
	}
}

func TestAgentMetrics(t *testing.T) {
	SetAgentQueueDepth(3)
	IncAgentBatches()
	IncAgentDroppedBatches()
	IncAgentSendErrors()
	out := dumpMetrics()
	for _, want := range []string{
		"siptrace_agent_queue_depth 3",
		"siptrace_agent_batches_total",
		"siptrace_agent_dropped_batches_total",
		"siptrace_agent_send_errors_total",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("缺少指标输出 %q", want)
		}
	}
}

func TestIncPackets(t *testing.T) {
	IncPackets("sip")
	out := dumpMetrics()
	if !strings.Contains(out, `kind="sip"`) {
		t.Errorf("sip 维度未见: %s", out)
	}
}

func TestIncRuleHits(t *testing.T) {
	IncRuleHits("R-SIG-01", "严重")
	out := dumpMetrics()
	if !strings.Contains(out, `rule_id="R-SIG-01"`) || !strings.Contains(out, `severity="严重"`) {
		t.Errorf("规则命中维度未见: %s", out)
	}
}

func TestSetActiveStreams(t *testing.T) {
	SetActiveStreams(2)
	out := dumpMetrics()
	if !strings.Contains(out, "siptrace_active_streams 2") {
		t.Errorf("活跃流 gauge 未见: %s", out)
	}
}

// counterValue 经默认注册表读取无标签计数器当前值，取文本包含性之外的数值断言。
// 不使用 prometheus/testutil：它会给 go.mod 引入新的间接依赖（kylelemons/godebug）。
func counterValue(t *testing.T, name string) float64 {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
		ms := mf.GetMetric()
		if len(ms) != 1 {
			t.Fatalf("%s 应恰有 1 个序列，got %d", name, len(ms))
		}
		return ms[0].GetCounter().GetValue()
	}
	t.Fatalf("缺少指标 %s", name)
	return 0
}

// TestAgentCountersIncrement 断言三个 agent 计数 helper 真的把计数器 +1
// （TestAgentMetrics 只验证指标名出现，不验证数值）。
func TestAgentCountersIncrement(t *testing.T) {
	cases := []struct {
		name string
		inc  func()
	}{
		{"siptrace_agent_batches_total", IncAgentBatches},
		{"siptrace_agent_dropped_batches_total", IncAgentDroppedBatches},
		{"siptrace_agent_send_errors_total", IncAgentSendErrors},
	}
	for _, tc := range cases {
		before := counterValue(t, tc.name)
		tc.inc()
		after := counterValue(t, tc.name)
		if after != before+1 {
			t.Errorf("%s 应 +1：before=%v after=%v", tc.name, before, after)
		}
	}
}
