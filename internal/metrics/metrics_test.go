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
