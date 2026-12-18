package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTemp(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestValidateAgentID(t *testing.T) {
	cases := map[string]string{
		"中文": "采集点",
		"超长": strings.Repeat("a", MaxAgentIDLen+1),
		"空格": "kam 1",
	}
	for name, id := range cases {
		t.Run(name, func(t *testing.T) {
			err := ValidateAgentID(id)
			if err == nil {
				t.Fatalf("非法 agent_id %q 应报错", id)
			}
			msg := err.Error()
			if !strings.Contains(msg, "agent_id") {
				t.Fatalf("错误信息应为中文且含 agent_id：%v", err)
			}
			// 整串 id 应出现在错误里，便于直接定位配置；中文应按字符而非乱码单字节展示。
			if !strings.Contains(msg, id) {
				t.Fatalf("错误信息应包含完整 id %q：%v", id, err)
			}
			if id == "采集点" && !strings.Contains(msg, "'采'") {
				t.Fatalf("中文非法字符应按 rune 展示，实际：%v", err)
			}
		})
	}
	if err := ValidateAgentID("FS1.kam_1-a"); err != nil {
		t.Fatalf("合法 agent_id 不应被拒绝: %v", err)
	}
	if err := ValidateAgentID(strings.Repeat("a", MaxAgentIDLen)); err != nil {
		t.Fatalf("%d 字节 agent_id 应合法: %v", MaxAgentIDLen, err)
	}
}

// TestLoadRejectsBadAgentID：配置阶段就拒绝非法 agent_id，避免采集端带着
// 会被服务器拒收的 id 启动、之后每批静默重试丢弃。
func TestLoadRejectsBadAgentID(t *testing.T) {
	bad := "agent_id: 采集点\nserver_addr: s:1\n"
	if _, err := LoadAgent(writeTemp(t, bad)); err == nil || !strings.Contains(err.Error(), "agent_id") {
		t.Fatalf("LoadAgent 应拒绝中文 agent_id：%v", err)
	}
	if _, err := LoadStandalone(writeTemp(t, "agent_id: 采集点\n")); err == nil ||
		!strings.Contains(err.Error(), "agent_id") {
		t.Fatalf("LoadStandalone 应拒绝中文 agent_id：%v", err)
	}
}

func TestLoadAgentDefaultsAndOverride(t *testing.T) {
	cfg, err := LoadAgent(writeTemp(t, "agent_id: kam1\nserver_addr: 10.0.0.5:9090\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AgentID != "kam1" || cfg.ServerAddr != "10.0.0.5:9090" {
		t.Fatalf("cfg=%+v", cfg)
	}
	if cfg.BatchMs != 200 || cfg.QueueSize != 4096 || cfg.StreamIntervalSec != 5 {
		t.Fatalf("默认值=%+v", cfg)
	}
	if cfg.BPF == "" || cfg.RingBytes != 2<<30 {
		t.Fatalf("默认 BPF/环大小=%+v", cfg)
	}
	if cfg.MetricsAddr != ":9100" {
		t.Fatalf("默认 metrics_addr=%q，应为 :9100", cfg.MetricsAddr)
	}
}

func TestLoadAgentMetricsAddrOverride(t *testing.T) {
	cfg, err := LoadAgent(writeTemp(t, "agent_id: kam1\nserver_addr: 10.0.0.5:9090\nmetrics_addr: 127.0.0.1:19100\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MetricsAddr != "127.0.0.1:19100" {
		t.Fatalf("metrics_addr 覆盖失败：%q", cfg.MetricsAddr)
	}
}

func TestLoadAgentValidation(t *testing.T) {
	if _, err := LoadAgent(writeTemp(t, "server_addr: x:9090\n")); err == nil {
		t.Fatal("缺 agent_id 应报错")
	}
	if _, err := LoadAgent(writeTemp(t, "agent_id: a\n")); err == nil {
		t.Fatal("缺 server_addr 应报错")
	}
	if _, err := LoadAgent(writeTemp(t, "agent_id: a\nserver_addr: s:1\nbatch_ms: -1\n")); err == nil {
		t.Fatal("负数 batch_ms 应报错")
	}
}

func TestLoadStandaloneAllowsMissingServerAddr(t *testing.T) {
	cfg, err := LoadStandalone(writeTemp(t, "agent_id: local\nreplay_pcap: call.pcap\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AgentID != "local" || cfg.ReplayPcap != "call.pcap" {
		t.Fatalf("cfg=%+v", cfg)
	}
	if cfg.ServerAddr != "" {
		t.Fatalf("standalone 不应要求/填充 server_addr，cfg=%+v", cfg)
	}
	if cfg.BatchMs != 200 || cfg.QueueSize != 4096 || cfg.StreamIntervalSec != 5 || cfg.RingBytes != 2<<30 {
		t.Fatalf("默认值=%+v", cfg)
	}
	if cfg.MetricsAddr != ":9100" {
		t.Fatalf("standalone 默认 metrics_addr=%q，应为 :9100", cfg.MetricsAddr)
	}
}

func TestLoadStandaloneValidation(t *testing.T) {
	if _, err := LoadStandalone(writeTemp(t, "replay_pcap: call.pcap\n")); err == nil {
		t.Fatal("缺 agent_id 应报错")
	}
	if _, err := LoadStandalone(writeTemp(t, "agent_id: local\nqueue_size: -1\n")); err == nil {
		t.Fatal("负数 queue_size 应报错")
	}
	if _, err := LoadStandalone(writeTemp(t, "agent_id: local\nring_bytes: -1\n")); err == nil {
		t.Fatal("负数 ring_bytes 应报错")
	}
}

func TestLoadServerDefaultsAndValidation(t *testing.T) {
	cfg, err := LoadServer(writeTemp(t, "db: /var/lib/siptrace/sip.db\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenAddr != ":9090" || cfg.WebAddr != ":8080" || !cfg.WebEnabled() {
		t.Fatalf("默认值=%+v", cfg)
	}
	if cfg.IdleTimeoutSec != 60 || cfg.RetentionDays != 7 || cfg.B2BUAWindowMs != 2000 {
		t.Fatalf("默认值=%+v", cfg)
	}
	if _, err := LoadServer(writeTemp(t, "")); err == nil {
		t.Fatal("缺 db 应报错")
	}
}

func TestServerWebDisabled(t *testing.T) {
	cfg, err := LoadServer(writeTemp(t, "db: /var/lib/siptrace/sip.db\nweb: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.WebEnabled() {
		t.Fatalf("显式 web: false 应关闭 Web，cfg=%+v", cfg)
	}
}

func TestUnknownFieldsRejected(t *testing.T) {
	if _, err := LoadAgent(writeTemp(t, "agent_id: a\nserver_addr: s:1\nunknown_key: 1\n")); err == nil {
		t.Fatal("未知字段应报错（防拼写错误静默生效）")
	}
}

// TestDeployServerConfigValid 守住部署样例：deploy/docker/config/server.yaml
// 必须能过校验（topology/ai 键拼写、IP 合法、trigger 枚举），改坏会在 CI 暴露。
func TestDeployServerConfigValid(t *testing.T) {
	path := "../../deploy/docker/config/server.yaml"
	if _, err := os.Stat(path); err != nil {
		t.Skipf("部署样例不存在: %v", err)
	}
	cfg, err := LoadServer(path)
	if err != nil {
		t.Fatalf("部署 server.yaml 不合法: %v", err)
	}
	if len(cfg.Topology.Components) != 6 {
		t.Fatalf("实验室组件清单应 6 个: %d", len(cfg.Topology.Components))
	}
	if !cfg.AIEnabled() {
		t.Fatal("实验室 AI 应启用（指向本地 mock 端点）")
	}
}

func TestAgentTenantDefaultsAndValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.yaml")
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write("agent_id: a1\nserver_addr: 127.0.0.1:9090\n")
	c, err := LoadAgent(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Project != "default" || c.Env != "default" {
		t.Fatalf("project/env 默认值应为 default/default，got %q/%q", c.Project, c.Env)
	}

	write("agent_id: a1\nserver_addr: 127.0.0.1:9090\nproject: demo\nenv: lab\n")
	c, err = LoadAgent(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Project != "demo" || c.Env != "lab" {
		t.Fatalf("project/env 未生效：%q/%q", c.Project, c.Env)
	}

	write("agent_id: a1\nserver_addr: 127.0.0.1:9090\nproject: bad/name\n")
	if _, err := LoadAgent(path); err == nil || !strings.Contains(err.Error(), "project") {
		t.Fatalf("非法 project 应报含 project 的中文错误，got %v", err)
	}

	write("agent_id: a1\nserver_addr: 127.0.0.1:9090\nenv: \"\"\n")
	c, err = LoadAgent(path)
	if err != nil || c.Env != "default" {
		t.Fatalf("空 env 应回落 default，got %q err=%v", c.Env, err)
	}
}
