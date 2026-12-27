package config

import (
	"bytes"
	"encoding/base64"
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

	t.Run("缺省为 default/default", func(t *testing.T) {
		write("agent_id: a1\nserver_addr: 127.0.0.1:9090\n")
		c, err := LoadAgent(path)
		if err != nil {
			t.Fatal(err)
		}
		if c.Project != "default" || c.Env != "default" {
			t.Fatalf("project/env 默认值应为 default/default，got %q/%q", c.Project, c.Env)
		}
	})

	t.Run("显式值生效", func(t *testing.T) {
		write("agent_id: a1\nserver_addr: 127.0.0.1:9090\nproject: demo\nenv: lab\n")
		c, err := LoadAgent(path)
		if err != nil {
			t.Fatal(err)
		}
		if c.Project != "demo" || c.Env != "lab" {
			t.Fatalf("project/env 未生效：%q/%q", c.Project, c.Env)
		}
	})

	t.Run("空 project 回落 default", func(t *testing.T) {
		write("agent_id: a1\nserver_addr: 127.0.0.1:9090\nproject: \"\"\n")
		c, err := LoadAgent(path)
		if err != nil || c.Project != "default" {
			t.Fatalf("空 project 应回落 default，got %q err=%v", c.Project, err)
		}
	})

	t.Run("空 env 回落 default", func(t *testing.T) {
		write("agent_id: a1\nserver_addr: 127.0.0.1:9090\nenv: \"\"\n")
		c, err := LoadAgent(path)
		if err != nil || c.Env != "default" {
			t.Fatalf("空 env 应回落 default，got %q err=%v", c.Env, err)
		}
	})

	t.Run("非法 project 报中文错误", func(t *testing.T) {
		write("agent_id: a1\nserver_addr: 127.0.0.1:9090\nproject: bad/name\n")
		_, err := LoadAgent(path)
		if err == nil || !strings.Contains(err.Error(), "project") ||
			!strings.Contains(err.Error(), "非法字符") || !strings.Contains(err.Error(), "bad/name") {
			t.Fatalf("非法 project 应报含 project/非法字符/值的错误，got %v", err)
		}
	})

	t.Run("非法 env 报中文错误", func(t *testing.T) {
		write("agent_id: a1\nserver_addr: 127.0.0.1:9090\nenv: bad/name\n")
		_, err := LoadAgent(path)
		if err == nil || !strings.Contains(err.Error(), "env") ||
			!strings.Contains(err.Error(), "非法字符") || !strings.Contains(err.Error(), "bad/name") {
			t.Fatalf("非法 env 应报含 env/非法字符/值的错误，got %v", err)
		}
	})

	t.Run("长度边界", func(t *testing.T) {
		// 64 字节是上限：project/env 都应通过。
		write("agent_id: a1\nserver_addr: 127.0.0.1:9090\nproject: " +
			strings.Repeat("a", MaxAgentIDLen) + "\nenv: " + strings.Repeat("b", MaxAgentIDLen) + "\n")
		if _, err := LoadAgent(path); err != nil {
			t.Fatalf("%d 字节 project/env 应合法: %v", MaxAgentIDLen, err)
		}
		// 65 字节应分别报过长，且指明是哪个字段。
		write("agent_id: a1\nserver_addr: 127.0.0.1:9090\nproject: " +
			strings.Repeat("a", MaxAgentIDLen+1) + "\n")
		if _, err := LoadAgent(path); err == nil || !strings.Contains(err.Error(), "project") ||
			!strings.Contains(err.Error(), "过长") {
			t.Fatalf("超长 project 应报含 project/过长 的错误，got %v", err)
		}
		write("agent_id: a1\nserver_addr: 127.0.0.1:9090\nenv: " +
			strings.Repeat("a", MaxAgentIDLen+1) + "\n")
		if _, err := LoadAgent(path); err == nil || !strings.Contains(err.Error(), "env") ||
			!strings.Contains(err.Error(), "过长") {
			t.Fatalf("超长 env 应报含 env/过长 的错误，got %v", err)
		}
	})

	t.Run("LoadStandalone 同样校验", func(t *testing.T) {
		cases := []struct {
			name string
			body string
			want string
		}{
			{"非法 project", "agent_id: local\nreplay_pcap: a.pcap\nproject: bad/name\n", "project"},
			{"非法 env", "agent_id: local\nreplay_pcap: a.pcap\nenv: bad/name\n", "env"},
			{"超长 env", "agent_id: local\nreplay_pcap: a.pcap\nenv: " +
				strings.Repeat("a", MaxAgentIDLen+1) + "\n", "env"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				write(tc.body)
				_, err := LoadStandalone(path)
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("LoadStandalone 应拒绝非法 %s，got %v", tc.want, err)
				}
			})
		}
		// 合法且缺省时同样回落 default/default。
		write("agent_id: local\nreplay_pcap: a.pcap\n")
		c, err := LoadStandalone(path)
		if err != nil {
			t.Fatal(err)
		}
		if c.Project != "default" || c.Env != "default" {
			t.Fatalf("LoadStandalone 默认租户应为 default/default，got %q/%q", c.Project, c.Env)
		}
	})
}

func TestAdminConfigDefaultsAndValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yaml")
	base := "db: x.db\n"
	if err := os.WriteFile(path, []byte(base), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := LoadServer(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Admin.SessionHours != 12 {
		t.Fatalf("默认 session_hours 应为 12，got %d", c.Admin.SessionHours)
	}
	if c.Admin.MasterKey != "" {
		t.Fatalf("默认 master_key 应为空，got %q", c.Admin.MasterKey)
	}

	bad := "db: x.db\nadmin:\n  session_hours: 0\n"
	if err := os.WriteFile(path, []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadServer(path); err == nil || !strings.Contains(err.Error(), "session_hours") {
		t.Fatalf("session_hours=0 应报含 session_hours 的错误，got %v", err)
	}

	badKey := "db: x.db\nadmin:\n  master_key: \"not-a-key\"\n"
	if err := os.WriteFile(path, []byte(badKey), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadServer(path); err == nil || !strings.Contains(err.Error(), "master_key") {
		t.Fatalf("非法 master_key 应在启动时报含 master_key 的错误，got %v", err)
	}

	// 合法主密钥不应被启动期校验误杀：64 位 hex 与 32 字节 base64 各加载一次。
	validKeys := map[string]string{
		"64 位 hex":     strings.Repeat("ab", 32),
		"32 字节 base64": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x01}, 32)),
	}
	for name, key := range validKeys {
		t.Run("合法 master_key "+name, func(t *testing.T) {
			body := "db: x.db\nadmin:\n  master_key: \"" + key + "\"\n"
			if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			c, err := LoadServer(path)
			if err != nil {
				t.Fatalf("合法 %s master_key 不应被拒: %v", name, err)
			}
			if c.Admin.MasterKey != key {
				t.Fatalf("master_key 原值未保留：got %q", c.Admin.MasterKey)
			}
			if c.Admin.SessionHours != 12 {
				t.Fatalf("未配置 session_hours 时应回落 12，got %d", c.Admin.SessionHours)
			}
		})
	}
}

// TestParseMasterKey 覆盖 AES-256 主密钥的两种合法编码与边界拒绝：
// 64 位 hex / 32 字节 base64 成功且长度为 32；空白串、31 字节 base64、
// 63 位 hex 与非 hex 的 64 字符均报错。
func TestParseMasterKey(t *testing.T) {
	hexKey := strings.Repeat("ab", 32) // 64 字符 hex → 32 字节
	raw := bytes.Repeat([]byte{0xab}, 32)
	b64Key := base64.StdEncoding.EncodeToString(raw)
	b64Key31 := base64.StdEncoding.EncodeToString(raw[:31])

	cases := []struct {
		name    string
		in      string
		wantLen int    // 0 表示期望报错
		wantErr string // wantLen == 0 时要求错误包含的片段
	}{
		{"64 位十六进制", hexKey, 32, ""},
		{"32 字节 base64", b64Key, 32, ""},
		{"前后空白", "  " + hexKey + "\n\t ", 32, ""},
		{"31 字节 base64", b64Key31, 0, "非法"},
		{"63 位十六进制", strings.Repeat("a", 63), 0, "非法"},
		{"64 字符非 hex", strings.Repeat("z", 64), 0, "非法"},
		{"空串", "", 0, "为空"},
		{"纯空白", "   ", 0, "为空"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := ParseMasterKey(tc.in)
			if tc.wantLen == 0 {
				if err == nil {
					t.Fatalf("ParseMasterKey(%q) 应报错，got %d 字节", tc.in, len(b))
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("错误应包含 %q，got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseMasterKey(%q) 应成功: %v", tc.in, err)
			}
			if len(b) != tc.wantLen {
				t.Fatalf("ParseMasterKey(%q) 长度应为 %d，got %d", tc.in, tc.wantLen, len(b))
			}
		})
	}

	// 同一密钥的 hex 与 base64 编码必须解出相同字节。
	hb, err := ParseMasterKey(hexKey)
	if err != nil {
		t.Fatal(err)
	}
	bb, err := ParseMasterKey(b64Key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(hb, bb) {
		t.Fatalf("hex 与 base64 同值应解出相同字节：%x vs %x", hb, bb)
	}
}

func TestValidateComponents(t *testing.T) {
	if err := ValidateComponents([]Component{{Name: "a", Role: RoleEndpoint, IPs: []string{"10.0.0.1"}}}); err != nil {
		t.Fatalf("合法组件被拒: %v", err)
	}
	if err := ValidateComponents([]Component{{Name: "", Role: RoleEndpoint}}); err == nil ||
		!strings.Contains(err.Error(), "空 name") {
		t.Fatalf("空 name 应报含“空 name”的错误，got %v", err)
	}
	if err := ValidateComponents([]Component{{Name: "a"}, {Name: "a"}}); err == nil ||
		!strings.Contains(err.Error(), "组件名重复") {
		t.Fatalf("重复组件名应报含“组件名重复”的错误，got %v", err)
	}
	if err := ValidateComponents([]Component{{Name: "a", Role: "bogus"}}); err == nil ||
		!strings.Contains(err.Error(), "role 非法") || !strings.Contains(err.Error(), "bogus") {
		t.Fatalf("非法 role 应报含 role 非法/bogus 的错误，got %v", err)
	}
	if err := ValidateComponents([]Component{{Name: "a", IPs: []string{"bad-ip"}}}); err == nil ||
		!strings.Contains(err.Error(), "IP 非法") || !strings.Contains(err.Error(), "bad-ip") {
		t.Fatalf("非法 IP 应报含 IP 非法/bad-ip 的错误，got %v", err)
	}
}

// TestDeployAgentConfigsValid 守住部署样例：agents/*.yaml 都必须能通过
// LoadAgent（KnownFields 下键名拼错会在此暴露），且租户字段落在 default/default。
func TestDeployAgentConfigsValid(t *testing.T) {
	paths, err := filepath.Glob("../../deploy/docker/config/agents/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Skip("未找到部署 agent 样例")
	}
	for _, p := range paths {
		p := p
		t.Run(filepath.Base(p), func(t *testing.T) {
			cfg, err := LoadAgent(p)
			if err != nil {
				t.Fatalf("部署 agent 配置不合法: %v", err)
			}
			if cfg.Project != "default" || cfg.Env != "default" {
				t.Fatalf("实验室 agent 租户应为 default/default，got %q/%q", cfg.Project, cfg.Env)
			}
		})
	}
}

// ---- M8：agent 包上送 / hep / evidence 配置 ----

func TestAgentPacketDefaultsAndDisable(t *testing.T) {
	cfg, err := LoadAgent(writeTemp(t, "agent_id: kam1\nserver_addr: s:1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.ArePacketsEnabled() {
		t.Fatal("packets_enabled 缺省应为 true")
	}
	if cfg.PacketBatchBytes != 1<<20 || cfg.PacketsQueueBytes != 32<<20 || cfg.PacketsRateLimitByteSec != 8<<20 {
		t.Fatalf("包上送默认值=%+v", cfg)
	}
	cfg, err = LoadStandalone(writeTemp(t, "agent_id: local\npackets_enabled: false\npacket_batch_bytes: 262144\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ArePacketsEnabled() {
		t.Fatal("packets_enabled: false 应生效")
	}
	if cfg.PacketBatchBytes != 262144 {
		t.Fatalf("packet_batch_bytes 覆盖失败：%d", cfg.PacketBatchBytes)
	}
}

func TestAgentPacketNegativeRejected(t *testing.T) {
	if _, err := LoadAgent(writeTemp(t, "agent_id: a\nserver_addr: s:1\npacket_batch_bytes: -1\n")); err == nil {
		t.Fatal("负数 packet_batch_bytes 应报错")
	}
}

func TestHEPConfigDefaultsAndValidation(t *testing.T) {
	// 未启用：零配置合法，且不填默认监听地址。
	cfg, err := LoadServer(writeTemp(t, "db: d.db\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HEP.Enabled {
		t.Fatal("hep 默认应关闭")
	}
	// 启用：默认地址 + 限速默认值；capture-id 映射保留。
	enabled := `db: d.db
hep:
  enabled: true
  capture_ids:
    "1": {agent_id: kamailio, project: default, env: default}
`
	cfg, err = LoadServer(writeTemp(t, enabled))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HEP.ListenAddr != ":9060" || cfg.HEP.MaxMsgsPerSec != 500 {
		t.Fatalf("hep 默认值=%+v", cfg.HEP)
	}
	m, ok := cfg.HEP.CaptureIDs["1"]
	if !ok || m.AgentID != "kamailio" || m.Project != "default" || m.Env != "default" {
		t.Fatalf("capture-id 映射=%+v", cfg.HEP.CaptureIDs)
	}
	// 启用但无 capture_ids：拒绝。
	if _, err := LoadServer(writeTemp(t, "db: d.db\nhep:\n  enabled: true\n")); err == nil {
		t.Fatal("hep.enabled 无 capture_ids 应报错")
	}
	// capture-id 三元组非法：拒绝。
	bad := "db: d.db\nhep:\n  enabled: true\n  capture_ids:\n    \"1\": {agent_id: \"\", project: default, env: default}\n"
	if _, err := LoadServer(writeTemp(t, bad)); err == nil {
		t.Fatal("capture-id 空 agent_id 应报错")
	}
}

func TestEvidenceConfigDefaults(t *testing.T) {
	cfg, err := LoadServer(writeTemp(t, "db: d.db\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Evidence.RingBytes != 2<<30 || cfg.Evidence.IngestRateLimitByteSec != 32<<20 ||
		cfg.Evidence.MaxOpenRings != 16 || cfg.Evidence.Dir == "" {
		t.Fatalf("evidence 默认值=%+v", cfg.Evidence)
	}
	if _, err := LoadServer(writeTemp(t, "db: d.db\nevidence:\n  ring_bytes: -5\n")); err == nil {
		t.Fatal("负数 ring_bytes 应报错")
	}
}

// TestAITriggerDefaultManual M14 起自动触发默认关闭：AI 配置未写 trigger 时
// 回落 manual（通话完成只用规则判定，诊断由人发起），显式值不受影响。
func TestAITriggerDefaultManual(t *testing.T) {
	yaml := "db: x.db\nai:\n  enabled: true\n  base_url: http://127.0.0.1:1/v1\n  model: m\n  timeout_ms: 5000\n  max_tokens: 64\n"
	cfg, err := LoadServer(writeTemp(t, yaml))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AI.Trigger != "manual" {
		t.Fatalf("未配置 trigger 应默认 manual, got %q", cfg.AI.Trigger)
	}
	cfg2, err := LoadServer(writeTemp(t, yaml+"  trigger: always\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.AI.Trigger != "always" {
		t.Fatalf("显式 trigger 应保留, got %q", cfg2.AI.Trigger)
	}
}
