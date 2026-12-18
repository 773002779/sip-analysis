package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"siptrace/internal/config"
	"siptrace/internal/server"
	"siptrace/internal/store"
)

func writeStandaloneConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "standalone.yaml")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// standalone 配置只要求 agent_id：无 server_addr 也能加载（不经 gRPC）。
func TestLoadStandaloneConfigWithoutServerAddr(t *testing.T) {
	p := writeStandaloneConfig(t, "agent_id: local\nreplay_pcap: call.pcap\n")
	cfg, scfg, err := loadStandalone(p, "", "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AgentID != "local" || cfg.ReplayPcap != "call.pcap" {
		t.Fatalf("cfg=%+v", cfg)
	}
	if scfg.DBPath != "data/sip.db" || scfg.WebAddr != ":8080" || !scfg.WebEnabled() {
		t.Fatalf("scfg=%+v", scfg)
	}
}

// -iface 是命令行覆盖：显式指定网卡时必须清掉配置里的 replay_pcap，
// 否则 openSource 仍会优先回放文件。
func TestLoadStandaloneIfaceOverridesReplayPcap(t *testing.T) {
	p := writeStandaloneConfig(t, "agent_id: local\nreplay_pcap: call.pcap\n")
	cfg, _, err := loadStandalone(p, "eth0", "udp port 5060", "", "x.db", "r")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Iface != "eth0" || cfg.ReplayPcap != "" {
		t.Fatalf("iface 应覆盖 replay_pcap：%+v", cfg)
	}
	if cfg.BPF != "udp port 5060" || cfg.RingDir != "r" {
		t.Fatalf("bpf/ring 覆盖失败：%+v", cfg)
	}
}

func TestLoadStandaloneRequiresSource(t *testing.T) {
	p := writeStandaloneConfig(t, "agent_id: local\n")
	if _, _, err := loadStandalone(p, "", "", "", "", ""); err == nil {
		t.Fatal("无 iface/replay_pcap 应报错")
	}
	if _, _, err := loadStandalone("", "", "", "", "", ""); err == nil {
		t.Fatal("默认配置无源也应报错")
	}
}

// 无 -config 的单机默认值必须带上租户字段，避免 standalone 采集写出空 project/env。
func TestDefaultAgentConfigTenantDefaults(t *testing.T) {
	cfg := defaultAgentConfig()
	if cfg.Project != "default" || cfg.Env != "default" {
		t.Fatalf("默认租户应为 default/default，got %q/%q", cfg.Project, cfg.Env)
	}
}

// 维护协程启动即执行一次保留清理：短命进程也无需等 24h ticker。
func TestRunMaintenancePurgesOnStartup(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	oldTs := time.Now().Add(-10 * 24 * time.Hour).UnixMilli()
	if err := st.UpsertCall(store.CallRow{CallID: "old", StartedAt: oldTs, EndedAt: oldTs + 1000}); err != nil {
		t.Fatal(err)
	}
	scfg := config.ServerConfig{RetentionDays: 7}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // 启动清理后立即因 ctx 取消退出
	runMaintenance(ctx, server.NewRuntime(st, scfg), st, scfg)

	calls, err := st.ListCalls(store.CallFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 {
		t.Fatalf("启动时应清理超过保留期的通话，got %+v", calls)
	}
}

// 维护协程的停止必须及时返回且可重复调用（停机路径会 defer + 显式各调一次）。
func TestStartMaintenanceStops(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	scfg := config.ServerConfig{RetentionDays: 7}
	stop := startMaintenance(context.Background(), server.NewRuntime(st, scfg), st, scfg)

	done := make(chan struct{})
	go func() {
		stop()
		stop() // 幂等：第二次应立即返回
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("停止维护协程超时")
	}
}
