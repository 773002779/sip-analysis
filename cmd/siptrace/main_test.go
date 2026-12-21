package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"siptrace/internal/config"
	"siptrace/internal/server"
	"siptrace/internal/settings"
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
	runMaintenance(ctx, server.NewRuntime(st, scfg), st, scfg, nil)

	calls, err := st.ListCalls(store.CallFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 {
		t.Fatalf("启动时应清理超过保留期的通话，got %+v", calls)
	}
}

// 维护协程的启动清理（按项目设置 + agent 项目 + 过期会话）与管理台保存
// 保留天数后的即时清理（retentionNotify 通知 → 读取新项目设置再清理）。
// demo=1 天是启动清理的"完成信号"（其旧通话必被删）；beta=90 天启动时不删，
// 存为 1 天并通知后必须被删——只有通知分支能删掉它。
func TestRunMaintenancePurgesOnNotify(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	oldTs := time.Now().Add(-48 * time.Hour).UnixMilli()
	for _, c := range []store.CallRow{
		{CallID: "old-demo", Project: "demo", Env: "lab", StartedAt: oldTs, EndedAt: oldTs + 1000},
		{CallID: "old-beta", Project: "beta", Env: "lab", StartedAt: oldTs, EndedAt: oldTs + 1000},
	} {
		if err := st.UpsertCall(c); err != nil {
			t.Fatal(err)
		}
	}
	// 仅登记 agent 的项目：启动清理必须覆盖（ListProjectNames 的 agents 来源）。
	// YAML 默认 7 天，跳流取 8 天前的 last_ts 才会到期。
	if err := st.UpsertAgent("agentonly", "lab", "kam1", "h1", time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertHopStreams("agentonly", "lab", "kam1", []store.HopStreamRow{
		{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 1, DstPort: 2, SSRC: 1, Packets: 1,
			LastTs: time.Now().Add(-8 * 24 * time.Hour).UnixMilli()},
	}); err != nil {
		t.Fatal(err)
	}
	// 项目保留设置在启动前就位：demo=1 天（48h 前通话会被删），beta=90 天（不删）。
	now := time.Now().UnixMilli()
	if err := st.PutSetting(settings.ScopeProject("demo"), "retention_days", "1", "t", now); err != nil {
		t.Fatal(err)
	}
	if err := st.PutSetting(settings.ScopeProject("beta"), "retention_days", "90", "t", now); err != nil {
		t.Fatal(err)
	}
	// 已过期的管理台会话：启动清理应顺带删除。
	if err := st.CreateSession(store.SessionRow{TokenHash: "expired", AdminID: 1,
		CreatedAt: now, ExpiresAt: now - 1000}); err != nil {
		t.Fatal(err)
	}

	scfg := config.ServerConfig{RetentionDays: 7}
	notify := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := startMaintenance(ctx, server.NewRuntime(st, scfg), st, scfg, notify)

	// 等待启动清理完成：demo 旧通话被删 + agentonly 跳流被删 + 过期会话被删。
	waitFor := func(desc string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("启动清理 3s 内未完成：%s", desc)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	demoGone := func() bool {
		calls, _ := st.ListCalls(store.CallFilter{Limit: 10, Project: "demo"})
		return len(calls) == 0
	}
	hopGone := func() bool {
		rows, _ := st.ListHopStreams("agentonly", "lab", "kam1")
		return len(rows) == 0
	}
	sessionGone := func() bool {
		// SessionByHash 的行存在但 admin 不存在时也返回 ok=false，故以行为准：
		// 删除后 QueryRow 返回 ErrNoRows，行字段为零值。
		r, _, _, _ := st.SessionByHash("expired")
		return r.TokenHash == ""
	}
	waitFor("demo 启动清理", demoGone)
	waitFor("agentonly 跳流清理", hopGone)
	waitFor("过期会话清理", sessionGone)

	// YAML retention_days 非法（0）时维护协程必须回落 30 天，而不是把 0 当
	// 「立刻过期」清光。gamma 只有一条 10 天前的跳流（在长命协程启动清理完成
	// 之后再插入，避免被 7 天默认的启动 purge 竞争删除）：回落 30 天 → 保留；
	// 若守卫被删（days=0 → cutoff=now）→ 被删，测试失败。
	scfgBad := config.ServerConfig{RetentionDays: 0}
	if err := st.UpsertAgent("gamma", "lab", "kam2", "h2", time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertHopStreams("gamma", "lab", "kam2", []store.HopStreamRow{
		{SrcIP: "10.1.0.1", DstIP: "10.1.0.2", SrcPort: 1, DstPort: 2, SSRC: 2, Packets: 1,
			LastTs: time.Now().Add(-10 * 24 * time.Hour).UnixMilli()},
	}); err != nil {
		t.Fatal(err)
	}
	// 探针用独立的短命维护协程：ctx 先取消——启动清理在进入 select 循环前
	// 执行，跑完 purge 后立即退出，不与上面的长命协程抢锁。
	gctx, gcancel := context.WithCancel(context.Background())
	gcancel()
	runMaintenance(gctx, server.NewRuntime(st, scfgBad), st, scfgBad, make(chan struct{}, 1))
	if rows, _ := st.ListHopStreams("gamma", "lab", "kam2"); len(rows) != 1 {
		t.Fatalf("YAML retention_days=0 非法应回落 30 天保留 gamma 跳流: %+v", rows)
	}

	// beta 启动时按 90 天保留不应被删。
	if calls, _ := st.ListCalls(store.CallFilter{Limit: 10, Project: "beta"}); len(calls) != 1 {
		t.Fatalf("通知前 beta 通话应仍存在（90 天保留），got %+v", calls)
	}
	// 模拟管理台把 beta 保留天数存为 1 天后回调通知：只有通知分支能删掉它。
	if err := st.PutSetting(settings.ScopeProject("beta"), "retention_days", "1", "t", time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	notify <- struct{}{}
	deadline := time.Now().Add(3 * time.Second)
	for {
		calls, err := st.ListCalls(store.CallFilter{Limit: 10, Project: "beta"})
		if err != nil {
			t.Fatal(err)
		}
		if len(calls) == 0 {
			break // beta 按新保存的 1 天保留被清理
		}
		if time.Now().After(deadline) {
			t.Fatalf("通知后 3s 内未按新保留天数清理 beta，仍有 %+v", calls)
		}
		time.Sleep(100 * time.Millisecond)
	}
	stop()
}

// 维护协程的停止必须及时返回且可重复调用（停机路径会 defer + 显式各调一次）。
func TestStartMaintenanceStops(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	scfg := config.ServerConfig{RetentionDays: 7}
	stop := startMaintenance(context.Background(), server.NewRuntime(st, scfg), st, scfg, nil)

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

// setupAdmin 空库首启：创建超级管理员 admin 并返回非空初始密码（≥10 字符
// 密码策略），同时登记 default 项目。再次调用（库已有 admin）不重复创建：
// created=false 且密码为空——初始密码只显示一次。
func TestSetupAdminBootstrap(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cfg := config.AdminConfig{SessionHours: 12}

	svc, pw, created, err := setupAdmin(st, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if svc == nil {
		t.Fatal("首启应返回非 nil 的 auth 服务")
	}
	if !created {
		t.Fatal("空库首启应创建超管（created=true）")
	}
	if len(pw) < 10 {
		t.Fatalf("初始密码应 ≥10 字符，got %q（长度 %d）", pw, len(pw))
	}
	if _, ok, err := st.AdminByUsername("admin"); err != nil || !ok {
		t.Fatalf("应存在超管 admin：ok=%v err=%v", ok, err)
	}
	if _, ok := projectExists(st, "default"); !ok {
		t.Fatal("setupAdmin 后 default 项目应已登记")
	}

	svc2, pw2, created2, err := setupAdmin(st, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if svc2 == nil || created2 {
		t.Fatalf("已有 admin 时 created 应为 false：created=%v svc=%v", created2, svc2 != nil)
	}
	if pw2 != "" {
		t.Fatalf("已有 admin 时不应返回密码，got %q", pw2)
	}
	// 只有一个超管，未被重复创建破坏。
	admins, err := st.ListAdmins()
	if err != nil {
		t.Fatal(err)
	}
	if len(admins) != 1 {
		t.Fatalf("重复 Bootstrap 不应再建账号，got %d 个", len(admins))
	}
}

// projectExists 用 ListProjects 判断项目是否已登记（无单行 GetProject）。
func projectExists(st *store.Store, name string) (store.ProjectRow, bool) {
	rows, err := st.ListProjects()
	if err != nil {
		return store.ProjectRow{}, false
	}
	for _, r := range rows {
		if r.Name == name {
			return r, true
		}
	}
	return store.ProjectRow{}, false
}

// 主密钥非法（如 32 字节要求下的 "short"）时 NewService 报错，setupAdmin
// 必须把错误透传给调用方——主密钥格式错误要启动失败，不能吞掉。
func TestSetupAdminBadMasterKey(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_, _, _, err = setupAdmin(st, config.AdminConfig{MasterKey: "short"})
	if err == nil {
		t.Fatal("非法 master_key 应返回错误")
	}
	if !strings.Contains(err.Error(), "master_key") {
		t.Fatalf("错误应提示 master_key 问题，got %v", err)
	}
}
