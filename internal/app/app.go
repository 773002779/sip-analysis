// Package app 是 siptrace 全部运行模式的共享实现：同一套逻辑支撑全功能单
// 二进制（cmd/siptrace）与角色专用入口（cmd/siptrace-agent / cmd/siptrace-server）。
// 可用模式：
//   - replay：pcap 回放进 M2 单机流水线（守护回归锚；replay/legacy 行 hop 为
//     空字符串 ""，详情 API 的 hops 对这类行为 []）；
//   - agent：抓包/回放 → 解析 → 有界队列 → gRPC 上报 server，不落库；
//   - server：gRPC 接收 agent 上报、按 hop 落库、空闲收尾 + Web；
//   - standalone：抓包/回放 + 本进程 Runtime + Web（单机集群一体化，live 为别名）。
package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcapgo"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"google.golang.org/grpc"

	"siptrace/internal/agent"
	"siptrace/internal/auth"
	"siptrace/internal/capture"
	"siptrace/internal/config"
	"siptrace/internal/dialog"
	"siptrace/internal/hep"
	"siptrace/internal/ingestpb"
	"siptrace/internal/pcapring"
	"siptrace/internal/pipeline"
	"siptrace/internal/server"
	"siptrace/internal/settings"
	"siptrace/internal/skill"
	"siptrace/internal/store"
	"siptrace/internal/web"
)

// Main 是全部入口（cmd/siptrace{,-agent,-server}）共享的命令分发。
// modes 限制可用子命令（nil = 全部）：agent 镜像只带 agent/replay，
// server 镜像只带 server/mockai，避免误用角色外的模式。
func Main(args []string, modes ...string) {
	allowed := map[string]bool{}
	restricted := len(modes) > 0
	for _, m := range modes {
		allowed[m] = true
	}
	if len(args) < 2 {
		usage(modes)
		os.Exit(2)
	}
	mode := args[1]
	if restricted && !allowed[mode] {
		fmt.Fprintf(os.Stderr, "本入口不支持子命令: %s（可用: %s）\n", mode, strings.Join(modes, "/"))
		usage(modes)
		os.Exit(2)
	}
	switch mode {
	case "replay":
		fs := flag.NewFlagSet("replay", flag.ExitOnError)
		pcapPath := fs.String("pcap", "", "输入 pcap 文件")
		dbPath := fs.String("db", "data/sip.db", "SQLite 路径")
		addr := fs.String("web", ":8080", "Web 监听地址")
		ringDir := fs.String("ring", "data/pcap", "证据环目录")
		fs.Parse(args[2:])
		if *pcapPath == "" {
			fatal("缺少 -pcap")
		}
		if err := runReplay(*pcapPath, *dbPath, *addr, *ringDir); err != nil {
			fatal(err.Error())
		}
	case "agent":
		fs := flag.NewFlagSet("agent", flag.ExitOnError)
		cfgPath := fs.String("config", "", "agent 配置文件")
		fs.Parse(args[2:])
		if *cfgPath == "" {
			fatal("缺少 -config")
		}
		cfg, err := config.LoadAgent(*cfgPath)
		if err != nil {
			fatal(err.Error())
		}
		if err := runAgent(cfg); err != nil {
			fatal(err.Error())
		}
	case "server":
		fs := flag.NewFlagSet("server", flag.ExitOnError)
		cfgPath := fs.String("config", "", "server 配置文件")
		fs.Parse(args[2:])
		if *cfgPath == "" {
			fatal("缺少 -config")
		}
		cfg, err := config.LoadServer(*cfgPath)
		if err != nil {
			fatal(err.Error())
		}
		if err := runServer(cfg); err != nil {
			fatal(err.Error())
		}
	case "standalone", "live":
		fs := flag.NewFlagSet("standalone", flag.ExitOnError)
		cfgPath := fs.String("config", "", "standalone 配置文件（agent 格式，可选）")
		iface := fs.String("iface", "", "网卡名（可选，覆盖配置）")
		bpf := fs.String("bpf", "", "BPF 过滤表达式（可选，覆盖配置）")
		addr := fs.String("web", "", "Web 监听地址（可选，默认 :8080）")
		dbPath := fs.String("db", "", "SQLite 路径（可选，默认 data/sip.db）")
		ringDir := fs.String("ring", "", "证据环目录（可选，默认 data/pcap）")
		fs.Parse(args[2:])
		cfg, scfg, err := loadStandalone(*cfgPath, *iface, *bpf, *addr, *dbPath, *ringDir)
		if err != nil {
			fatal(err.Error())
		}
		if err := runStandalone(cfg, scfg); err != nil {
			fatal(err.Error())
		}
	case "mockai":
		fs := flag.NewFlagSet("mockai", flag.ExitOnError)
		addr := fs.String("addr", ":18081", "mock OpenAI 兼容服务监听地址")
		fs.Parse(args[2:])
		if err := runMockAI(*addr); err != nil {
			fatal(err.Error())
		}
	default:
		fmt.Fprintf(os.Stderr, "未知子命令: %s\n", mode)
		usage(modes)
		os.Exit(2)
	}
}

func runReplay(pcapPath, dbPath, addr, ringDir string) error {
	f, err := os.Open(pcapPath)
	if err != nil {
		return err
	}
	defer f.Close()
	handle, err := pcapgo.NewReader(f)
	if err != nil {
		return err
	}

	st, err := store.Open(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	ring, err := pcapring.New(ringDir, 2<<30) // 2GB 环
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel() // 兜底
	err = pipeline.Run(ctx, handle, st, dialog.NewTracker(), ring)
	cancel()                              // Run 已返回，取消 ctx 让其 ticker goroutine 退出
	if rerr := ring.Close(); err == nil { // 停机时关闭证据环
		err = rerr
	}
	if err != nil {
		return err
	}

	// 回放在文件 EOF 即完成；若沿用 goroutine 起 Web 服务，进程会随即退出、
	// UI 无法浏览。故 Web 服务在主 goroutine 常驻（Ctrl+C 退出）。
	fmt.Printf("回放完成，Web 服务运行中：http://127.0.0.1%s（Ctrl+C 退出）\n", addr)
	return http.ListenAndServe(addr, web.New(st))
}

// openSource 按配置返回抓包数据源：设置了 replay_pcap 则回放文件，否则
// 打开 live 抓包（非 Linux 平台由 capture.Open 返回中文错误）。
// 返回的 close 函数只做资源清理，不用于唤醒阻塞读。
func openSource(cfg config.AgentConfig) (gopacket.PacketDataSource, func() error, error) {
	if cfg.ReplayPcap != "" {
		f, err := os.Open(cfg.ReplayPcap)
		if err != nil {
			return nil, nil, err
		}
		h, err := pcapgo.NewReader(f)
		if err != nil {
			f.Close()
			return nil, nil, err
		}
		return h, f.Close, nil
	}
	iface := cfg.Iface
	if iface == "" || strings.EqualFold(iface, "auto") {
		resolved, err := capture.AutoDetectIface()
		if err != nil {
			return nil, nil, err
		}
		iface = resolved
	}
	return capture.Open(iface, cfg.BPF)
}

// runAgent 采集侧：抓包/回放 → agent.Run（解析 + 有界队列 + gRPC 上报）。
// Ctrl+C/SIGTERM 取消 ctx，Run 收尾后返回；回放则在文件 EOF 自然返回。
func runAgent(cfg config.AgentConfig) error {
	if cfg.Iface == "" && cfg.ReplayPcap == "" {
		return errors.New("agent 需要 iface 或 replay_pcap")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// 指标端口先绑定：被占用时直接报错退出（与 standalone 的 Web 端口同策略），
	// 避免 agent 在无法抓取健康指标的状态下“带病”运行。
	metricsSrv, err := startAgentMetrics(cfg.MetricsAddr)
	if err != nil {
		return err
	}
	defer shutdownHTTP(metricsSrv, "agent metrics")
	fmt.Printf("agent %s 指标：%s/metrics（Prometheus）\n", cfg.AgentID, webURL(cfg.MetricsAddr))
	src, closeSrc, err := openSource(cfg)
	if err != nil {
		return err
	}
	defer closeSrc()
	ring, err := pcapring.NewWithLinkType(cfg.RingDir, cfg.RingBytes, capture.SourceLinkType(src))
	if err != nil {
		return err
	}
	defer ring.Close()
	sink, err := agent.DialSink(cfg.ServerAddr)
	if err != nil {
		return err
	}
	defer sink.Close()
	fmt.Printf("agent %s 启动：server=%s 源=%s（Ctrl+C 退出）\n", cfg.AgentID, cfg.ServerAddr, sourceDesc(cfg))
	return agent.Run(ctx, cfg, src, ring, sink)
}

// startAgentMetrics 绑定 metrics_addr 并在后台提供 /metrics（默认注册表）。
// 绑定失败立即返回错误：指标是 agent 的可观测性前置条件，不静默降级。
func startAgentMetrics(addr string) (*http.Server, error) {
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("metrics 监听 %s 失败: %w", addr, err)
	}
	srv := &http.Server{Handler: promhttp.Handler()}
	go func() {
		if err := srv.Serve(lis); err != nil && err != http.ErrServerClosed {
			log.Printf("metrics 服务退出: %v", err)
		}
	}()
	return srv, nil
}

// setupAdmin 是 server/standalone 共用的管理台认证启动接线：幂等登记 default
// 项目（失败仅记日志，项目登记不是关键路径，不中断启动）→ 构造 auth 服务
// （主密钥格式错误在这里报错，调用方须终止启动）→ admins 表为空时引导创建
// 超管 admin。初始密码只在创建那一刻打印一次到 stdout（不写日志文件）；
// 已有账号时 created=false、密码为空。
func setupAdmin(st *store.Store, cfg config.AdminConfig) (*auth.Service, string, bool, error) {
	if err := st.EnsureProject("default", time.Now().UnixMilli()); err != nil {
		log.Printf("登记默认项目失败（不影响启动）: %v", err)
	}
	svc, err := auth.NewService(st, cfg)
	if err != nil {
		return nil, "", false, err
	}
	pw, created, err := svc.Bootstrap(time.Now())
	if err != nil {
		return nil, "", false, err
	}
	if created {
		fmt.Printf("首次启动：已创建超级管理员 admin，初始密码：%s（请立即登录修改）\n", pw)
	}
	return svc, pw, created, nil
}

// runServer 聚合侧：gRPC 监听 + 可选 Web + 周期维护（Sweep 5s / 每小时按项目
// 保留清理）。SIGINT/SIGTERM → 停维护协程（等待退出）→ 有界 GracefulStop
// （drain 在途 RPC）→ FinalizeAll → 有界 Web 停机 → 关库。
func runServer(cfg config.ServerConfig) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
	if n, err := st.ResetStaleRunningAIJobs(time.Now().UnixMilli()); err != nil {
		log.Printf("清理遗留 AI 任务失败: %v", err)
	} else if n > 0 {
		log.Printf("服务重启：已将 %d 个遗留 AI 诊断任务重置为 error", n)
	}
	adminSvc, _, _, err := setupAdmin(st, cfg.Admin)
	if err != nil {
		return err
	}
	rt := server.NewRuntime(st, cfg)
	lis, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("监听 %s 失败: %w", cfg.ListenAddr, err)
	}
	// 明文 gRPC：M3 为内网部署，不启用 TLS，服务端与 agent 均使用 insecure
	// 凭据。生产环境应依赖网络隔离，或在后续版本引入 TLS/mTLS。
	gs := grpc.NewServer()
	ingestpb.RegisterIngestServer(gs, server.NewGRPC(rt))
	go func() {
		if err := gs.Serve(lis); err != nil {
			log.Printf("gRPC 服务退出: %v", err)
		}
	}()

	// 诊断 Skill：首次启动写入内置默认手册（global v1），失败仅记日志不中断启动。
	skills := skill.NewService(st)
	if err := skills.Bootstrap(time.Now().UnixMilli(), "system"); err != nil {
		log.Printf("初始化诊断 Skill 失败: %v", err)
	}
	// AI 异步队列：收尾侧覆盖度评估自动入队 + 详情页手动触发；
	// 未启用（ai.enabled=false）时 Run/Enqueue 均为空操作。
	aiq := server.NewAIQueue(st, cfg, server.AIOptions{
		DecryptKey: adminSvc.DecryptKey,        // 库中加密的模型 Key
		Inventory:  rt.InventoryProvider().For, // 按租户的组件清单（对账 AI 结论用）
	})
	rt.SetAIQueue(aiq)
	go aiq.Run(ctx)

	// M8 HEP3 采集入口：启用时监听 UDP（capture-id → 租户映射），
	// SIP/RTCP 转同形批次进 Runtime.Ingest（流增量带 hep 来源标记）。
	var hepSrv *hep.Server
	if cfg.HEP.Enabled {
		hepSrv = hep.NewServer(cfg.HEP, rt.IngestHEP)
		if err := hepSrv.Start(ctx); err != nil {
			return fmt.Errorf("启动 HEP 入口失败: %w", err)
		}
		fmt.Printf("HEP 入口：UDP %s（capture-id %d 个，限速 %d/s）\n",
			cfg.HEP.ListenAddr, len(cfg.HEP.CaptureIDs), cfg.HEP.MaxMsgsPerSec)
	}

	// 管理台保存保留天数 → 非阻塞通知维护协程立即按项目清理（规格 §6.3）。
	retentionNotify := make(chan struct{}, 1)

	var httpSrv *http.Server
	if cfg.WebEnabled() {
			opts := web.Options{
				Components:      cfg.Topology.Components,
				Inventories:     rt.InventoryProvider(),
				Admin:           adminSvc,
				AIEnabled:       cfg.AIEnabled(),
				AIEnabledFor:    aiq.EnabledFor,
				AIConfiguredFor: aiq.ConfiguredFor,
				AIQuotaFor: func(project string) (web.AIQuota, error) {
					qi, err := aiq.QuotaFor(project)
					return web.AIQuota{
						Exceeded: qi.Exceeded, ExceededPeriod: qi.ExceededPeriod, Message: qi.Message,
						Day: qi.Day, Week: qi.Week, Month: qi.Month, Total: qi.Total,
						LimitDay: qi.LimitDay, LimitWeek: qi.LimitWeek, LimitMonth: qi.LimitMonth,
					}, err
				},
				Skills:         skills,
				Analyze:        aiq.Enqueue,
				AnalyzeLimiter: web.NewAnalyzeLimiter(),
				IngestWebRTC:   rt.IngestWebRTC,
				WebRTCLimiter:  web.NewAnalyzeLimiter(),
				ServerConfig:   cfg,
			RetentionChanged: func() {
				select {
				case retentionNotify <- struct{}{}:
				default:
				}
			},
		}
		// M8 证据页：配置了 evidence.dir 才注入（管理台枚举/下载/单通话导出）。
		if ev := rt.Evidence(); ev != nil {
			opts.Evidence = &web.EvidenceSource{Manager: ev}
		}
		httpSrv = &http.Server{Addr: cfg.WebAddr, Handler: web.New(st, opts)}
		go func() {
			if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("Web 服务退出: %v", err)
			}
		}()
	}

	// Sweep 5s + 每小时按项目保留清理；退出时必须先等它停下，避免 Sweep 写库与
	// FinalizeAll / st.Close 并发。
	stopMaint := startMaintenance(ctx, rt, st, cfg, retentionNotify)
	defer stopMaint()
	if cfg.WebEnabled() {
		fmt.Printf("server 启动：gRPC=%s Web=%s（Ctrl+C 退出）\n", cfg.ListenAddr, webURL(cfg.WebAddr))
	} else {
		fmt.Printf("server 启动：gRPC=%s Web 已禁用（Ctrl+C 退出）\n", cfg.ListenAddr)
	}
	<-ctx.Done()
	stopMaint()
	stopGRPC(gs)
	if hepSrv != nil {
		hepSrv.Wait() // ctx 已取消：冲残留批后退出
	}
	ferr := rt.FinalizeAll(time.Now())
	rt.CloseEvidence() // 关闭全部证据环（Windows 下打开的句柄会阻止轮转清理）
	shutdownHTTP(httpSrv, "Web")
	return ferr
}

// loadStandalone 组装单机配置：-config（standalone 格式，可选）只要求
// agent_id；-iface/-bpf/-ring 覆盖采集项、-db/-web 覆盖 server 侧存储与 UI。
// 必须能确定采集来源（iface 或 replay_pcap），否则报中文错误。
func loadStandalone(cfgPath, iface, bpf, addr, dbPath, ringDir string) (config.AgentConfig, config.ServerConfig, error) {
	var cfg config.AgentConfig
	if cfgPath != "" {
		c, err := config.LoadStandalone(cfgPath)
		if err != nil {
			return cfg, config.ServerConfig{}, err
		}
		cfg = c
	} else {
		cfg = defaultAgentConfig()
	}
	if iface != "" {
		cfg.Iface = iface
		cfg.ReplayPcap = "" // 命令行指定网卡优先于配置：按 live 抓包
	}
	if bpf != "" {
		cfg.BPF = bpf
	}
	if ringDir != "" {
		cfg.RingDir = ringDir
	}
	if cfg.Iface == "" && cfg.ReplayPcap == "" {
		return cfg, config.ServerConfig{}, errors.New("standalone 需要 iface 或 replay_pcap")
	}
	if dbPath == "" {
		dbPath = "data/sip.db"
	}
	if addr == "" {
		addr = ":8080"
	}
	return cfg, standaloneServerConfig(dbPath, addr), nil
}

// defaultAgentConfig 是无 -config 时的单机采集默认值：agent_id 固定 "local"
// （standalone 的 hop 标识），host 取机器名，其余与 config 包默认一致。
func defaultAgentConfig() config.AgentConfig {
	host, _ := os.Hostname()
	return config.AgentConfig{
		AgentID:           "local",
		Project:           "default",
		Env:               "default",
		Host:              host,
		MetricsAddr:       ":9100",
		BPF:               capture.BPFSIPRTP,
		RingDir:           "data/pcap",
		RingBytes:         2 << 30,
		BatchMs:           200,
		QueueSize:         4096,
		StreamIntervalSec: 5,
	}
}

// standaloneServerConfig 是单机的 server 侧参数：不监听 gRPC（ListenAddr :0
// 仅占位），Web 默认启用，空闲 60s 收尾、保留 7 天、B2BUA 窗口 2000ms。
func standaloneServerConfig(dbPath, webAddr string) config.ServerConfig {
	on := true
	return config.ServerConfig{
		DBPath: dbPath, WebAddr: webAddr, Web: &on,
		ListenAddr: ":0", IdleTimeoutSec: 60, RetentionDays: 7, B2BUAWindowMs: 2000,
		Admin: config.AdminConfig{SessionHours: 12},
	}
}

// runStandalone 单机：抓包/回放 + 本进程 Runtime（LocalSink 直连）+ Web。
// agent.Run 返回（EOF 或 ctx 取消）后按序：停维护协程 → FinalizeAll →
// 有界停 Web → 关库；维护协程在所有错误返回路径上也会先取消并等待退出。
func runStandalone(cfg config.AgentConfig, scfg config.ServerConfig) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// 注意：standalone 不启动独立的 agent metrics 监听。web.New 已在 Web 端口
	// （scfg.WebAddr）暴露 /metrics，且本进程同时包含采集与收尾逻辑，
	// 所有指标都在同一注册表中；再开 metrics_addr 只会产生重复监听。

	// 先开采集源再开库：live 打开失败（如 Windows 无 Npcap）时不留下空 DB 文件。
	src, closeSrc, err := openSource(cfg)
	if err != nil {
		return err
	}
	defer closeSrc()
	ring, err := pcapring.NewWithLinkType(cfg.RingDir, cfg.RingBytes, capture.SourceLinkType(src))
	if err != nil {
		return err
	}
	defer ring.Close()

	// Web 先绑定端口：失败直接报错退出，不静默降级为无 Web 的后台采集。
	lis, err := net.Listen("tcp", scfg.WebAddr)
	if err != nil {
		return fmt.Errorf("Web 监听 %s 失败: %w", scfg.WebAddr, err)
	}
	defer lis.Close()

	st, err := store.Open(scfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
	// standalone（单机）没有跨进程的登记流程：把本机配置的租户自动登记为
	// 该库的合法环境，否则 M12 采集准入会把本机自己的上报全部拒绝。
	if err := st.EnsureProjectEnv(cfg.Project, cfg.Env, time.Now().UnixMilli()); err != nil {
		return fmt.Errorf("登记 standalone 租户失败: %w", err)
	}
	adminSvc, _, _, err := setupAdmin(st, scfg.Admin)
	if err != nil {
		return err
	}
	rt := server.NewRuntime(st, scfg)
	// 管理台保存保留天数 → 非阻塞通知维护协程立即按项目清理（规格 §6.3）。
	retentionNotify := make(chan struct{}, 1)
	httpSrv := &http.Server{Handler: web.New(st, web.Options{
		Components:   scfg.Topology.Components,
		Inventories:  rt.InventoryProvider(),
		Admin:        adminSvc,
		ServerConfig: scfg,
		RetentionChanged: func() {
			select {
			case retentionNotify <- struct{}{}:
			default:
			}
		},
	})}
	go func() {
		if err := httpSrv.Serve(lis); err != nil && err != http.ErrServerClosed {
			log.Printf("Web 服务退出: %v", err)
		}
	}()
	stopMaint := startMaintenance(ctx, rt, st, scfg, retentionNotify) // Sweep 5s + 每小时按项目保留清理
	defer stopMaint()

	fmt.Printf("standalone 启动：agent=%s 源=%s Web=%s（Ctrl+C 退出）\n",
		cfg.AgentID, sourceDesc(cfg), webURL(scfg.WebAddr))
	err = agent.Run(ctx, cfg, src, ring, server.NewLocalSink(rt))
	stopMaint() // 先停维护，避免 Sweep 写库与 FinalizeAll/Close 竞争
	if ferr := rt.FinalizeAll(time.Now()); err == nil {
		err = ferr
	}
	shutdownHTTP(httpSrv, "Web")
	return err
}

// startMaintenance 启动周期维护协程，返回幂等的停止函数：取消子 ctx 并在
// 5s 内等待其退出（超时记日志后继续停机，避免挂死）。done channel 保证
// 调用方在关库/收尾前不会与 Sweep 并发写。retentionNotify 透传给
// runMaintenance（管理台保存保留天数后的即时清理信号）。
func startMaintenance(parent context.Context, rt *server.Runtime, st *store.Store, scfg config.ServerConfig, retentionNotify <-chan struct{}) func() {
	mctx, mcancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runMaintenance(mctx, rt, st, scfg, retentionNotify)
	}()
	return func() {
		mcancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			log.Printf("维护协程 5s 内未退出，继续停机")
		}
	}
}

// runMaintenance 是 server/standalone 共用的周期维护：每 5s 对空闲通话收尾，
// 每小时按项目保留天数清理历史（M7.2），并清理过期的管理台会话。
// retentionNotify 是管理台保存保留天数后的即时清理信号（缓冲 1、非阻塞发送，
// 从不关闭，退出靠 ctx 取消）；与每小时 ticker 共用同一个 purge，天然串行。
// 保留清理在进入循环前先跑一次：短命进程（回放后退出、频繁重启）不会等到
// ticker，旧数据也能在启动时被裁剪。
func runMaintenance(ctx context.Context, rt *server.Runtime, st *store.Store, scfg config.ServerConfig, retentionNotify <-chan struct{}) {
	purge := func() {
		names, err := st.ListProjectNames()
		if err != nil {
			log.Printf("读取项目列表失败: %v", err)
			return
		}
		if len(names) == 0 {
			names = []string{"default"}
		}
		defDays := scfg.RetentionDays
		if defDays < 1 || defDays > settings.MaxRetentionDays {
			// YAML 默认值配错时不能直接用：days<1 会清光数据，超上限乘 24h
			// 会溢出成负数（截止时间落到未来，同样清空项目）。回落 30 天。
			log.Printf("retention_days=%d 非法，回落默认 30 天", defDays)
			defDays = 30
		}
		for _, p := range names {
			days, err := settings.EffectiveRetention(st, p, defDays)
			if err != nil {
				log.Printf("读取项目 %s 保留天数失败，使用默认 %d 天: %v", p, defDays, err)
				days = defDays
			}
			cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour).UnixMilli()
			if err := st.PurgeBeforeProject(p, cutoff); err != nil {
				log.Printf("项目 %s 保留清理失败: %v", p, err)
			}
		}
		if err := st.DeleteExpiredSessions(time.Now().UnixMilli()); err != nil {
			log.Printf("清理过期会话失败: %v", err)
		}
		// M8 证据目录兜底：轮转是 pcap 的主保留机制，这里只清空壳目录。
		if ev := rt.Evidence(); ev != nil {
			if n := ev.PurgeEmptyAgents(); n > 0 {
				log.Printf("证据目录清理：移除 %d 个空 agent 目录", n)
			}
		}
	}
	purge() // 启动即清理一次，与 ticker 行为一致

	sweep := time.NewTicker(5 * time.Second)
	defer sweep.Stop()
	retention := time.NewTicker(time.Hour)
	defer retention.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sweep.C:
			if err := rt.Sweep(time.Now()); err != nil {
				log.Printf("空闲收尾失败: %v", err)
			}
		case <-retention.C:
			purge()
		case <-retentionNotify:
			purge()
		}
	}
}

// stopGRPC 在 5s 内优雅停机（drain 在途 RPC）；超时则强制 Stop，避免
// 挂住的连接拖住进程退出。
func stopGRPC(gs *grpc.Server) {
	done := make(chan struct{})
	go func() {
		gs.GracefulStop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		log.Printf("gRPC 优雅停机超时（5s），强制停止")
		gs.Stop()
	}
}

// shutdownHTTP 在 5s 内优雅关闭 HTTP 服务（Web 或 agent metrics），
// 避免挂住的连接拖住进程退出。
func shutdownHTTP(srv *http.Server, label string) {
	if srv == nil {
		return
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		log.Printf("%s 停机失败: %v", label, err)
	}
}

// sourceDesc 返回采集来源的中文描述，用于启动横幅。
func sourceDesc(cfg config.AgentConfig) string {
	if cfg.ReplayPcap != "" {
		return "回放 " + cfg.ReplayPcap
	}
	return "live " + cfg.Iface
}

// webURL 把监听地址转成可点击 URL：":8080" → "http://127.0.0.1:8080"。
func webURL(addr string) string {
	if strings.HasPrefix(addr, ":") {
		return "http://127.0.0.1" + addr
	}
	return "http://" + addr
}

// usage 打印用法。modes 限制时只列出可用子命令（agent/server 专用入口）。
func usage(modes []string) {
	has := func(m string) bool {
		if len(modes) == 0 {
			return true
		}
		for _, x := range modes {
			if x == m {
				return true
			}
		}
		return false
	}
	if has("replay") {
		fmt.Fprintln(os.Stderr, "用法: siptrace replay -pcap <文件> [-db 路径] [-web :8080] [-ring 目录]")
	}
	if has("agent") {
		fmt.Fprintln(os.Stderr, "      siptrace agent -config <agent.yaml>")
	}
	if has("server") {
		fmt.Fprintln(os.Stderr, "      siptrace server -config <server.yaml>")
	}
	if has("standalone") {
		fmt.Fprintln(os.Stderr, "      siptrace standalone -config <agent.yaml> [-iface 网卡] [-bpf 过滤式] [-db 路径] [-web :8080] [-ring 目录]")
		fmt.Fprintln(os.Stderr, "      （单机抓包+诊断同进程，live 为 standalone 别名）")
	}
}

func fatal(msg string) { fmt.Fprintln(os.Stderr, msg); os.Exit(1) }

// runMockAI 启动本地 mock OpenAI 兼容服务（POST /v1/chat/completions）：
// 用于实验室验证 AI 根因分析链路（入队/prompt/解析/落库/UI 展示），固定
// 返回一条合法 JSON 结论，不代表真实模型能力；生产请配置真实端点。
func runMockAI(addr string) error {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("POST /v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req) // 只用于日志，丢弃解码错误也能回复
		log.Printf("mockai: 收到请求 model=%s messages=%d（prompt 不落盘）", req.Model, len(req.Messages))
		content := `{"root_cause":"（mock 推测）规则未覆盖的异常：观测存在网络侧媒体异常但无高置信结论定位到具体链路段，推测为 NAT/防火墙 UDP 会话处理导致入向媒体受损","segment":"","component":"","confidence":0.55,"problem":true,"chain":["症状：内置规则未能准确定位的问题观测","机理：（mock 推理）UDP 会话在中间设备上被改写或限速","影响：可能出现单通、断续或无声"],"evidence":["mock 服务固定输出，仅用于链路验证"],"next_steps":["核对中间设备的 UDP 会话表","在两端 agent 侧对照抓包确认入向 RTP","将人工确认后的根因反馈进知识库"]}`
		w.Header().Set("Content-Type", "application/json")
		promptTok := 420
		for _, m := range req.Messages {
			promptTok += len(m.Content) / 4
		}
		compTok := len(content) / 4
		if compTok < 60 {
			compTok = 60
		}
		fmt.Fprintf(w, `{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":%q}}],"usage":{"prompt_tokens":%d,"completion_tokens":%d,"total_tokens":%d}}`,
			content, promptTok, compTok, promptTok+compTok)
	})
	fmt.Printf("mock OpenAI 服务运行中：http://127.0.0.1%s/v1/chat/completions（Ctrl+C 退出）\n", addr)
	return http.ListenAndServe(addr, mux)
}
