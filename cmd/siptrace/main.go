// Command siptrace 是流程抓包诊断入口，同一二进制四种用法：
//   - replay：pcap 回放进 M2 单机流水线（守护回归锚，hop="local"）；
//   - agent：抓包/回放 → 解析 → 有界队列 → gRPC 上报 server，不落库；
//   - server：gRPC 接收 agent 上报、按 hop 落库、空闲收尾 + Web；
//   - standalone：抓包/回放 + 本进程 Runtime + Web（单机集群一体化，live 为别名）。
package main

import (
	"context"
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
	"google.golang.org/grpc"

	"siptrace/internal/agent"
	"siptrace/internal/capture"
	"siptrace/internal/config"
	"siptrace/internal/dialog"
	"siptrace/internal/ingestpb"
	"siptrace/internal/pcapring"
	"siptrace/internal/pipeline"
	"siptrace/internal/server"
	"siptrace/internal/store"
	"siptrace/internal/web"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "replay":
		fs := flag.NewFlagSet("replay", flag.ExitOnError)
		pcapPath := fs.String("pcap", "", "输入 pcap 文件")
		dbPath := fs.String("db", "data/sip.db", "SQLite 路径")
		addr := fs.String("web", ":8080", "Web 监听地址")
		ringDir := fs.String("ring", "data/pcap", "证据环目录")
		fs.Parse(os.Args[2:])
		if *pcapPath == "" {
			fatal("缺少 -pcap")
		}
		if err := runReplay(*pcapPath, *dbPath, *addr, *ringDir); err != nil {
			fatal(err.Error())
		}
	case "agent":
		fs := flag.NewFlagSet("agent", flag.ExitOnError)
		cfgPath := fs.String("config", "", "agent 配置文件")
		fs.Parse(os.Args[2:])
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
		fs.Parse(os.Args[2:])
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
		fs.Parse(os.Args[2:])
		cfg, scfg, err := loadStandalone(*cfgPath, *iface, *bpf, *addr, *dbPath, *ringDir)
		if err != nil {
			fatal(err.Error())
		}
		if err := runStandalone(cfg, scfg); err != nil {
			fatal(err.Error())
		}
	default:
		fmt.Fprintf(os.Stderr, "未知子命令: %s\n", os.Args[1])
		usage()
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
	cancel() // Run 已返回，取消 ctx 让其 ticker goroutine 退出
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
	return capture.Open(cfg.Iface, cfg.BPF)
}

// runAgent 采集侧：抓包/回放 → agent.Run（解析 + 有界队列 + gRPC 上报）。
// Ctrl+C/SIGTERM 取消 ctx，Run 收尾后返回；回放则在文件 EOF 自然返回。
func runAgent(cfg config.AgentConfig) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	src, closeSrc, err := openSource(cfg)
	if err != nil {
		return err
	}
	defer closeSrc()
	ring, err := pcapring.New(cfg.RingDir, cfg.RingBytes)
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

// runServer 聚合侧：gRPC 监听 + 可选 Web + 周期维护（Sweep 5s / retention 24h）。
// SIGINT/SIGTERM → GracefulStop（drain 在途 RPC）→ 有界 Web 停机 → FinalizeAll。
func runServer(cfg config.ServerConfig) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
	rt := server.NewRuntime(st, cfg)
	lis, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("监听 %s 失败: %w", cfg.ListenAddr, err)
	}
	gs := grpc.NewServer()
	ingestpb.RegisterIngestServer(gs, server.NewGRPC(rt))
	go func() {
		if err := gs.Serve(lis); err != nil {
			log.Printf("gRPC 服务退出: %v", err)
		}
	}()

	var httpSrv *http.Server
	if cfg.WebEnabled() {
		httpSrv = &http.Server{Addr: cfg.WebAddr, Handler: web.New(st)}
		go func() {
			if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("Web 服务退出: %v", err)
			}
		}()
	}

	go runMaintenance(ctx, rt, st, cfg) // Sweep 5s + retention 24h
	if cfg.WebEnabled() {
		fmt.Printf("server 启动：gRPC=%s Web=%s（Ctrl+C 退出）\n", cfg.ListenAddr, webURL(cfg.WebAddr))
	} else {
		fmt.Printf("server 启动：gRPC=%s Web 已禁用（Ctrl+C 退出）\n", cfg.ListenAddr)
	}
	<-ctx.Done()
	gs.GracefulStop()
	shutdownWeb(httpSrv)
	return rt.FinalizeAll(time.Now())
}

// loadStandalone 组装单机配置：-config（agent 格式）可选，另有
// -iface/-bpf/-ring 覆盖采集项、-db/-web 覆盖 server 侧存储与 UI。
// 必须能确定采集来源（iface 或 replay_pcap），否则报中文错误。
func loadStandalone(cfgPath, iface, bpf, addr, dbPath, ringDir string) (config.AgentConfig, config.ServerConfig, error) {
	var cfg config.AgentConfig
	if cfgPath != "" {
		c, err := config.LoadAgent(cfgPath)
		if err != nil {
			return cfg, config.ServerConfig{}, err
		}
		cfg = c
	} else {
		cfg = defaultAgentConfig()
	}
	if iface != "" {
		cfg.Iface = iface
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
		Host:              host,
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
	}
}

// runStandalone 单机：抓包/回放 + 本进程 Runtime（LocalSink 直连）+ Web。
// agent.Run 返回（EOF 或 ctx 取消）后先有界停 Web，再 FinalizeAll 收尾脏通话。
func runStandalone(cfg config.AgentConfig, scfg config.ServerConfig) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	st, err := store.Open(scfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
	rt := server.NewRuntime(st, scfg)
	httpSrv := &http.Server{Addr: scfg.WebAddr, Handler: web.New(st)}
	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("Web 服务退出: %v", err)
		}
	}()
	go runMaintenance(ctx, rt, st, scfg) // Sweep 5s + retention 24h（与 runServer 共用）

	src, closeSrc, err := openSource(cfg)
	if err != nil {
		shutdownWeb(httpSrv)
		return err
	}
	defer closeSrc()
	ring, err := pcapring.New(cfg.RingDir, cfg.RingBytes)
	if err != nil {
		shutdownWeb(httpSrv)
		return err
	}
	defer ring.Close()

	fmt.Printf("standalone 启动：agent=%s 源=%s Web=%s（Ctrl+C 退出）\n",
		cfg.AgentID, sourceDesc(cfg), webURL(scfg.WebAddr))
	err = agent.Run(ctx, cfg, src, ring, server.NewLocalSink(rt))
	shutdownWeb(httpSrv)
	if ferr := rt.FinalizeAll(time.Now()); err == nil {
		err = ferr
	}
	return err
}

// runMaintenance 是 server/standalone 共用的周期维护：每 5s 对空闲通话收尾，
// 每 24h 按 retention_days 清理历史。ctx 取消即退出。
func runMaintenance(ctx context.Context, rt *server.Runtime, st *store.Store, scfg config.ServerConfig) {
	sweep := time.NewTicker(5 * time.Second)
	defer sweep.Stop()
	retention := time.NewTicker(24 * time.Hour)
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
			cutoff := time.Now().Add(-time.Duration(scfg.RetentionDays) * 24 * time.Hour).UnixMilli()
			if err := st.PurgeBefore(cutoff); err != nil {
				log.Printf("保留清理失败: %v", err)
			}
		}
	}
}

// shutdownWeb 在 5s 内优雅关闭 Web，避免挂住的连接拖住退出。
func shutdownWeb(srv *http.Server) {
	if srv == nil {
		return
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		log.Printf("Web 停机失败: %v", err)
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

func usage() {
	fmt.Fprintln(os.Stderr, "用法: siptrace replay -pcap <文件> [-db 路径] [-web :8080] [-ring 目录]")
	fmt.Fprintln(os.Stderr, "      siptrace agent -config <agent.yaml>")
	fmt.Fprintln(os.Stderr, "      siptrace server -config <server.yaml>")
	fmt.Fprintln(os.Stderr, "      siptrace standalone -config <agent.yaml> [-iface 网卡] [-bpf 过滤式] [-db 路径] [-web :8080] [-ring 目录]")
	fmt.Fprintln(os.Stderr, "      （单机抓包+诊断同进程，live 为 standalone 别名）")
}

func fatal(msg string) { fmt.Fprintln(os.Stderr, msg); os.Exit(1) }
