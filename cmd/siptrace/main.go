// Command siptrace 是 standalone 入口：replay 把 pcap 回放进流水线 →
// SQLite → Web UI；live 在指定网卡常驻抓包（libpcap，Linux）驱动同一套
// 流水线与 Web；agent/server 角色在 M3 实现。
package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/google/gopacket/pcapgo"

	"siptrace/internal/capture"
	"siptrace/internal/dialog"
	"siptrace/internal/pcapring"
	"siptrace/internal/pipeline"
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
	case "live":
		fs := flag.NewFlagSet("live", flag.ExitOnError)
		iface := fs.String("iface", "", "网卡名（如 eth0）")
		bpf := fs.String("bpf", capture.BPFSIPRTP, "BPF 过滤表达式")
		dbPath := fs.String("db", "data/sip.db", "SQLite 路径")
		addr := fs.String("web", ":8080", "Web 监听地址")
		ringDir := fs.String("ring", "data/pcap", "证据环目录")
		fs.Parse(os.Args[2:])
		if *iface == "" {
			fatal("缺少 -iface")
		}
		if err := runLive(*iface, *bpf, *dbPath, *addr, *ringDir); err != nil {
			fatal(err.Error())
		}
	case "agent", "server":
		fmt.Println("该角色在 M3 实现")
	default:
		fmt.Fprintf(os.Stderr, "未知子命令: %s\n", os.Args[1])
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

// runLive 在指定网卡常驻抓包并驱动同一套流水线/存储/Web。
// 与 replay 的差异：live 无 EOF，Run 永不自然返回——流水线放独立 goroutine，
// Web 在主流程常驻；Ctrl+C/SIGTERM（signal.NotifyContext）取消 ctx，读循环在
// ≤500ms 的读超时唤醒后于取消检查点 flush+finalize 返回，再经 defer 关抓包
// 句柄/证据环与存储干净退出。关闭句柄只是纯清理，不再用于唤醒阻塞读。
// 非 Linux 平台 capture.Open 直接报中文错误退出。
func runLive(iface, bpf, dbPath, addr, ringDir string) error {
	src, closeSrc, err := capture.Open(iface, bpf)
	if err != nil {
		return err
	}
	defer closeSrc() // 纯清理：停机由读超时+取消检查点驱动
	st, err := store.Open(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	ring, err := pcapring.New(ringDir, 2<<30) // 2GB 环
	if err != nil {
		return err
	}
	defer ring.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	plErr := make(chan error, 1)
	go func() {
		plErr <- pipeline.RunWith(ctx, src, pipeline.DefaultDeps(st, dialog.NewTracker(), ring))
	}()

	srv := &http.Server{Addr: addr, Handler: web.New(st)}
	webErr := make(chan error, 1)
	go func() { webErr <- srv.ListenAndServe() }()
	fmt.Printf("live 抓包运行中（%s，BPF: %s），Web 服务：http://127.0.0.1%s（Ctrl+C 退出）\n",
		iface, bpf, addr)

	shutdown := func() { // 限时优雅停机，避免挂住的连接拖住退出
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}

	select {
	case <-ctx.Done(): // Ctrl+C/SIGTERM：停 Web、等流水线收尾，随后 defer 关环/库退出
		shutdown()
		<-plErr
		return nil
	case err := <-webErr: // Web 侧失败（如端口占用）：取消抓包并收尾后返回
		stop()
		<-plErr
		return err
	case err := <-plErr: // 流水线侧失败（读错误）：停 Web 后返回
		shutdown()
		return err
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "用法: siptrace replay -pcap <文件> [-db 路径] [-web :8080] [-ring 目录]")
	fmt.Fprintln(os.Stderr, "      siptrace live -iface <网卡> [-bpf 过滤式] [-db 路径] [-web :8080] [-ring 目录]")
}

func fatal(msg string) { fmt.Fprintln(os.Stderr, msg); os.Exit(1) }
