// Command siptrace 是 standalone 入口：replay 模式把 pcap 回放进
// 流水线 → SQLite → Web UI；live（libpcap 句柄）在 M2 以构建标签隔离实现。
package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"

	"github.com/google/gopacket/pcapgo"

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

func usage() {
	fmt.Fprintln(os.Stderr, "用法: siptrace replay -pcap <文件> [-db 路径] [-web :8080] [-ring 目录]")
}

func fatal(msg string) { fmt.Fprintln(os.Stderr, msg); os.Exit(1) }
