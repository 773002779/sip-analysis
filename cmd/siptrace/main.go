package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "用法: siptrace <standalone|agent|server> [选项]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "standalone":
		fmt.Println("M1: standalone 骨架") // Task 12 替换为真实现
	case "agent", "server":
		fmt.Println("该角色在 M3 实现")
	default:
		fmt.Fprintf(os.Stderr, "未知子命令: %s\n", os.Args[1])
		os.Exit(2)
	}
}
