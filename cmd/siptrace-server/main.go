// Command siptrace-server 是聚合侧专用入口：仅含 server / mockai 子命令。
// 全功能单二进制见 cmd/siptrace。
package main

import (
	"os"

	"siptrace/internal/app"
)

func main() { app.Main(os.Args, "server", "mockai") }
