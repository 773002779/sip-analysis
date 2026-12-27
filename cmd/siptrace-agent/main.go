// Command siptrace-agent 是采集侧专用入口（最小化镜像）：
// 仅含 agent / replay 两个子命令，不含 server 的 Web/AI/Skill 依赖。
// 全功能单二进制见 cmd/siptrace。
package main

import (
	"os"

	"siptrace/internal/app"
)

func main() { app.Main(os.Args, "agent", "replay") }
