// Command siptrace 是全功能单二进制（server / agent / standalone / replay / mockai）。
// 镜像分离部署见 cmd/siptrace-server 与 cmd/siptrace-agent（角色专用、更小入口）。
package main

import (
	"os"

	"siptrace/internal/app"
)

func main() { app.Main(os.Args) }
