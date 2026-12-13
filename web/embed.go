// Package web 承载 Vue 3 前端构建产物（web/dist），供 internal/web 通过 go:embed 挂载到 "/"。
// 注：go:embed 路径相对包目录，无法用 ".." 引用兄弟目录，故 embed.go 必须位于 web/ 本目录。
package web

import "embed"

//go:embed all:dist
var DistFS embed.FS
