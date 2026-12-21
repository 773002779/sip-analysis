// Package buildinfo 暴露构建信息。发布构建时可用
//
//	go build -ldflags "-X siptrace/internal/buildinfo.Version=v7.0.0" ./cmd/siptrace
//
// 覆盖 Version；管理台概览通过 GET /api/admin/overview 展示。
package buildinfo

// Version 是当前构建的版本标识；未注入时为 dev。
var Version = "dev"
