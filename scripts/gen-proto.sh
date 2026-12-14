#!/usr/bin/env bash
# 生成 gRPC 代码并提交入库；日常构建不需要 protoc。
# 依赖：protoc（Windows: winget install Google.Protobuf；Debian/Ubuntu: apt install protobuf-compiler）
#       go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.12
#       go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.5.1
# Windows Git Bash 需把 protoc 与 $(go env GOPATH)/bin 加进 PATH，例如：
#   export PATH="$(go env GOPATH)/bin:$LOCALAPPDATA/Microsoft/WinGet/Packages/Google.Protobuf_Microsoft.Winget.Source_8wekyb3d8bbwe/bin:$PATH"
set -euo pipefail
cd "$(dirname "$0")/.."
protoc -I api \
  --go_out=. --go_opt=module=siptrace \
  --go-grpc_out=. --go-grpc_opt=module=siptrace \
  api/ingest.proto
