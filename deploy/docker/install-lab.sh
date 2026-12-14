#!/usr/bin/env bash
# 在实验宿主机（192.168.21.142）上执行：构建镜像并启动 siptrace server + agents。
#
# 前置：
#   - Docker 20.10+ / compose v2
#   - /opt/lab/huawu/lab 的 siplab 环境已 up（容器名默认 siplab-ua-a-1 / siplab-ua-b-1）
#   - 构建阶段可出网（脚本用 docker build --network host 走宿主网络）
#
# 用法：
#   bash deploy/docker/install-lab.sh
#   SIPTRACE_IMAGE=siptrace:lab UA_A_CONTAINER=xxx bash deploy/docker/install-lab.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE=${SIPTRACE_IMAGE:-siptrace:lab}
DATA_DIR=${SIPTRACE_DATA_DIR:-/opt/siptrace/data}
CONF_DIR=${SIPTRACE_CONFIG_DIR:-/opt/siptrace/config}

command -v docker >/dev/null || { echo "缺少 docker" >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "缺少 docker compose v2" >&2; exit 1; }

install -d "$DATA_DIR" "$CONF_DIR"
cp -f "$ROOT/deploy/docker/config/server.yaml" "$CONF_DIR/server.yaml"

echo "== 构建镜像 $IMAGE（构建阶段用 host 网络）"
docker build --network host -f "$ROOT/deploy/docker/Dockerfile" -t "$IMAGE" "$ROOT"

echo "== 启动 siptrace compose"
SIPTRACE_IMAGE="$IMAGE" \
SIPTRACE_DATA_DIR="$DATA_DIR" \
SIPTRACE_CONFIG_DIR="$CONF_DIR" \
    docker compose -f "$ROOT/deploy/docker/docker-compose.lab.yml" up -d

echo "== 等待 server /api/health"
for i in $(seq 1 30); do
    if curl -fsS --max-time 2 http://127.0.0.1:8080/api/health >/dev/null 2>&1; then
        break
    fi
    sleep 1
done
curl -fsS http://127.0.0.1:8080/api/health && echo

echo "== 容器状态"
docker ps --filter name=siptrace --format 'table {{.Names}}\t{{.Status}}'

echo "== agent 日志（确认已解析到目标 veth）"
for c in siptrace-agent-ua-a siptrace-agent-ua-b; do
    echo "-- $c"
    docker logs --tail 5 "$c" 2>&1 || true
done

echo
echo "Web:   http://127.0.0.1:8080/"
echo "gRPC:  127.0.0.1:9090"
echo "指标:  server http://127.0.0.1:8080/metrics；agents :9101 / :9102"
