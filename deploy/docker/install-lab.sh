#!/usr/bin/env bash
# 在实验宿主机上执行：构建 server/agent 分离镜像并启动 siptrace
# server + mockai + 单 Agent 宿主直抓（M12.2 起 sidecar 全部停用）。
#
# 前置：
#   - Docker 20.10+ / compose v2
#   - /opt/lab/huawu/lab 的 siplab 环境已 up（组件自动识别按 /proc 扫描，
#     不再依赖 sidecar 网络）
#   - 构建阶段可出网（脚本用 docker build --network host 走宿主网络）
#
# 用法：
#   bash deploy/docker/install-lab.sh
#   SIPTRACE_IMAGE=siptrace-server:lab SIPTRACE_AGENT_IMAGE=siptrace-agent:lab bash deploy/docker/install-lab.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE=${SIPTRACE_IMAGE:-siptrace-server:lab}
AGENT_IMAGE=${SIPTRACE_AGENT_IMAGE:-siptrace-agent:lab}
DATA_DIR=${SIPTRACE_DATA_DIR:-/opt/siptrace/data}
CONF_DIR=${SIPTRACE_CONFIG_DIR:-/opt/siptrace/config}

command -v docker >/dev/null || { echo "缺少 docker" >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "缺少 docker compose v2" >&2; exit 1; }

install -d "$DATA_DIR" "$CONF_DIR/agents"
cp -f "$ROOT/deploy/docker/config/server.yaml" "$CONF_DIR/server.yaml"
cp -f "$ROOT"/deploy/docker/config/agents/*.yaml "$CONF_DIR/agents/"

echo "== 构建 server 镜像 $IMAGE（纯 Go，无 libpcap）"
docker build --network host -f "$ROOT/deploy/docker/Dockerfile.server" -t "$IMAGE" "$ROOT"
echo "== 构建 agent 镜像 $AGENT_IMAGE（含 libpcap，最小化采集端）"
docker build --network host -f "$ROOT/deploy/docker/Dockerfile.agent" -t "$AGENT_IMAGE" "$ROOT"

echo "== 启动 siptrace compose（server + mockai；采集 = 宿主单 Agent，见下一步）"
SIPTRACE_IMAGE="$IMAGE" \
SIPTRACE_AGENT_IMAGE="$AGENT_IMAGE" \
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

echo "== 启动单 Agent 宿主直抓（iface any；已存在则跳过）"
if ! docker ps --format '{{.Names}}' | grep -qx siptrace-agent-host; then
    docker rm -f siptrace-agent-host >/dev/null 2>&1 || true
    docker run -d --name siptrace-agent-host --network host --pid host \
        --restart unless-stopped \
        -v "$CONF_DIR":/etc/siptrace:ro -v "$DATA_DIR":/var/lib/siptrace \
        "$AGENT_IMAGE" agent -config /etc/siptrace/agents/host-lab-all.yaml
fi

echo "== 等待 agent 就绪"
sleep 3
echo "-- siptrace-agent-host: $(docker logs --tail 2 siptrace-agent-host 2>&1 || true)"

echo "== AI mock 端点"
curl -fsS --max-time 2 http://127.0.0.1:18081/healthz && echo

echo "== 镜像体积"
docker images --format 'table {{.Repository}}\t{{.Tag}}\t{{.Size}}' | grep -E "siptrace" || true

echo "== 容器状态"
docker ps --filter name=siptrace --format 'table {{.Names}}\t{{.Status}}'

cat <<'TIP'

Web:   http://127.0.0.1:8080/（Windows 经 SSH 隧道：ssh -L 18080:127.0.0.1:8080 root@<宿主IP>）
gRPC:  127.0.0.1:9090（agent 经宿主网络上报）
HEP:   UDP 9060（kamailio 信令 cid=1 / rtpengine RTCP cid=2；M12.2 起可开
       tcp_listen_addr / tls_listen_addr 承载 TCP+TLS 上报，见 server.yaml）
指标:  server http://127.0.0.1:8080/metrics；agent http://<宿主IP>:9199/metrics
证据:  管理台「证据」枚举/下载分片、按通话导出 pcap（admin 登录后可见）
TIP
