#!/usr/bin/env bash
# 在实验宿主机（192.168.21.142）上执行：构建镜像并启动 siptrace
# server + 6 个组件 sidecar agent + AI mock 端点。
#
# 前置：
#   - Docker 20.10+ / compose v2
#   - /opt/lab/huawu/lab 的 siplab 环境已 up（容器名默认 siplab-<组件>-1）
#   - 构建阶段可出网（脚本用 docker build --network host 走宿主网络）
#
# 用法：
#   bash deploy/docker/install-lab.sh
#   SIPTRACE_IMAGE=siptrace:lab KAMAILIO_CONTAINER=xxx bash deploy/docker/install-lab.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE=${SIPTRACE_IMAGE:-siptrace:lab}
DATA_DIR=${SIPTRACE_DATA_DIR:-/opt/siptrace/data}
CONF_DIR=${SIPTRACE_CONFIG_DIR:-/opt/siptrace/config}

command -v docker >/dev/null || { echo "缺少 docker" >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "缺少 docker compose v2" >&2; exit 1; }

# ---- preflight：siplab 组件容器必须都在，否则 sidecar 网络模式无法解析 ----
MISSING=0
for c in siplab-ua-a-1 siplab-kamailio-1 siplab-freeswitch-1 siplab-rtpengine-1 siplab-natsim-1 siplab-ua-b-1; do
    if ! docker inspect "$c" >/dev/null 2>&1; then
        echo "缺少组件容器 $c（先启动 siplab 环境）" >&2
        MISSING=1
    fi
done
[ "$MISSING" -eq 0 ] || exit 1

install -d "$DATA_DIR" "$CONF_DIR/agents"
cp -f "$ROOT/deploy/docker/config/server.yaml" "$CONF_DIR/server.yaml"
cp -f "$ROOT"/deploy/docker/config/agents/*.yaml "$CONF_DIR/agents/"

echo "== 构建镜像 $IMAGE（构建阶段用 host 网络）"
docker build --network host -f "$ROOT/deploy/docker/Dockerfile" -t "$IMAGE" "$ROOT"

echo "== 启动 siptrace compose（server + 4 sidecar agents + mockai；M8 起 kamailio/rtpengine 走 HEP）"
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

echo "== 等待 agents 就绪（iface=eth0；M8 起 kamailio/rtpengine 无 sidecar）"
sleep 3
for c in siptrace-agent-ua-a siptrace-agent-freeswitch \
         siptrace-agent-natsim siptrace-agent-ua-b; do
    echo "-- $c: $(docker logs --tail 1 "$c" 2>&1 || true)"
done

echo "== 指标可达性（组件 IP × 端口，在宿主访问；9103/9105 已随 HEP 切换停止存在）"
for pair in "172.20.0.101 9101" "172.20.0.20 9104" \
            "172.20.0.50 9106" "172.21.0.3 9102"; do
    set -- $pair
    if curl -fsS --max-time 2 "http://$1:$2/metrics" >/dev/null 2>&1; then
        echo "  OK  $1:$2/metrics"
    else
        echo "  FAIL $1:$2/metrics（组件未起或 IP 变化，按实际网段改 config/agents/*.yaml）"
    fi
done

echo "== AI mock 端点"
curl -fsS --max-time 2 http://127.0.0.1:18081/healthz && echo

echo "== 容器状态"
docker ps --filter name=siptrace --format 'table {{.Names}}\t{{.Status}}'

cat <<'TIP'

Web:   http://127.0.0.1:8080/（Windows 经 SSH 隧道：ssh -L 18080:127.0.0.1:8080 root@192.168.21.142）
gRPC:  127.0.0.1:9090（agents 经组件网段网关 172.20.0.1 / 172.21.0.1 上报）
HEP:   UDP 9060（kamailio 信令 cid=1 / rtpengine RTCP cid=2；Homer 指标
       siptrace_hep_dgram_total 可在 server /metrics 观察）
指标:  server http://127.0.0.1:8080/metrics；4 个 agent http://<组件IP>:910x/metrics
证据:  管理台「证据」枚举/下载分片、按通话导出 pcap（admin 登录后可见）
sidecar 监督：fault.sh 重建 kamailio/FS 后，跑 deploy/docker/watch-agents.sh（或装
             deploy/systemd/siptrace-agent-sidecars.service）自动重挂 agent。
TIP
