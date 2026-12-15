#!/bin/sh
# [LEGACY] 宿主 veth 模式的 agent 容器入口（M3）。
# M4 起实验室与生产都改用 sidecar 模式：network_mode: container:<组件容器>，
# agent 直接抓组件 netns 内的 eth0，不再需要 docker.sock / veth 解析；
# 当前 compose 已不引用本脚本，仅为「宿主部署、非容器组件」的场景保留。
#
# —— 以下为 M3 模式说明 ——
# siptrace agent 容器入口：把 agent 挂到“目标容器的 veth”上。
#
# 为什么不能抓 bridge 主接口：Linux bridge 在同一桥的两个容器之间转发单播时，
# 包不经过 bridge 主设备，tcpdump -i br-xxxx 只能看到宿主与容器之间的流量。
# 要看到某个容器的全部收发（SIP + RTP），只能抓它的 host 侧 veth。
#
# 为什么容器名 → veth 要动态解析：docker compose restart / force-recreate
# 会重建 netns，veth 名字随之变化（大小固定但后缀随机）。本脚本每 5 秒
# 校验一次，目标 veth 变化或消失就重启 agent 进程。
#
# 依赖（由 compose 挂载）：
#   /var/run/docker.sock     查询目标容器的 eth0 ifindex
#   /usr/bin/docker          docker CLI（与宿主版本一致）
#   /sys/class/net           host 网络命名空间下可见的 veth/iflink
#
# 环境变量：
#   AGENT_ID          必填，hop 名（如 ua-a / ua-b）
#   TARGET_CONTAINER  必填，目标容器名（如 siplab-ua-a-1）
#   SERVER_ADDR       必填，server gRPC 地址（host 网络下通常 127.0.0.1:9090）
#   METRICS_ADDR      agent 指标监听（默认 :9100；同机多 agent 需区分）
#   RING_DIR          证据环目录（默认 /var/lib/siptrace/pcap/$AGENT_ID）
#   BPF               抓包过滤（默认 SIP + 非特权 RTP 端口段）
#   TARGET_IFACE      目标容器内网卡名（默认 eth0）
#   BATCH_MS / QUEUE_SIZE / STREAM_INTERVAL_SEC  透传 agent 配置

set -eu

: "${AGENT_ID:?AGENT_ID 未设置}"
: "${TARGET_CONTAINER:?TARGET_CONTAINER 未设置}"
: "${SERVER_ADDR:?SERVER_ADDR 未设置}"

METRICS_ADDR=${METRICS_ADDR:-:9100}
RING_DIR=${RING_DIR:-/var/lib/siptrace/pcap/$AGENT_ID}
BPF=${BPF:-udp and (port 5060 or (portrange 10000-65535))}
TARGET_IFACE=${TARGET_IFACE:-eth0}
BATCH_MS=${BATCH_MS:-200}
QUEUE_SIZE=${QUEUE_SIZE:-4096}
STREAM_INTERVAL_SEC=${STREAM_INTERVAL_SEC:-5}
CFG=/run/siptrace-agent.yaml

# resolve_veth 输出目标容器 $TARGET_IFACE 在宿主侧的 veth 名。
# host 侧 veth 的 iflink 等于容器内网卡的 ifindex（/sys/class/net/vethX/iflink）。
resolve_veth() {
    idx=$(docker exec "$TARGET_CONTAINER" cat "/sys/class/net/$TARGET_IFACE/ifindex" 2>/dev/null) || return 1
    [ -n "$idx" ] || return 1
    for link in /sys/class/net/veth*/iflink; do
        [ -e "$link" ] || continue
        if [ "$(cat "$link" 2>/dev/null)" = "$idx" ]; then
            basename "$(dirname "$link")"
            return 0
        fi
    done
    return 1
}

write_config() {
    iface=$1
    cat > "$CFG" <<EOF
agent_id: $AGENT_ID
host: $AGENT_ID
server_addr: $SERVER_ADDR
metrics_addr: $METRICS_ADDR
iface: $iface
bpf: "$BPF"
ring_dir: $RING_DIR
ring_bytes: 2147483648
batch_ms: $BATCH_MS
queue_size: $QUEUE_SIZE
stream_interval_sec: $STREAM_INTERVAL_SEC
EOF
}

child=
trap 'if [ -n "$child" ]; then kill -TERM "$child" 2>/dev/null || true; wait "$child" 2>/dev/null || true; fi; exit 0' TERM INT

while :; do
    if ! iface=$(resolve_veth); then
        echo "agent $AGENT_ID: 等待目标容器 $TARGET_CONTAINER 的 $TARGET_IFACE …"
        sleep 3
        continue
    fi

    write_config "$iface"
    echo "agent $AGENT_ID: target=$TARGET_CONTAINER iface=$iface server=$SERVER_ADDR"
    /usr/local/bin/siptrace agent -config "$CFG" &
    child=$!

    # 每 5s 复核 veth；目标容器重启后 iflink 不变但 veth 名会变，必须重解析。
    while kill -0 "$child" 2>/dev/null; do
        sleep 5
        now=$(resolve_veth 2>/dev/null || true)
        if [ -z "$now" ] || [ "$now" != "$iface" ]; then
            echo "agent $AGENT_ID: 目标网卡变化（$iface → ${now:-无}），重启 agent"
            kill -TERM "$child" 2>/dev/null || true
            wait "$child" 2>/dev/null || true
            break
        fi
    done

    wait "$child" 2>/dev/null || true
    child=
    sleep 2
done
