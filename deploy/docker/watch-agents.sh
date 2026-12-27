#!/usr/bin/env bash
# watch-agents.sh：sidecar agent 的生命周期监督（M4）。
#
# 为什么需要：sidecar 用 network_mode: container:siplab-<组件>-1 共享组件
# netns；fault.sh 重建组件容器后旧 netns 销毁，sidecar 容器随之退出，
# docker 不会自动把它挂到新容器上。本脚本每 5s 对账一次：组件容器在而
# agent 容器没在跑，就用 compose 重建该 agent（对新容器名重新解析 netns）。
#
# 只做生命周期，不参与抓包/解析。
# 用法（宿主机，仓库任意位置）：
#   bash deploy/docker/watch-agents.sh
# systemd 部署见 deploy/systemd/siptrace-agent-sidecars.service。
set -u

# M12.1：实验室已切「单 Agent 宿主直抓」（host-lab-all，iface any，见
# config/agents/host-lab-all.yaml），sidecar 全部停用——本服务仅保留回滚能力：
# 在 AGENTS 里加回组件名并取消 compose.lab.yml 中对应块的注释后再启用。
AGENTS=()
INTERVAL=${WATCH_INTERVAL:-5}
COMPOSE_FILE=${SIPTRACE_COMPOSE_FILE:-}

# 定位仓库内的 compose 文件（systemd 传绝对路径，手动执行也可 cwd 任意）。
if [ -z "$COMPOSE_FILE" ]; then
    for c in deploy/docker/docker-compose.lab.yml; do
        if [ -f "$c" ]; then COMPOSE_FILE=$c; break; fi
    done
fi
if [ -z "$COMPOSE_FILE" ]; then
    echo "watch-agents: 找不到 deploy/docker/docker-compose.lab.yml（用 SIPTRACE_COMPOSE_FILE 指定）" >&2
    exit 1
fi

echo "watch-agents: 监督 ${AGENTS[*]}（compose=$COMPOSE_FILE 每 ${INTERVAL}s 对账）"

while :; do
    for a in "${AGENTS[@]}"; do
        comp="siplab-${a}-1"
        agent="siptrace-agent-${a}"
        # 组件容器必须存在且在跑：否则重挂必然失败（fault 停机窗口内先跳过）。
        if ! docker inspect -f '{{.State.Running}}' "$comp" 2>/dev/null | grep -q true; then
            continue
        fi
        if docker inspect -f '{{.State.Running}}' "$agent" 2>/dev/null | grep -q true; then
            continue
        fi
        echo "watch-agents: $agent 未运行（$comp 已重建？），重挂 sidecar"
        # --force-recreate 必须带：compose 复用旧容器配置时，netns 目标仍是
        # 旧组件容器 ID（已被 fault 重建替换），start 会报 No such container。
        if ! docker compose -f "$COMPOSE_FILE" up -d --no-deps --force-recreate "agent-${a}" >/dev/null 2>&1; then
            echo "watch-agents: 重挂 agent-${a} 失败（组件容器可能尚未就绪），下轮重试" >&2
        fi
    done
    sleep "$INTERVAL"
done
