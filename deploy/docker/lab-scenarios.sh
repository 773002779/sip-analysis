#!/usr/bin/env bash
# 在实验宿主机上跑 F1–F7（F8 因实验镜像 TLS 已知问题不验），
# 每个场景：注入故障 → baresip 拨测 → 等收尾 → 打印 siptrace 诊断。
#
# 前置：
#   - /opt/lab/huawu/lab 环境已 up，ua-a/ua-b 已注册
#   - siptrace compose 已 up（bash deploy/docker/install-lab.sh）
#   - 宿主有 script(1)（util-linux），用于给 docker attach 分配伪终端
#
# 用法：
#   bash deploy/docker/lab-scenarios.sh            # 全部场景
#   bash deploy/docker/lab-scenarios.sh f1 f3      # 只跑指定场景
#   NO_CALL=1 bash ... f1                          # 只注入/恢复，不拨测
#
# 结果：控制台报告 + /opt/siptrace/reports/scenarios-<时间>.log

set -uo pipefail

LAB=${LAB_DIR:-/opt/lab/huawu/lab}
API=${SIPTRACE_API:-http://127.0.0.1:8080}
UA_A=${UA_A_CONTAINER:-siplab-ua-a-1}
UA_B=${UA_B_CONTAINER:-siplab-ua-b-1}
OUT_DIR=${OUT_DIR:-/opt/siptrace/reports}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IDLE=${IDLE_SEC:-10}

mkdir -p "$OUT_DIR"
LOG="$OUT_DIR/scenarios-$(date +%Y%m%d-%H%M%S).log"
exec > >(tee -a "$LOG") 2>&1

now_ms() { date +%s%3N; }

# bcmd 通过 docker attach（伪终端）向容器 PID 1 的 baresip 送一条命令/按键。
# 直接写 /proc/1/fd/0 只会写到 pty 的从端，是输出不是输入，命令不会执行。
bcmd() {
    local c=$1 cmd=$2
    printf '%s\n' "$cmd" | timeout 5 script -qec "docker attach $c" /dev/null >/dev/null 2>&1 || true
    sleep 0.5
}

hangup_all() {
    bcmd "$UA_A" "/hangup"
    bcmd "$UA_A" "/hangup"
    bcmd "$UA_B" "/hangup"
    bcmd "$UA_B" "/hangup"
}

wait_registered() {
    for _ in $(seq 1 30); do
        local n
        n=$(docker exec siplab-kamailio-1 kamcmd ul.dump 2>/dev/null | grep -c Contacts || true)
        [ "${n:-0}" -ge 2 ] && return 0
        sleep 2
    done
    echo "!! 等待注册超时"; return 1
}

# wait_finalize：等 idle_timeout（10s）+ Sweep（5s）+ 余量后查 API。
wait_finalize() { sleep $((IDLE + 8)); }

report() { python "$ROOT/deploy/docker/lab_report.py" "$API" "$1"; }

# call_hold <被叫> <保持秒数>：A 拨号、B 接听（echo/IVR 类被叫不需要接听）。
call_hold() {
    local dest=$1 hold=$2
    bcmd "$UA_A" "/dial $dest"
    sleep 3
    if [ "${dest}" = "1002" ]; then
        bcmd "$UA_B" "/accept"
    fi
    sleep "$hold"
}

run_fault() {
    local name=$1
    if [ "${NO_CALL:-0}" = "1" ]; then
        "$LAB/faults/fault.sh" "$name" on
        return 0
    fi
    "$LAB/faults/fault.sh" "$name" on
}

finish_fault() {
    local name=$1
    "$LAB/faults/fault.sh" "$name" off || true
}

scenario() {
    local id=$1 desc=$2; shift 2
    echo ""
    echo "=================================================================="
    echo "场景 $id：$desc"
    echo "开始时间：$(date '+%F %T')"
    local start; start=$(now_ms)
    "$@"                 # 场景动作
    wait_finalize
    echo "--- siptrace 诊断（StartedAt >= $start）"
    report "$start"
}

# ---------------- 场景动作 ----------------

sc_normal() {
    call_hold 1002 8
    hangup_all
}

sc_f1() {
    run_fault f1
    call_hold 1002 10
    hangup_all
    finish_fault f1
}

sc_f2() {
    run_fault f2
    call_hold 1002 5
    # ACK 被丢后 FreeSWITCH 约 32s 拆链；期间保持通话，观察 200 OK 重传。
    sleep 35
    hangup_all
    finish_fault f2
}

sc_f3() {
    run_fault f3
    # 9196（FS echo）在收到空编码的 INVITE 时确定性回 488；拨 1002 时 FS 会
    # 用默认编码继续桥接（实测本镜像如此），看不到 488。
    bcmd "$UA_A" "/dial 9196"
    sleep 6
    hangup_all
    finish_fault f3
}

sc_f4() {
    run_fault f4
    bcmd "$UA_A" "/dial 6000"
    sleep 5
    # 通话中直接发 DTMF（baresip 1.0 无 /dtmf，按键即 RFC2833）
    bcmd "$UA_A" "1"
    bcmd "$UA_A" "2"
    sleep 5
    echo "--- FreeSWITCH LAB_DTMF_DIGITS"
    docker logs --since "$(date -d '-40 seconds' '+%Y-%m-%dT%H:%M:%S')" siplab-freeswitch-1 2>&1 \
        | grep -a "LAB_DTMF_DIGITS" || echo "（FS docker logs 中未见 LAB_DTMF_DIGITS）"
    hangup_all
    finish_fault f4
}

sc_f5() {
    run_fault f5
    # 第一通占满 2 条 leg
    call_hold 1002 5
    # 第二通：会话满，应收到 503
    bcmd "$UA_A" "/dial 9196"
    sleep 5
    hangup_all
    finish_fault f5
}

sc_f6() {
    # 先接通，再让 natsim 15s 后丢 B 的入向 RTP
    call_hold 1002 3
    run_fault f6
    sleep 25
    hangup_all
    finish_fault f6
}

sc_f7() {
    run_fault f7
    # 注册有效期 30s，续注册被丢；等注册表清空
    sleep 40
    bcmd "$UA_A" "/dial 1002"
    sleep 6
    hangup_all
    finish_fault f7
}

# ---------------- 主流程 ----------------

echo "siptrace 实验室场景验证"
echo "LAB=$LAB API=$API UA_A=$UA_A UA_B=$UA_B"
echo "日志：$LOG"

"$LAB/faults/fault.sh" all off >/dev/null 2>&1 || true
wait_registered || exit 1

ALL=(normal f1 f2 f3 f4 f5 f6 f7)
if [ $# -gt 0 ]; then
    WANT=("$@")
else
    WANT=("${ALL[@]}")
fi

for s in "${WANT[@]}"; do
    case "$s" in
        normal) scenario normal "基线（无故障）" sc_normal ;;
        f1)     scenario f1 "F1 单通：natsim 丢弃 rtpengine→B 的 RTP" sc_f1 ;;
        f2)     scenario f2 "F2 ACK 丢失：约 32s 后 FreeSWITCH 拆链" sc_f2 ;;
        f3)     scenario f3 "F3 488：Kamailio 剥离全部编解码" sc_f3 ;;
        f4)     scenario f4 "F4 DTMF：SDP 剥离 telephone-event" sc_f4 ;;
        f5)     scenario f5 "F5 503：FreeSWITCH max-sessions=2" sc_f5 ;;
        f6)     scenario f6 "F6 NAT 老化：15s 后 B 入向 RTP 被丢" sc_f6 ;;
        f7)     scenario f7 "F7 注册掉线：max_expires=30 + 丢 REGISTER" sc_f7 ;;
        *) echo "未知场景 $s（可用：${ALL[*]}）"; exit 1 ;;
    esac
done

"$LAB/faults/fault.sh" all off >/dev/null 2>&1 || true
echo ""
echo "全部场景结束。日志：$LOG"
