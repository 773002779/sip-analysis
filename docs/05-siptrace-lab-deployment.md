# 05 · siptrace 实验室部署与 F1–F7 验证

本文记录把 siptrace 部署进 `192.168.21.142` 上的 SIP/RTP 实验室、并逐项注入
F1–F7 故障验证定位能力的过程。部署物全部在仓库 `deploy/docker/` 里，可直接复现。

> **M12.1 更新（2026-12-27）**：采集模型已切换为**单 Agent 宿主直抓**——
> 一个 `host-lab-all` agent（`--network host --pid host`，`iface any`）看全部
> siplab 桥流量，自动识别本机 VoIP 组件并按 (IP, SIP 端口) 分流上报（见 §2.4）。
> sidecar agent（每组件一个）与 watch-agents.sh 对账服务已停用，配置保留在
> `docker-compose.lab.yml` 注释中可随时回滚。
>
> **M4 更新（2026-12）**：部署模型曾从「宿主上 2 个 agent 抓 veth」升级为
> 「每组件一个 sidecar agent」（6 个：ua-a/kamailio/freeswitch/rtpengine/
> natsim/ua-b，`network_mode: container:siplab-<组件>-1`），组件归属诊断、
> 拓扑图、根因分析、AI（mock）与知识库闭环见
> [docs/06](06-siptrace-topology-rootcause-ai.md)。本文 §2–§4 的 veth 描述
> 为 M3 历史记录（`agent-entrypoint.sh` 已标 legacy）；F1–F7 场景与排障读数
> 仍然有效，§9 的两条已知噪声（R-NAT-01 B 侧、R-HOP-01/02 未触发）在 M4
> 已由中继白名单与 6 采集点布局解决。
>
> **M7 更新（2026-12）**：agent 增加 `project/env` 租户字段（§9.1），
> server 新增管理台（登录、参数、Skill、审计）——见
> [docs/07](07-siptrace-multi-tenant-admin-skill.md) 与本文 §9.2。

## 1. 环境

| 项 | 值 |
|---|---|
| 宿主机 | CentOS Linux 7.6 (Core)，内核 3.10，2 vCPU / 3.7 GB |
| Docker | 26.1.4 |
| Docker Compose | v2.27.1 |
| 实验室编排 | `/opt/lab/huawu/lab`（`siplab` 项目：kamailio / freeswitch / rtpengine / natsim / ua-a / ua-b） |
| siptrace 源码 | `/opt/siptrace/src` |
| siptrace 数据 | `/opt/siptrace/data`（SQLite + pcap 证据环） |
| siptrace 镜像 | `siptrace:lab`（多阶段构建，server/agent 共用） |

实验室拓扑（详见实验室自带 `docs/01-lab-setup.md`）：

```
ua-a 172.20.0.101 ─┐
                   ├─ sig 172.20.0.0/24：kamailio .10 / freeswitch .20 / rtpengine .30 / natsim .50
natsim .50 ────────┘
                   └─ priv 172.21.0.0/24：ua-b .3
```

所有呼叫都经 kamailio → FreeSWITCH（B2BUA）→ kamailio，媒体经 rtpengine 中继。

## 2. 部署拓扑与抓包点选择

```
        ┌──────────────── siplab_sig 172.20.0.0/24 ────────────────┐
        │ ua-a(.101)   kamailio(.10)   freeswitch(.20)  rtpengine(.30) │
        └─────────────────────────────────────────────────────────┘
   M4：每组件一个 sidecar agent（network_mode: container:siplab-<组件>-1）
   直接抓组件 netns 内的 eth0，agent_id=组件名：
        ua-a ─ kamailio ─ freeswitch ─ rtpengine ─ natsim ─ ua-b(172.21.0.3)
          │        │          │           │          │         │
          └────────┴──────────┴─── gRPC（经网段网关 172.20.0.1/172.21.0.1:9090）┘
                                          server（host 网络：SQLite + Web :8080）
                                          mockai（host 网络 :18081，AI 链路验证）
```

（M3 历史模型：宿主上 agent-ua-a / agent-ua-b 抓对应容器的 host 侧 veth——
见 §2.1–§2.3 与 legacy 的 `agent-entrypoint.sh`。）

### 2.1 为什么抓容器 veth，而不是 bridge 主接口

Linux bridge 在两个同桥容器之间转发单播时，报文不经过 bridge 主设备：
`tcpdump -i br-xxxxxxxx` 只能看到宿主与容器之间的流量，看不到容器互访。实测在
`br-e1379ed6eaad` 上 ping 同桥容器，抓包结果为 0。因此 agent 采用 **host 网络 +
目标容器 host 侧 veth**：

- 用 `docker exec <容器> cat /sys/class/net/eth0/ifindex` 拿到容器内网卡 ifindex；
- 在宿主 `/sys/class/net/veth*/iflink` 中找 `iflink == ifindex` 的 veth；
- 以该 veth 作为 agent 的 `iface`。

这样看到的是目标容器完整的收发（SIP + RTP），和在该容器里 `tcpdump -i eth0` 等价。

### 2.2 为什么选 ua-a / ua-b 两个采集点

- ua-a：A 侧全部 SIP（REGISTER / INVITE / ACK / BYE）与 A 腿 RTP；
- ua-b：B 侧全部 SIP 与 B 腿 RTP。B 在 natsim 之后，**F1/F6 这类“中间设备丢媒体”
  只有在 B 侧才能看到“只发不收 / 中途不收”**；A 侧和其它 hop 看到的媒体都是正常的。

每个采集点同时有 SIP 与 RTP，收尾时腿（SDP）和流能落在同一个 hop，媒体规则
（R-MEDIA-01/02/03/07）可以直接用；只抓 RTP 的采集点（rtpengine）没有 Call-ID，
不会进入跨 hop 比较。

> 跨 hop 规则 R-HOP-01/02 需要同一 Call-ID 在多个采集点同时可见。本实验室的
> B2BUA 两条腿 Call-ID 不同，ua-a/ua-b 各自只看一条腿，因此不会触发 hop 规则，
> 也不会产生 R-HOP-02 的“信号点没有媒体”假阳性。跨 hop 的实测需要同一腿路径上
> 的两个采集点（例如两台级联 SBC），见第 9 节。

### 2.3 veth 跟随容器重启

`fault.sh f3/f4/f7 on/off` 会 restart/force-recreate kamailio，F5 会重建
freeswitch；容器 netns 重建后 host 侧 veth 名会变。`agent-entrypoint.sh` 每 5s
重新解析一次 iflink，发现 veth 变化就重启 agent 进程，采集不中断。

### 2.4 单 Agent 宿主直抓与组件自动识别（M12.1 当前模型）

一个 agent 容器（`siptrace-agent-host`，`--network host --pid host`）抓宿主
`iface any`，BPF `udp and (port 5060 or portrange 10000-65535) and not port 9060`
（排除 HEP 口防自环；`any` 伪网卡跨 bridge/veth 重复投递由 agent 内 50ms 去重
消化）。一块网卡同时看到 6 个组件的收发，无需 sidecar、无 netns 生命周期问题。

**组件自动识别（`internal/agent/discover.go`，纯 /proc 扫描，零外部依赖）**：

1. **进程扫描**：`pid host` 让 agent 与全部容器共享 PID 命名空间，扫
   `/proc/<pid>/comm` 与 `cmdline`，按内置关键字表命中 VoIP 组件并映射角色
   （kamailio→sip-proxy、freeswitch/asterisk→b2bua、rtpengine→media-relay、
   baresip/pjsua/sipp→endpoint 等）。实验室实测识别出 baresip / rtpengine /
   kamailio / freeswitch 四类进程；
2. **精确定位 (IP, 端口)**：读 `/proc/<pid>/fd/*` 的 `socket:[inode]` 链接，
   与 `/proc/net/{udp,tcp}{,6}` 的 inode 表交叉，得到每个进程**精确绑定的
   监听 IP 与端口**（ua-a 的 baresip 绑 172.20.0.101:5060、rtpengine 的
   RTP 端口段 10000-65535 与控制口 22222 分开归类）；
3. **多实例合并/拆分**：同名进程多 PID（如 kamailio 多 worker）共享同一组
   IP 自动合并为一个组件；同名但绑定不同 IP 的实例（如两个 baresip）拆为
   多个组件；
4. **隔离 PID 兜底**：进程不可见时（sidecar 只共享 netns），按 netns 内
   监听端口特征推断角色（SIP 端口 → endpoint/b2bua（ip_forward=1），
   22222 控制口 → media-relay）。

识别结果随心跳上报（`detected`），管理台采集点行内可见；但**分流以控制台
绑定为权威**（M11）：管理台「环境组件 → 配置采集组件」维护
`agent_components`（实验室给 host-lab-all 绑定 6 组件），15s 内经
`HeartbeatAck.AssignedComponents` 热下发，`ComponentRouter` 每条报文按
`(dst_ip, dst_port)` → `(src_ip, src_port)` 先后匹配组件表：

- 命中即以组件名为 hop/component 上报（ua-a、kamailio、freeswitch、
  rtpengine、natsim、ua-b 六组件从同一抓包点确定性分流）；
- 绑定了端口则要求端口精确一致（kamailio:5060 与 freeswitch:5080 同 IP
  也不混淆）；未绑端口的组件（rtpengine）按 IP 通配；
- RTP/RTCP 优先匹配 media-relay/nat 角色组件，再按 IP 命中媒体组件；
- 都不匹配时回落 agent_id 本身（如宿主 docker-proxy 端口映射上的外部呼叫
  `192.168.21.1 → 192.168.21.144:5060` 归 host-lab-all）。

实测（通话 1002→1003 经 natsim NAT）：信令按 hop 分流 kamailio×25 /
freeswitch×4 / ua-a×2，媒体腿四 hop 齐全，AI 诊断正常收尾——单采集点
重建了原先 6 采集点的组件归属视图。

> sidecar 模型（`network_mode: container:siplab-<组件>-1`）的取舍：
> 抓包视角与组件内 tcpdump 完全一致、BPF 更窄；但组件容器重建后 netns
> 引用失效、sidecar 随即 Exited，需要 watch-agents.sh 常驻对账重挂
> （部署路径变化/组件改名时会静默掉线）。单 Agent 模型无此生命周期耦合，
> 生产环境「核心网元原生 HEP + 少量宿主 Agent」为主时更易维护。

## 3. 交付物

```
deploy/docker/
├── Dockerfile                 # golang:1.27-bookworm + libpcap-dev 构建
│                              # debian:bookworm-slim 运行（拷贝 libpcap 依赖闭包）
├── docker-compose.lab.yml     # server + mockai + 6 个组件 sidecar agent（M4）
├── config/server.yaml         # 实验室 server 配置（topology 6 组件 + ai mock，idle 10s）
├── config/agents/*.yaml       # 6 份 sidecar agent 配置（agent_id=组件名，iface eth0）
├── agent-entrypoint.sh        # [legacy] M3 veth 模式入口（不再被 compose 引用）
├── watch-agents.sh            # sidecar 生命周期对账（组件重建后自动重挂）
├── install-lab.sh             # preflight + 构建 + 启动 + 逐 agent/指标校验
├── lab-scenarios.sh           # normal + F1–F7 一键验证
└── lab_report.py              # 按时间点输出通话/腿/流/诊断（兼容 Py2.7）
```

指标访问（M4，指标端口在组件 netns 内）：server `http://127.0.0.1:8080/metrics`；
各 agent 以组件 IP 访问——`172.20.0.101:9101`、`172.20.0.10:9103`、
`172.20.0.20:9104`、`172.20.0.30:9105`、`172.20.0.50:9106`、`172.21.0.3:9102`。

镜像里没有 apt 包管理器依赖：构建阶段装 `libpcap-dev`，运行阶段只拷贝
`libpcap.so.0.8` 及其 `libdbus-1/libsystemd/libcap/libgcrypt/...` 依赖闭包。
CentOS 7 的 Docker 容器默认不能出网（宿主可以），因此构建统一用
`docker build --network host`。

## 4. 构建与启动

```bash
# 源码同步到 /opt/siptrace/src 后
cd /opt/siptrace/src
bash deploy/docker/install-lab.sh
```

脚本等价于：

```bash
install -d /opt/siptrace/data /opt/siptrace/config
cp deploy/docker/config/server.yaml /opt/siptrace/config/server.yaml
docker build --network host -f deploy/docker/Dockerfile -t siptrace:lab .
SIPTRACE_IMAGE=siptrace:lab \
SIPTRACE_DATA_DIR=/opt/siptrace/data \
SIPTRACE_CONFIG_DIR=/opt/siptrace/config \
  docker compose -f deploy/docker/docker-compose.lab.yml up -d
```

启动后：

```bash
curl -s http://127.0.0.1:8080/api/health        # {"ok":true}
curl -s http://127.0.0.1:8080/metrics | grep ^siptrace_
docker logs siptrace-agent-ua-a                 # 应打印 target=... iface=veth...
docker logs siptrace-agent-ua-b
```

agent 容器用宿主 docker CLI + `/var/run/docker.sock` 查询目标容器网卡。若宿主
CLI 不在 `/usr/bin/docker`，用 `SIPTRACE_DOCKER_CLI=/path/to/docker` 覆盖 compose
变量。挂载 docker.sock 等价于给 agent 宿主 root 权限，生产用 systemd 方式更合适。

端口（host 网络）：server gRPC `9090`、Web `8080`；agent 指标 `9101`/`9102`；
server 自身的 `/metrics` 在 `8080/metrics`。

### 4.1 镜像体积构成（M14 说明）

实验室实测 `siptrace-server:lab` 107MB / `siptrace-agent:lab` 112MB——两者
接近是**共用基础层的必然结果**，不是 agent 塞了 server（M12.2 起角色分离镜像
各只含自己的入口二进制）：

| 组成 | server 镜像 | agent 镜像 |
|---|---|---|
| `debian:bookworm-slim` 基础 + ca-certificates | ~75MB | ~75MB |
| Go 二进制（`-s -w` 裁剪） | ~30MB（纯 Go 静态） | ~25MB（CGO） |
| libpcap.so 闭包（libdbus/libsystemd 等 8 个共享库） | 无 | ~10MB |

要点：

- 二进制层面 `cmd/siptrace-agent` 与 `cmd/siptrace-server` 共享 `internal/app`
  链接（入口只做子命令白名单），加上 CGO 与 libpcap 闭包，两者差不出 10MB；
- agent 想极简只剩换 `scratch` 运行层（静态 CGO 二进制 + libpcap 闭包），
  可到 ~40MB，但失去 shell/curl 排障能力——按需再做，当前不换；
- server 侧 modernc.org/sqlite 是纯 Go，`CGO_ENABLED=0` 静态二进制本可上
  scratch，保 debian-slim 同样是为了调试。

## 5. 基线通话

用 baresip 拨一次 A→B：

```bash
printf '/dial 1002\n' | timeout 5 script -qec "docker attach siplab-ua-a-1" /dev/null
sleep 3
printf '/accept\n'    | timeout 5 script -qec "docker attach siplab-ua-b-1" /dev/null
sleep 8
printf '/hangup\n'    | timeout 5 script -qec "docker attach siplab-ua-a-1" /dev/null
```

> 向 `/proc/1/fd/0` 写命令只会写到 pty 从端（变成终端回显），命令不会执行；
> 必须用 `script(1)` 分配伪终端后 `docker attach` 注入。

挂断后等 `idle_timeout(10s)+Sweep(5s)`，查询：

```bash
python deploy/docker/lab_report.py http://127.0.0.1:8080 <开始毫秒时间戳>
```

结果（两次呼叫 = B2BUA 两条腿，GroupID 已合并为同一值）：

```
CALL <A-leg>  state=ended group=<group>  hops=ua-a legs=2 streams=2
CALL <B-leg>  state=ended group=<group>  hops=ua-b legs=2 streams=2
```

正常通话只有提示级结论（R-INT-02 BYE 发起方、R-SIG-04 建立耗时）与 B 侧
R-NAT-01（见第 9 节，属 rtpengine 中继 + NAT 的已知噪声），没有严重/重要误报。

## 6. F1–F7 验证

一键脚本：

```bash
cd /opt/siptrace/src
bash deploy/docker/lab-scenarios.sh            # normal + f1..f7
bash deploy/docker/lab-scenarios.sh f1 f6      # 只跑指定场景
```

每个场景：`fault.sh fN on` → 拨测 → `fault.sh fN off` → 等收尾 → 按开始时间
过滤 API 输出。日志落在 `/opt/siptrace/reports/scenarios-<时间>.log`。

### 6.1 结果表

| 场景 | 注入 | 期望现象 | siptrace 命中（hop / 规则 / 级别） | 定位结论 |
|---|---|---|---|---|
| 基线 | 无 | 正常通话 | 仅提示级；B 侧 R-NAT-01（中继噪声） | 无严重/重要故障 |
| F1 | natsim 丢 rtpengine→B | B 只发不收 | **ua-b / R-MEDIA-03 / 严重** 媒体腿单向（无反向流） | 断点在 B 侧入向，A 侧 hop 正常 |
| F2 | kamailio 丢 A 的 ACK | 200 OK 重传、约 32s 拆链 | **ua-a / R-SIG-03 / 提示** 信令重传 11 次 | A 侧观测到 200 OK 重复，ACK 未被 FS 确认 |
| F3 | kamailio 剥编码 | 488 Not Acceptable Here | **ua-a / R-SIG-02 / 重要** 呼叫被 488 拒绝 | 信令拒绝，建立阶段失败 |
| F4 | kamailio 剥 telephone-event | IVR 收不到按键 | **ua-a / R-MEDIA-08 / 提示** SDP 未协商 telephone-event | DTMF 协商失败（需结合 IVR 日志确认业务影响） |
| F5 | FS max-sessions=2 | 第二通 503 | **ua-a / R-SIG-02 / 重要** 呼叫被 503 拒绝 | 平台会话满，发生在 FS |
| F6 | 15s 后丢 B 入向 RTP | 中途单通 | **ua-b / R-MEDIA-07 / 重要** RTP 流在通话结束前 10.1s 停止 | B 侧入向媒体在通话中途中断 |
| F7 | max_expires=30 + 丢 REGISTER | 注册清空、呼叫 404 | **ua-a / R-SIG-02 / 重要** 呼叫被 404 拒绝 | 被叫不可达（注册丢失） |

> F3 的拨测目标用 9196（FS echo）：本实验镜像下，剥空编码的 INVITE 到 9196 会
> 确定性收到 488；拨 1002 时 FS 会用默认编码继续桥接，看不到 488（实测）。

**结论**：7 个场景全部在对应 hop 产生预期规则命中；F1/F6 只在 B 侧 hop 命中、
A 侧 hop 正常，说明“哪一段”定位成立；F4/F6 依赖本轮新增的 R-MEDIA-08/07。
有 B2BUA 双腿的场景（基线/F1/F2/F5 第一通/F6）中，A/B 腿都合并到同一 GroupID。

### 6.2 逐场景证据

#### F1 单通

- 注入：`fault.sh f1 on`（natsim `-s 172.20.0.30 -d 172.21.0.3 ! --dport 5060 DROP`）。
- B 侧流表：只有 `172.21.0.3→172.20.0.30` 一条有包流；`172.20.0.30→172.21.0.3` 无流。
- 诊断：`R-MEDIA-03（严重）媒体腿单向（无反向流）`，证据 `stream s:0`。
- A 侧 hop：`legs=2 streams=2`，无媒体异常——说明故障不在 A 腿。

#### F2 ACK 丢失

- A 侧对话共 27 条消息，`R-SIG-03` 列出 11 条 200 OK（间隔 0.5s→1s→2s→4s 翻倍）。
- 约 32s 后 FreeSWITCH 发 BYE，通话结束。
- 结论：A 观测到 200 OK 重传，结合“无 ACK 到达 FS”的判据可定位到 ACK 丢失。

#### F3 488

- Kamailio 发往 FS 的 INVITE：`m=audio ... RTP/AVP`（payload 列表已空），FS 回
  `488 Not Acceptable Here`，A 收到 488。
- 诊断：`R-SIG-02（重要）呼叫被 488 拒绝`。

#### F4 DTMF

- FreeSWITCH 日志：`LAB_DTMF_DIGITS=`（为空）——按键未到达 IVR。
- 诊断：`R-MEDIA-08（提示）SDP 未协商 telephone-event`。该规则是本次验证补充的：
  只判 offer 有、answer 无，避免终端本来就不支持 RFC2833 时误报。

#### F5 503

- 第一通 A→B 占满 2 条 leg；第二通 A→9196 收到
  `503 Maximum Calls In Progress`。
- 诊断：`R-SIG-02（重要）呼叫被 503 拒绝`，`HasProblem=true`。

#### F6 NAT 老化

- B 侧流表：入向 `172.20.0.30→172.21.0.3` 的 `LastTs` 比通话 `EndedAt` 早约 10s；
  出向持续到挂断。
- 诊断：`R-MEDIA-07（重要）RTP 流 ... 在通话结束前 10s 停止`。该规则是本次验证
  补充的：只对“曾活跃（≥50 包）且通话时长 ≥10s”的流判定，避免挂断抖动误报。

#### F7 注册掉线

- 注册有效期 30s + REGISTER 被丢，40s 后拨 1002，A 收到 `404 Not Found`。
- 诊断：`R-SIG-02（重要）呼叫被 404 拒绝`。

## 7. 验证中发现并修复的问题

### 7.1 FreeSWITCH 同向改写的 B2BUA 腿没有合组

原启发式只认 From/To URI **互换**。FreeSWITCH B2BUA 的实际行为是保留主被叫用户，
把 From 的 host 改成 FS 自己的域、To 加注册 Contact 的端口：

```
A 腿：1001@172.20.0.10 → 1002@172.20.0.10
B 腿：1001@172.20.0.20 → 1002@172.20.0.10:5060
```

两条腿用户部分相同、host 不同，旧规则完全匹配不上，Web 上看到两条互不相关的
通话。修复（`internal/correlate`）：在 URI 互换之外增加“同向用户对 + 至少一侧
host 不同”的候选，仍要求时间窗内**互为唯一伙伴**；同一终端对同一被叫的快速重试
（host 也相同）不会误并。补充了 FS 改写、同 host 重试、仅 To host 改写、多候选
歧义和 URI 解析的测试。

### 7.2 F6 中途断媒体没有规则覆盖

新增 `R-MEDIA-07`：通话正常结束、时长 ≥10s，某条 ≥50 包的流在结束前 >5s 停止
→ 重要。F1 的“从未有反向流”仍由 R-MEDIA-03 覆盖，两者互补。

### 7.3 F4 DTMF 协商无规则覆盖

新增 `R-MEDIA-08`（提示）：首个 INVITE offer 的 SDP 含 `telephone-event`，但对
INVITE 的 2xx answer SDP 不含 → 提示 RFC2833/DTMF 可能失效。终端本来就不支持
telephone-event 时不报。

### 7.4 运行镜像缺 libpcap 的 dbus 依赖链

Debian 12 的 `libpcap.so.0.8` 依赖 `libdbus-1.so.3`，后者又依赖
`libsystemd/libcap/libgcrypt/...`。首版镜像只拷了 `libpcap.so.0.8`，启动即
`error while loading shared libraries: libdbus-1.so.3`。Dockerfile 改为拷贝完整
依赖闭包，并注意 `libpcap.so.0.8 -> libpcap.so.1.10.3` 的符号链接目标也要一起拷
（`cp libpcap.so*`，不能只匹配 `.0.8*`）。

### 7.5 容器重启后 veth 名字变化

`agent-entrypoint.sh` 每 5s 复核 iflink；kamailio/FS 重启导致 veth 变化时自动
重启 agent 进程。F3/F4/F5/F7 的多次重建均未中断另一个 agent 的采集。

### 7.6 REGISTER 被当成“伪通话”上列表

上线后通话列表底部出现 `From/To` 为空、`state=null`、开始时间 08:00:00 的行
（REGISTER/OPTIONS 的 Call-ID）。原因：server 收尾对任意 Call-ID 都调用
`UpsertCall`，非 INVITE 开局时 `rebuildCall` 只能返回空 Call。修复
（`internal/server/finalize.go`）：`StartedAt` 为零且 From/To 皆空时只保留
`signaling_msgs` 证据，不建 calls 行、不跑诊断；补充 REGISTER 收尾测试。
最终一轮验证的通话列表不再出现该类行。

## 8. 指标与 Web

- server `:8080/metrics`：`siptrace_rule_hits_total`、`siptrace_active_streams` 等；
- agent `:9101/metrics`、`:9102/metrics`：队列深度、批次、丢弃、发送错误；
- Web：`http://<VM>:8080/`，通话列表 → 详情（通话语义、hop 链、信令、媒体腿、
  RTP 流、诊断证据）。
- 本机可通过 SSH 端口转发访问：`ssh -L 18080:127.0.0.1:8080 root@192.168.21.142`，
  然后打开 `http://127.0.0.1:18080/`。

最终一轮的通话列表与 F6 详情截图：

![通话列表](lab-results/ui-call-list.png)

![F6 详情](lab-results/ui-f6-detail.png)

### 8.1 重启与采集跟随

- `docker restart siptrace-server` 后 `/api/health` 正常，14 通历史通话仍在
  （SQLite 持久化 + 重启收尾不丢数据）。
- `docker restart siplab-ua-b-1` 后，agent 日志出现
  `目标网卡变化（veth0249745 → vethbf02be3），重启 agent`，随后在新 veth 上继续
  采集；不需要人工重配 iface。

## 9. 已知局限与后续

1. **R-NAT-01 在 B 侧固定报重要**（M3 历史噪声，M4 已修复）：M4 起
   `topology.components` 的 `media-relay`/`b2bua` 角色地址进中继白名单
   （`Input.RelayIPs`），rtpengine `172.20.0.30` 的 SDP c= 不再报 NAT 不一致。
2. **F8 TLS 证书过期未验证**：实验室镜像的 Kamailio 5.8.8 + OpenSSL 3.0 对任何
   证书都在握手阶段失败（实验室文档已说明），且本实验终端走 UDP；F8 不在本次
   7 个场景内。
3. **R-HOP-01/02 未在本实验室触发**（M3 布局问题，M4 已解决）：M4 起每组件
   一个 sidecar（含 kamailio/freeswitch/rtpengine/natsim），同一腿路径上有
   多个采集点 + `sip-proxy` 角色门控，F1/F6 可稳定触发
   `R-HOP-02（段定位）`。
4. **F3 的 488 依赖落地端点**：拨 1002 时 FS 会用默认编码继续桥接；本脚本用
   9196 稳定复现 488。生产排查时以实际响应码为准。
5. **agent 需要 docker.sock 与宿主 docker CLI**：这是“容器内 agent 抓另一个容器
   veth”的取巧做法，适合实验室/单机；生产建议每台 kamailio/FS 主机用 systemd
   直接跑 agent（`deploy/systemd/`），不依赖 docker.sock。
6. **明文 gRPC**：M3 内网部署，未启用 TLS；跨公网需加 TLS/mTLS 或网络隔离。
7. **baresip 拨测脚本依赖 `script(1)` + `docker attach`**：只用于实验室自动化，
   不是产品运行依赖。
8. **R-MEDIA-08 只证明协商缺失**：它说明 offer 有、answer 没有 telephone-event，
   IVR 是否真的收不到按键还要结合 IVR/FS 日志（本次 `LAB_DTMF_DIGITS=` 为空可证）。
9. **B2BUA 同向启发式要求 host 改写**：若某 B2BUA 保留完全相同的 From/To
   host/port，只会按 Call-ID 各自成组；这是为避免把快速重试误并做的取舍。

## 9.1 多项目/环境（M7.1）

M7 起 agent 配置新增两个租户键，server 单实例按 `(project, env)` 隔离数据：

| 键 | 默认 | 说明 |
|---|---|---|
| `project` | `default` | 项目（多租户一级键） |
| `env` | `default` | 环境（二级键，**一套集群一个环境**） |

- 字符集 `[A-Za-z0-9._-]`、非空、长度 ≤64；非法值在 agent 启动时直接报错；
  上报批次里 `project/env` 为空/非法时 server **整批拒绝**（不落半批数据）。
- 升级顺序：**必须先升 agent，再升 server**。M7 之前的 agent 不带租户字段，
  新 server 会拒绝其批次；滚动升级时请先全量替换采集侧。
- `agents`/`rtp_hop_streams` 主键已改为复合键 `(project, env, ...)`，不同环境
  同名 `agent_id`（如都叫 `kamailio`）互不覆盖；迁移会自动重建旧库表并回填
  `default/default`。
- **Call-ID 仍是全局主键**（RFC 3261 假设 Call-ID 全局唯一）。若同一 Call-ID
  的消息跨租户出现（例如把同一份 pcap 原样回放到两个环境、或 agent 的
  `project/env` 配错），收尾按**多数归属**决定通话租户并打印告警日志，详情/
  合组/诊断只使用该租户的消息，不跨租户合并；少数租户的消息仍保留在
  `signaling_msgs` 供排查。
- 组件清单按环境覆盖：`GET/PUT` 管理接口（M7.2 管理台）写入 `env_configs`，
  server 端 `topology.InventoryProvider` 按 `(project, env)` 缓存；未配置的环境
  回退到 `server.yaml` 的全局 `topology.components`。
- 列表页顶部可选「项目/环境」下拉（全部 = 不过滤），选择记在浏览器
  localStorage；`GET /api/calls?project=...&env=...` 同样可用于脚本筛选。
- `GET /api/meta/projects` 返回各环境的 agent 在线数、24h 通话数与问题数，
  供下拉与管理台展示；agent 首次上报时自动登记项目（无需预先建项目）。

### 9.1.1 新增一个环境（集群）

1. 在该集群每台 kamailio/FreeSWITCH/媒体机旁部署 agent，配置里写
   `project: <项目>`、`env: <环境>`（`agent_id` 用组件名）；
2. 启动后 agent 自动上报，server 端出现新的 `(project, env)`，`/api/meta/projects`
   可见；
3. 若该环境 IP 与全局组件清单不同，在管理台覆盖该环境的 `topology.components`
   （M7.2 起），否则回退全局清单；
4. 在列表页选择该环境即可只看本环境通话；不同环境的数据互不影响。

实验室复验（双租户）步骤：另起一个 `project: test / env: stage` 的 agent，
**回放与现有环境不同的 pcap**（如现有环境用 `basic_call.pcap`、新环境用
`hop_a.pcap`，避免 Call-ID 与已有环境重复），确认 `/api/meta/projects` 同时
出现 `default/default` 与 `test/stage`、`GET /api/calls?project=test&env=stage`
只返回回放数据、两套环境的 hop 流计数互不覆盖。**2026-12-18 本机无法连通
实验室 VM（192.168.21.142 关机），该项待 VM 恢复后补跑。**

## 9.2 M7 多租户与管理台

M7 在 server 侧补齐控制面：管理台（需登录）、运行时参数与版本化诊断 Skill，
完整设计/运维说明见 [docs/07](07-siptrace-multi-tenant-admin-skill.md)。部署
相关要点：

- **agent 租户字段**：6 份实验室 sidecar 配置（`deploy/docker/config/agents/*.yaml`）
  均已带 `project: default`、`env: default`；接第二套集群时改成对应
  `project/env` 即可（同名 `agent_id` 在不同环境互不覆盖），见 §9.1.1。
- **管理台入口**：`http://<VM>:8080/#/admin`（登录、概览、项目参数、环境
  组件、管理员、通话反馈、知识库、自定义规则、诊断 Skill、审计日志九个
  标签页；匿名查看页仍是 `http://<VM>:8080/#/`）。
- **首启密码**：`admins` 表为空时首次启动自动创建超级管理员 `admin`，初始
  密码只打印一次到 server 容器 stdout，登录后强制改密：

  ```bash
  docker logs siptrace-server | grep 初始密码
  # 首次启动：已创建超级管理员 admin，初始密码：xxxxxxxx（请立即登录修改）
  ```

- **加密存 AI Key 需配主密钥**：`server.yaml` 的 `admin.master_key` 留空时
  管理台不能保存模型 Key（其余功能正常）。配置方法：`openssl rand -hex 32`
  生成 64 位 hex，`admin:` 段加 `master_key:` 后重启 server——主密钥是加密
  模型 Key 用的 AES-256 密钥（不是模型 Key 本身），只放配置文件不进库不进
  日志；配置后管理台「项目参数 → 模型 Key」输入框解锁（见 docs/09 §1）。
  实验室已于 2026-12-25 配置该密钥。

### 9.2.1 实验环境部署命令（192.168.21.144）

2026-12-22 M7 验收在 192.168.21.144（siplab 环境 `verify.sh` 13/13 通过）
重建并冒烟，流程与 §4 相同（源码同步到 `/opt/siptrace/src` 后）：

```bash
cd /opt/siptrace/src
bash deploy/docker/install-lab.sh        # server + 6 sidecar agent + mockai，共 8 容器
docker logs siptrace-server | grep 初始密码   # 取首启超管密码（仅打印一次）
# 浏览器打开 http://<VM>:8080/#/admin，用 admin / 初始密码登录，按提示改密
```

本轮冒烟记录（镜像 = feature/m7-multi-tenant HEAD 0b83b36）：首启密码/强制
改密/概览、Skill v1→v2 与版本历史、下线路由 405/404/401、F1 故障通话命中
R-MEDIA-03、手动 analyze 后 `AIJSON` 带 `skill_version=2`（管理台保存的
Skill 真实生效）——详见 [docs/07 §8](07-siptrace-multi-tenant-admin-skill.md)。

### 9.2.2 M8 落地验收（2026-12-24，同机）

M8（HEP 双采集 + agent 包上送 + 服务端统一证据）在同机落地验收，采集模型
切换为 **6→4 sidecar**（kamailio 走 HEP 信令、rtpengine 走 RTCP-HEP）：

- **部署差异**：`install-lab.sh` 只起 4 个 sidecar；kamailio.cfg 追加
  siptrace HEP 块（见 `deploy/hep/kamailio-siptrace.inc`，**cfg 是 COPY 进
  镜像的，改完必须 `docker compose build kamailio`**）；rtpengine compose
  command 加 `--homer 172.20.0.1:9060 --homer-id 2` 后 recreate。
- **实测结果**：基线通话双腿 hop 链含 kamailio（HEP 观测）、RTCP-HEP 解析
  入 hop 流表（`src='hep'`）、F1 复跑 R-MEDIA-03 结论段 `rtpengine→ua-b`
  不变、证据页枚举/分片下载/单通话 pcap 导出（66 包）/限流演练全部通过。
  完整核对表与一例遗留（rtpengine 中继展示行时序竞态）见
  [docs/08 §5](08-siptrace-m8-hep-evidence.md)。
- **kamailio 接线五坑**：`trace_on=1` 必须显式、`hep_mode_on=1` 必须、
  `sip_trace("d")` 单参数形式是错的（用 0 参 `sip_trace()`）、镜像 COPY 的
  cfg 要重建、loadmodule 必须在调用之前——逐条见 docs/08 §1.1。
- 管理 admin 密码为验收临时值（`m8-accept-2026`），**请立即改回强密码**。


## 10. 复现与清理

```bash
# 复现全部场景
cd /opt/siptrace/src && bash deploy/docker/lab-scenarios.sh

# 只重建 siptrace
docker compose -f /opt/siptrace/src/deploy/docker/docker-compose.lab.yml up -d --force-recreate

# 查看诊断
curl -s 'http://127.0.0.1:8080/api/calls?limit=20'
curl -s 'http://127.0.0.1:8080/api/meta/projects'
curl -s 'http://127.0.0.1:8080/api/calls?project=default&env=lab&limit=20'
curl -s 'http://127.0.0.1:8080/api/calls/<Call-ID>'

# 清理 siptrace（不动 siplab）
docker compose -f /opt/siptrace/src/deploy/docker/docker-compose.lab.yml down
rm -rf /opt/siptrace/data
```

历史数据：`/opt/siptrace/data/sip.db`（WAL 模式，另有 `-wal/-shm`）；证据环在
`/opt/siptrace/data/pcap/<agent>/`，默认 2 GiB 滚动。server 按 `retention_days`
（实验室 7 天）定期清理。首轮/第二轮验证的库分别归档在
`/opt/siptrace/data-firstrun` 与 `/opt/siptrace/data-secondrun`，便于对照修复前后。

## 附：本轮验证日志

完整场景日志随仓库保存在 `docs/lab-results/scenarios-final.log`；
首轮（合组/规则修复前）日志为 `docs/lab-results/scenarios-firstrun.log`。

## 11. M12 落地部署（2026-12-27，192.168.21.144）

实验室此前通过 tar 同步（非 git），镜像停留在 12-26 版本——本轮把
M10/M11/M12 全量代码（对应仓库 commit f0d242d）同步上去并重建：

```bash
# 本机打包（排除构建产物）上传
tar --exclude='siptrace.exe' --exclude='.git' --exclude='web/node_modules' \
    --exclude='data' --exclude='.smoke' --exclude='.zcode' --exclude='.superpowers' \
    --exclude='.github' --exclude='*.log' -czf /tmp/siptrace-m12-src.tar.gz .
scp /tmp/siptrace-m12-src.tar.gz root@192.168.21.144:/opt/siptrace/
# 实验室：备份旧源码 → 解包替换 → 重建镜像 → 重启 compose
ssh root@192.168.21.144
cd /opt/siptrace && cp -a src src-m11-backup
mkdir -p src-new && tar -xzf m12-src.tar.gz -C src-new && rm -rf src && mv src-new src
cd src && docker build --network host -f deploy/docker/Dockerfile -t siptrace:lab .
SIPTRACE_IMAGE=siptrace:lab SIPTRACE_DATA_DIR=/opt/siptrace/data \
SIPTRACE_CONFIG_DIR=/opt/siptrace/config \
  docker compose -f deploy/docker/docker-compose.lab.yml up -d --force-recreate
```

**M12 采集准入的一次性动作**：新代码启动后 `default/default` 未登记，
4 个 sidecar agent 心跳报错、HEP 批次被丢弃（日志明确提示）。用超管账号
在管理台概览「+ 新增环境」登记 default/default（或 API `POST
/api/admin/envs`）后自动恢复——agent 15s 心跳热生效，无需重启。
本轮实测：登记后 scenario 通话双腿 hop/诊断正常、概览环境卡片出现
（agentsOnline=7）、capture-stop/resume 心跳下发往返通过、AI 可用性测试
（mock 端点）通过。旧源码保留在 `/opt/siptrace/src-m11-backup` 便于回滚。

## 12. 单 Agent 宿主直抓切换（2026-12-27，M12.1）

应运维简化要求，实验室采集从「4 sidecar + 1 宿主 agent」收敛为**单 Agent**：

```bash
# 1. 停用 sidecar 与对账服务
systemctl disable --now siptrace-agent-sidecars
cd /opt/siptrace/src/deploy/docker
docker compose -f docker-compose.lab.yml rm -sf agent-ua-a agent-ua-b agent-freeswitch agent-natsim

# 2. 清理残留 agent 行（sidecar 容器已删，行不会再被心跳刷新）
#    管理台采集点列表中的离线行随 7 天保留期自然过期，或直接 DELETE FROM agents

# 3. 宿主 agent 已在跑（siptrace-agent-host，--network host --pid host，
#    config/agents/host-lab-all.yaml，iface any）。给控制台补全 6 组件绑定
#    （含 kamailio/rtpengine），15s 内心跳热下发：
curl -X PUT .../api/admin/envs/default/default/agents/host-lab-all/components \
  -H 'X-Requested-With: siptrace-admin' -b "siptrace_admin=$TOK" \
  -d '{"components":[
    {"name":"ua-a","role":"endpoint","ips":["172.20.0.101"],"sipPorts":[5060,5061]},
    {"name":"kamailio","role":"sip-proxy","ips":["172.20.0.10"],"sipPorts":[5060,5061]},
    {"name":"freeswitch","role":"b2bua","ips":["172.20.0.20"],"sipPorts":[5060,5080]},
    {"name":"rtpengine","role":"media-relay","ips":["172.20.0.30"]},
    {"name":"natsim","role":"nat","ips":["172.20.0.50","172.21.0.2"],"sipPorts":[5060]},
    {"name":"ua-b","role":"endpoint","ips":["172.21.0.3"],"sipPorts":[5060,5061]}]}'
```

要点：

- **SIP 端口要绑全**（5060+5061）：sipp 的 SIP 源端口是 5061，只绑 5060 时
  5061 端口的报文无法精确命中组件，会按源侧回落到 kamailio——绑定后实测
  通话按 hop 正确分流（kamailio/freeswitch/ua-a），AI 诊断收尾正常；
- 同步改动：`docker-compose.lab.yml` 注释 sidecar 块、`watch-agents.sh`
  AGENTS 清空、新增 `config/agents/host-lab-all.yaml` 入库；组件自动识别
  机制与分流语义见 §2.4。

## 13. M12.2：server/agent 镜像分离 + HEP TCP+TLS + 生产级自动识别

### 13.1 server / agent 镜像分离（最小化采集端）

同一套运行逻辑（`internal/app`）支撑三个入口，按角色裁剪子命令白名单：

| 入口 | 子命令 | 依赖 | 镜像 |
|---|---|---|---|
| `cmd/siptrace` | 全部（server/agent/standalone/replay/mockai） | 全量 | `Dockerfile`（全功能单镜像，兼容旧部署） |
| `cmd/siptrace-server` | server, mockai | 纯 Go（modernc sqlite 无 CGO），无 libpcap | `Dockerfile.server`（静态二进制） |
| `cmd/siptrace-agent` | agent, replay | libpcap（CGO） | `Dockerfile.agent`（最小化采集端） |

- server 镜像纯 Go 构建（`CGO_ENABLED=0`），不拷 libpcap 闭包；`internal/capture`
  按 `linux && cgo` 分离实现（`capture_nocgo.go` 兜底报错），server 误用 agent
  模式时给中文提示而不是链接错误；
- agent 镜像只装 ca-certificates + 二进制 + libpcap 闭包共享库；
- `install-lab.sh` 改为双镜像构建；compose 用 `SIPTRACE_IMAGE`（server）/
  `SIPTRACE_AGENT_IMAGE`（agent）两个变量。

### 13.2 HEP 上报支持 TCP 与 TCP+TLS

`server.yaml` 的 `hep` 段新增（均独立开关，与 UDP 监听并存）：

```yaml
hep:
  enabled: true
  listen_addr: :9060          # UDP（原有）
  tcp_listen_addr: :9061      # TCP 明文
  tls_listen_addr: :9062      # TCP+TLS
  tls_cert_file: /etc/siptrace/tls/hep.crt
  tls_key_file:  /etc/siptrace/tls/hep.key
  tls_ca_file:  /etc/siptrace/tls/ca.crt   # 配置即启用 mTLS（校验客户端证书）
  max_msg_bytes: 65535        # 单条报文上限（TCP 流防伪造长度撑内存）
```

- 流式分帧：按「HEP3 魔数 + TLV 链闭合」切分（4B Homer / 6B kamailio 布局
  均兼容），TCP 粘连多报文时以「下一条的 HEP3 魔数」截断链；分片边界的
  「巧合闭合」用 payload TLV(22) 必存启发式排除（payload 恒在链尾，未见到
  payload 说明还在半条）；另兼容 homer/heplifier 的 2B 大端长度前缀变体；
- 失步/超限处理：单条超 `max_msg_bytes` 或流缓冲超限时断开该连接重连自愈；
  坏握手（明文连 TLS 口）不影响监听；
- `captureIP`（采集端 IP）取 TCP 对端地址，与 UDP 路径同口径。

### 13.3 SIP over TCP 采集（agent 侧流重组）

`internal/agent/sipstream.go`：TCP 段按四元组维护重组缓冲，Content-Length
（缺省 0）定界，支持一条消息跨多段 / 一段粘多条消息；上限 65535 + 失步整流
丢弃 + 5min 空闲回收；TLS 密文不是合法 SIP 首部自然被挡在缓冲外。重组出的
消息与 UDP 路径同形入库（分类/上报口径一致）。

### 13.4 生产场景自动识别增强（非标端口 / 非标进程名）

`internal/agent/discover.go` 识别从单一进程名升级为三级指纹（命中即得
(name, role, evidence)，evidence 随心跳上报到控制台展示）：

1. **进程名/命令行关键字**（原行为，标准部署最快命中）；
2. **配置文件路径指纹**：cmdline 出现 `kamailio.cfg`、`opensips.cfg`、
   `etc/asterisk`、`vars.xml`（FreeSWITCH）、`rtpengine.conf` → 强证据
   （进程名被改但配置路径通常保留惯例）；
3. **二进制内容签名**：读 `/proc/<pid>/exe`（最多 128KB 抽样）找各软件版本
   横幅（`FreeSWITCH Version`、`Asterisk Certified`、`rtpengine` 等）——
   重命名二进制也能命中；exe 读不到时回落 `/proc/<pid>/maps` 模块路径
   （`/usr/lib/kamailio/modules/...`）。

非标端口归属：识别出的 VoIP 组件进程绑定的**低端口**（<10000 且非常见
SIP 口）按 SIP 端口处理（生产改 6060/15060 等极常见），≥10000 归 RTP 段；
控制台「配置采集组件」绑定规则可覆盖任意自动识别结果（心跳 15s 热下发）。

### 13.5 实验室部署记录（2026-12-27）与 AI Key 环境变量回落修复

实验室 192.168.21.144 已切到分离镜像（`siptrace-server:lab` 107MB /
`siptrace-agent:lab` 112MB；旧全功能 `siptrace:lab` 保留可回滚）。当前容器：

| 容器 | 镜像 | 说明 |
|---|---|---|
| siptrace-server | siptrace-server:lab | gRPC :9090 / Web :8080 / HEP UDP :9060 + TCP :9061 + TLS :9062 |
| siptrace-mockai | siptrace-server:lab | mock OpenAI :18081 |
| siptrace-agent-host | siptrace-agent:lab | 宿主直抓（iface any，pid host） |

- HEP 三通道实测：UDP / TCP / TLS 各发一条 HEP3 SIP（cid=1 → kamailio hop）
  均入库，capture_ip=127.0.0.1（对端地址）；
- TLS 证书：`/opt/siptrace/config/tls/hep.{crt,key}`（自签 CN=hep-lab，
  openssl 1.0.2 RSA 生成——实验室老 openssl 不支持 `-addext`/EC 参数写法）；
- **AI Key 环境变量回落修复（settings.APIKeyEnv 透传）**：库里残留的
  project:default AI 覆盖（指向真实 scnet anthropic 端点）+ master_key 未配置
  → 解密失败按未配置处理，但 `settings.AI.ClientConfig()` 此前丢弃
  `APIKeyEnv` 字段，`NewClientWithKey` 拿不到环境变量回落名 → 请求不带
  Authorization → 401。修复后 ClientConfig 透传 `APIKeyEnv`，无库中 Key 时
  回落 `SIPTRACE_AI_API_KEY`；compose 给 server 注入
  `SIPTRACE_AI_API_KEY=lab-mock-key`（mockai 不校验值但链路要求非空）。
  另清掉库里 global/project:default 的残留 ai/ai_key 覆盖，实验室回到
  YAML mock 端点；修复后手动触发分析 → mockai 收到请求 → AIStatus=done；
- **注意**：若生产要走真实端点（如 scnet anthropic），在管理台 AI 设置里
  保存 Key 需要 `admin.master_key` 已配置（解密依赖主密钥），或直接用
  环境变量 `SIPTRACE_AI_API_KEY` 并保持库中无 Key 覆盖；
- 自动识别证据（心跳上报 detected_json 节选）：
  `进程 kamailio（进程名 kamailio），SIP 端口 5060/5061`；
  `进程 rtpengine（进程名 rtpengine），RTP 端口段`——
  `--pid host` 共享 PID 命名空间下全部容器进程都可见，0.0.0.0 绑定的同端口
  组件会聚合到首个命中名（展示口径），实际分流以控制台绑定规则为准（15s
  热下发，实测 hop 分流正确）。
