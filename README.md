# siptrace — SIP/RTP 通话追踪分析

对一路通话做完整的网络追踪分析：实时抓包 → SIP/SDP 解析 → 对话状态机 →
RTP/RTCP 媒体统计 → 规则诊断 → Web 上屏。面向 kamailio / FreeSWITCH 分离部署的
话务环境，定位问题出在信令、媒体、NAT/SDP、通话中断还是某两个采集点之间的网段。

同一二进制、三种运行角色：

| 角色 | 命令 | 职责 |
|---|---|---|
| agent | `siptrace agent -config agent.yaml` | 抓包/回放 → 解析 → 有界队列 → gRPC 批量上报；不落库、不跑规则，本地保留 pcap 证据环并提供 `/metrics` |
| server | `siptrace server -config server.yaml` | 接收上报、按 hop 落库、跨机关联合组、规则诊断、SQLite 存储、Web 与 `/metrics` |
| standalone | `siptrace standalone -config agent.yaml` | 单机一体化（agent + server 同进程直连），`live` 为别名 |

另有回放入口 `siptrace replay -pcap <文件>`：沿用 M2 单机流水线，是规则与入库的回归锚
（replay/legacy 行的 hop 为空字符串 `""`，详情 API 的 `hops` 对这类行为 `[]`）。

M8 起采集支持双路并行：原生 HEP 的组件（kamailio 信令 / rtpengine RTCP）直接
外发 server 的 HEP3 入口（`internal/hep`，UDP 9060），不部署 agent；必须抓包的
组件保留 agent，并把原始包实时上送服务端统一证据（双闸门限流，本地环兜底）。
单组件二选一防双计，详见 [docs/08](docs/08-siptrace-m8-hep-evidence.md)。

## 集群拓扑

```
┌─ kamailio 机 ─┐        ┌─ freeswitch 机 ─┐
│ siptrace agent│        │ siptrace agent  │
│ 抓包+解析+统计 │        │ 抓包+解析+统计   │
└───────┬───────┘        └────────┬────────┘
        │ gRPC                    │ gRPC
        └───────────┬─────────────┘
                    ▼
          ┌──── 分析服务器 ────┐
          │ siptrace server    │
          │ 跨机关联+诊断引擎   │
          │ SQLite + Web UI    │
          └────────────────────┘
```

- 每台 kamailio / FreeSWITCH 旁部署一个 agent，`agent_id` 即该采集点的 **hop 名**；
  同一 Call-ID 在不同机器出现 = 同一对话的不同 hop 观测。
- **多集群**：agent 配置 `project/env` 标注所属项目与环境（一套集群一个环境，
  默认 `default/default`），server 单实例接收，数据按 `(project, env)` 隔离；
  列表页可按项目/环境筛选，组件清单也按环境覆盖（见 [docs/05](docs/05-siptrace-lab-deployment.md) §9.1）。
- server 是唯一聚合点：`Call-ID + From/To` 关联对话，媒体腿模型描述
  “1 个对话组 + N 条腿”（B2BUA 场景 caller↔FS、FS↔callee 两条腿）。
- 跨 hop 的“报文出现/缺失”模式用于段间定位：RTP 在 A 机观测到、B 机没观测到 →
  A↔B 媒体段故障；某请求只在部分 hop 出现 → 该段信令丢失/未转发（R-HOP-01/02）。
- agent 与 server 之间为明文 gRPC（M3 内网部署，不启用 TLS），各机器需 NTP 同步；
  server 以接收时间做兜底锚定。
- live 抓包依赖 libpcap，仅在 Linux 构建/运行；Windows 开发机以离线 pcap 回放
  （`replay_pcap`）为可测入口。

## 快速开始

### 构建

```bash
export PATH="$PATH:/c/Program Files/Go/bin"     # Windows Git Bash 示例
export GOPROXY=https://goproxy.cn,direct
go build -o siptrace ./cmd/siptrace
```

前端产物 `web/dist` 已入库（`go:embed` 内嵌），日常构建无需 Node；改前端时：

```bash
cd web && npm ci && npm run build
```

### 回放 + Web（M2 回归路径）

```bash
./siptrace replay -pcap testdata/basic_call.pcap -db data/sip.db -web :8080
# 回放完成，Web 服务运行中：http://127.0.0.1:8080（Ctrl+C 退出）
```

### 单机 standalone（Linux live 抓包）

```bash
sudo ./siptrace standalone -config deploy/agent.yaml.example \
  -iface eth0 -db data/sip.db -web :8080
```

standalone 也可用于回放：`replay_pcap` 指向文件时，读到 EOF 即收尾退出；
用同一 SQLite 起一个 `server`（或回放）即可在 Web 查看结果。

### 集群：server + agent

```bash
# server 机（编辑 db / listen_addr / web_addr）
./siptrace server -config deploy/server.yaml.example

# 采集机（编辑 agent_id / host / server_addr，live 用 iface 或回放用 replay_pcap）
./siptrace agent -config deploy/agent.yaml.example
```

agent 启动横幅会打印上报地址与采集来源；server 启动后 Web 默认在
`http://<server>:8080/`。Ctrl+C / SIGTERM 时：agent 收尾上报未发送增量；
server 先停维护协程、优雅停止 gRPC（drain 在途 RPC），再 `FinalizeAll` 收尾空闲通话。

## 配置

配置为 YAML，`KnownFields(true)` 严格模式：未知键直接报错，避免拼写错误静默生效。
`deploy/agent.yaml.example` 与 `deploy/server.yaml.example` 是可直接复制的样例。

### agent（standalone 同格式）

| 键 | 默认 | 说明 |
|---|---|---|
| `agent_id` | 必填 | 采集点标识，即落库的 hop 名（standalone 缺省 `local`） |
| `project` | `default` | 所属项目（多租户一级键）；字符集 `[A-Za-z0-9._-]`，长度 ≤64 |
| `env` | `default` | 所属环境（多租户二级键，一套集群一个环境）；规则同上 |
| `host` | 机器名 | 主机描述，随上报写入 `agents` 表 |
| `server_addr` | agent 必填 | server gRPC 地址 `host:port`（standalone 不经过网络，可不填） |
| `metrics_addr` | `:9100` | 独立 agent 的 Prometheus `/metrics` 监听地址（standalone 不额外监听） |
| `iface` | 空 | live 抓包网卡（与 `replay_pcap` 二选一） |
| `bpf` | `udp and (port 5060 or (portrange 10000-65535))` | BPF 过滤表达式 |
| `replay_pcap` | 空 | 回放文件；设置后优先于 live |
| `ring_dir` | `data/pcap` | 本地 pcap 证据环目录 |
| `ring_bytes` | `2147483648`（2GB） | 证据环容量 |
| `batch_ms` | `200` | 信令攒批上报周期（毫秒） |
| `queue_size` | `4096` | 上报有界队列长度；满则丢批并计数，不阻塞抓包 |
| `stream_interval_sec` | `5` | RTP 流增量上报周期（秒） |
| `packets_enabled` | `true` | M8 原始包上送开关（false 零开销） |
| `packet_batch_bytes` | `1048576` | 单包批字节阈值 |
| `packets_queue_bytes` | `33554432` | 包队列字节上界（满即丢批计数） |
| `packets_rate_limit_bytes_sec` | `8388608` | agent 出口令牌桶（第一道闸门） |

### server

| 键 | 默认 | 说明 |
|---|---|---|
| `listen_addr` | `:9090` | gRPC 监听地址 |
| `db` | 必填 | SQLite 路径（WAL） |
| `web_addr` | `:8080` | Web 监听地址 |
| `web` | `true` | 是否启用 Web（`false` 只收上报） |
| `idle_timeout_sec` | `60` | 通话空闲多久后收尾 |
| `retention_days` | `7` | 通话数据保留天数（pcap 环独立滚动） |
| `b2bua_window_ms` | `2000` | B2BUA A/B 腿合组时间窗（URI 互换，或同向用户对 + host 改写） |

server 另有两个 M4 结构段（详见 [docs/06](docs/06-siptrace-topology-rootcause-ai.md)）：

`topology.components[]`（组件清单，`name/role/ips`；role ∈ endpoint|sip-proxy|b2bua|media-relay|nat|other）
——把观测 IP/hop 归属到组件，产出拓扑图与组件段结论；role 参与 R-HOP-02 媒体
比较门控与 R-NAT-01 中继白名单。未登记 IP 以 IP 为节点（role=unknown）。

M8 新增两段（详见 [docs/08](docs/08-siptrace-m8-hep-evidence.md)）：

`hep.*`：HEP3 采集入口（`enabled/listen_addr :9060/max_msgs_per_sec 500/
capture_ids`——capture-id → `{agent_id, project, env}` 归属映射，**HEP 上报
按项目区分就靠这张静态映射**，每集群×环境一个 id，见 docs/08 §1.2a）。
kamailio 信令（ProtoType=1）与 rtpengine RTCP 统计（ProtoType=5）共用入口；
RTCP 与 agent 统计的防双计由流表 last-writer-wins 语义保证。缺省关闭。

`evidence.*`：服务端统一证据（`dir/ring_bytes 2GB/ingest_rate_limit_bytes_sec
32MB/s/max_open_rings 16`）。配置了 `dir` 才落盘 agent 上送的原始包
（`<dir>/<project>/<env>/<agent>/ring-{0,1}.pcap`），管理台「证据」枚举/
下载分片、按 Call-ID 导出单通话 pcap。缺省不配置 = 不落盘、包字段被忽略。

| `ai.*` 键 | 默认 | 说明 |
|---|---|---|
| `ai.enabled` | `false` | AI 根因分析总开关（关 = 按钮隐藏/接口 409） |
| `ai.base_url` | 启用时必填 | OpenAI 兼容端点（`{base_url}/chat/completions`） |
| `ai.model` | 启用时必填 | 模型名 |
| `ai.api_key_env` | `SIPTRACE_AI_API_KEY` | 密钥**只**从该环境变量读取，绝不写配置文件 |
| `ai.timeout_ms` / `ai.max_tokens` | `20000` / `1200` | 超时与输出上限（正数） |
| `ai.temperature` | `0` | 0..2 |
| `ai.trigger` | `uncovered` | `uncovered`（规则未覆盖才自动送 AI）/`manual`/`always` |

P0 校验：agent 侧 `batch_ms/queue_size/stream_interval_sec/ring_bytes` 必须为正；
server 侧 `idle_timeout_sec/retention_days/b2bua_window_ms` 必须为正；`topology`
组件名唯一/IP 合法/role 枚举；`ai.enabled` 时 base_url/model/trigger 必填。

### AI 诊断 Skill 与按项目开关

AI 深度诊断的提示词由「诊断 Skill」驱动：全局默认手册（global）+ 项目覆盖
（project），支持版本历史、回滚、恢复内置默认与恢复继承，管理台「诊断 Skill」
标签页维护。内置手册要点：只诊断通话、七步流程、常见模式库、置信度校准、
输出要求与反例。服务端护栏：严格 JSON 解析拒绝未知字段、组件/组件段对账
（对照按租户组件清单，清单外组件清空）、失败置 `error` 不落结论、结果带
`skill_scope/skill_version/model` 元数据。

AI 配置支持按项目覆盖并热生效（管理台项目设置保存后下一个任务即用新值）；
项目关闭 AI 时手动诊断接口返回 409。公开诊断接口 `POST /api/calls/{callID}/analyze`
按 IP 限流：每分钟 10 次、每小时 60 次。

## Web UI 与 API

Vue 3 前端内嵌在二进制中，`web/dist` 与源码同步由 CI 校验。

- 通话列表：时间、主叫、被叫、状态、“有问题”过滤（`?problem=1`）、根因列、AI 状态。
- 通话详情：根因面板（规则分析/AI 结论/知识库命中/人工反馈表单）→ 信令拓扑
  与媒体路径两张可折叠拓扑图（ECharts：共用节点布局，信令弧向下、媒体线
  向上，问题标红）→ 信令时序表（点击行看报文原文）→ 诊断结论表（含组件段/
  问题/来源/根因）→ 媒体腿表 → RTP 流表（含起止时间）→ 原始信令。
- API：
  - `GET /api/meta/projects`：公开的 `[{project, env, agentsOnline, calls24h, problems24h}]`
    项目→环境元数据（匿名可达，供列表页下拉；空库返回 `[]`）；
  - `GET /api/calls?limit=50&problem=1&project=default&env=lab`：通话列表
    （行含 `RootCause/AIStatus`；`project/env` 省略 = 不过滤，列表页按租户筛选）；
  - `GET /api/calls/{callID}`：`{call, msgs, legs, streams, findings, hops,
    diagSummary, group, analysis, topology, sequence, knowledge, ai, aiEnabled}`，
    `hops` 为信令/腿/流中出现过的 hop 去重升序数组，`topology/sequence` 是
    组件拓扑/阶梯数据，`analysis` 是确定性根因，`knowledge` 是知识库命中案例；
  - `POST /api/calls/{callID}/analyze`：手动触发 AI 深度诊断（202 入队 / 409 未启用）；
  - `POST /api/calls/{callID}/feedback`：人工反馈确认根因，写入知识库
    （`{rootCause, component, notes, writeRule}`，勾选 writeRule 同时生成自定义规则）；
  - `GET /api/kb`：知识库案例列表；
  - `GET /api/health`：`{"ok":true}`；
  - `GET /metrics`：Prometheus 文本输出。
- 管理 API（需登录会话）：
  - `GET /api/admin/skill?scope=global|project:<p>`：作用域的 Skill 管理视图
    （`record` 自己的记录、`effective` 实际生效内容、`source` 来源 project/global/none）；
  - `GET /api/admin/skill/versions?scope=`：版本历史（倒序，不含内容）；
  - `PUT /api/admin/skill`：保存内容为新版本并启用（`{scope, content, note}`，内容 ≤64KB）；
  - `POST /api/admin/skill/versions/{version}/restore`：回滚（以旧内容生成新版本）；
  - `PUT /api/admin/skill/enabled`：启停（项目作用域停用 = 恢复继承全局）；
  - `POST /api/admin/skill/builtin`：恢复内置默认（生成新版本）。

## `/metrics` 指标

指标均注册在默认注册表、使用低基数标签（规格 §9：禁止 Call-ID 类每通话标签）。
暴露点随角色不同：

- **server** `/metrics`（Web 端口 `web_addr`，**仅 `web: true` 时可用**；Web 禁用时
  server 不监听任何 HTTP 端口，`/metrics` 一并不可用）：通话收尾评估规则时累计
  `siptrace_rule_hits_total`，另有 `go_*`/`process_*`。server 不做本地采集，
  `siptrace_packets_total` 与 `siptrace_agent_*` 为 0（指标已注册，便于统一抓取配置）。
- **独立 agent** `/metrics`（`metrics_addr`，默认 `:9100`）：采集侧健康指标——
  `siptrace_agent_queue_depth`、`siptrace_agent_batches_total`、
  `siptrace_agent_dropped_batches_total`、`siptrace_agent_send_errors_total`，
  以及 `siptrace_packets_total`；规则命中为 0（规则只在 server 收尾时运行）。
- **standalone** `/metrics`（Web 端口 `web_addr`）：agent 与 server 同进程，
  `siptrace_agent_*`、`siptrace_packets_total`、规则命中等均有真实值，单机排障
  直接可用；不再额外监听 `metrics_addr`（避免重复监听）。
- 包级计数（`siptrace_packets_total` 等）由采集/流水线侧写入，独立 server 端
  不产生；`siptrace_flush_batch_size`/`siptrace_active_streams` 属于单机流水线。
  规格 §9 的完整话务 KPI（`calls_total`、时延直方图、成功率/丢包率比值等）列入 M4。

| 指标 | 类型 | 含义 |
|---|---|---|
| `siptrace_packets_total{kind}` | counter | 包处理计数，`kind` ∈ `sip\|rtp\|other\|dropped_parse` |
| `siptrace_rule_hits_total{rule_id,severity}` | counter | 规则命中累计（规则 ID × 三级严重度） |
| `siptrace_active_streams` | gauge | 收尾时点的活跃 RTP 流数 |
| `siptrace_flush_batch_size` | histogram | 信令攒批入库的批大小分布 |
| `siptrace_agent_queue_depth` | gauge | agent 上报队列当前深度 |
| `siptrace_agent_batches_total` | counter | agent 已入队批次总数 |
| `siptrace_agent_dropped_batches_total` | counter | agent 队列满丢弃批次总数 |
| `siptrace_agent_send_errors_total` | counter | agent 上报失败（重试耗尽）总数 |
| `siptrace_hep_dgram_total{result}` | counter | HEP3 报文处理结果（ok/malformed/unknown_cid/non_sip/rtcp_ok/rtcp_bad/rate_limited） |
| `siptrace_agent_packets_total{result}` | counter | agent 包上送结果（ok/rate_limited/queue_full） |
| `siptrace_evidence_written_bytes_total{project,env,agent}` | counter | 服务端证据环写入字节累计 |
| `siptrace_evidence_rate_limited_total{agent}` | counter | server 收包限流丢弃字节 |

## 规则与诊断（19 条）

规则引擎在通话收尾（空闲超时或进程退出）时同步评估，产出结论并幂等落库：
结论含 `rule_id / category / severity / confidence / text / evidence`，证据引用统一为
`{type: pcap|msg|stream|leg, ref, ts}`（`leg` 指向媒体腿数组）。

| 规则 | 类别 | 严重度 | 触发条件 |
|---|---|---|---|
| R-SIG-01 | 信令 | 重要 | INVITE 后除 1xx 外无任何消息，对话停在 Trying/Ringing（无最终响应） |
| R-SIG-02 | 信令 | 重要 | 存在 ≥400 最终响应（401/407 鉴权挑战与 487 正常取消豁免） |
| R-SIG-03 | 信令 | 提示 | 同一 hop 内同 Call-ID/CSeq/方向/方法的消息出现 ≥2 次（重传；跨 hop 各采一次不算） |
| R-SIG-04 | 信令 | 提示 | 首 INVITE 到 INVITE 的 2xx 最终响应间隔 >3s |
| R-SIG-05 | 信令 | 重要 | 180 之后 >30s 无最终响应（1xx 后停滞） |
| R-MEDIA-01 | 媒体质量 | 重要/严重 | 任一流丢包率 >5%（包数 ≥50 才判；>15% 升为严重） |
| R-MEDIA-02 | 媒体质量 | 重要 | 任一流最大抖动 >50ms |
| R-MEDIA-03 | 媒体质量 | 严重 | 某媒体腿只有一个方向有带包流（单向语音） |
| R-MEDIA-04 | 媒体质量 | 严重 | 已应答且有 SDP 腿，但通话没有任何 RTP 流 |
| R-MEDIA-05 | 媒体质量 | 重要 | offer/answer 编解码不一致（两侧均非空才判） |
| R-MEDIA-06 | 媒体质量 | 提示 | RTP 流不触碰任何 SDP 腿端点（未知流） |
| R-MEDIA-07 | 媒体质量 | 重要 | 曾活跃（≥50 包）的流在通话结束前 >5s 停止（通话中途断媒体） |
| R-MEDIA-08 | 媒体质量 | 提示 | offer 有 telephone-event 而 answer 没有（RFC2833/DTMF 可能失效） |
| R-NAT-01 | NAT/SDP | 重要 | offer SDP 会话级地址与承载 INVITE 的实际源 IP 不一致 |
| R-NAT-02 | NAT/SDP | 重要 | RTP 实际源 IP 不在 SDP 声明端点集合中 |
| R-NAT-03 | NAT/SDP | 提示 | SDP 腿端点端口为 0（对端拒收媒体） |
| R-INT-01 | 通话中断 | 严重 | 已应答且对话结束，但没有任何 BYE 请求（异常中断） |
| R-INT-02 | 通话中断 | 提示 | 记录 BYE 发起方 URI |
| R-INT-03 | 通话中断 | 重要 | 已应答通话时长不足 2s |
| R-HOP-01 | 信令 | 重要 | 同一 Call-ID 在 ≥2 个有请求的 hop 出现，但某请求只在部分 hop 被观测（段间丢失/未转发） |
| R-HOP-02 | 媒体质量 | 严重 | 同一通话的两个信令 hop 之间，某方向 RTP 五元组流在一个 hop 观测到、另一个未观测到（媒体段缺失） |

规则输入按 hop 聚合：同一 hop 的多条视图（如 B2BUA 组内不同 Call-ID）先合并，
所有跨 hop 判定使用 DISTINCT hop 计数，不依赖切片顺序。R-HOP-01/02 只比较同一
Call-ID 的视图，避免把 B2BUA 对端腿（另一通话）误判成“缺失”。

M4 语义增强（详见 [docs/06](docs/06-siptrace-topology-rootcause-ai.md)）：

- 结论带**组件段**（如 `natsim→ua-b`）与**问题标记**：`calls.has_problem =
  原 SIP 判定 || 任一 Problem 结论`，B2BUA 组内两腿同步——RTP 异常的通话
  不再漏标；
- R-SIG-03 重传键含报文全文（代理改写 Via/Route 不再误判重传）；R-HOP-02
  跳过 `sip-proxy` 角色（旁路媒体属正常）；R-NAT-01 对 `media-relay/b2bua`
  IP 白名单（中继改写不再报 NAT 不一致）；
- **确定性根因**：每条 Problem 结论映射根因假设（因果链/故障段/下一步动作），
  落 `calls.root_cause(_json)`，详情 API `analysis` 字段返回；
- **自定义规则**（`custom_rules`）：知识库人工反馈勾选「写入规则」生成的
  数据规则，收尾引擎运行时加载评估（条件 = 命中规则集合 + 组件段 + 最终
  响应码），与内置规则并行，无需重新编译。

## 多 hop 排障读数

1. **hop 链**：详情页标题下方显示 `hop 链：kam1 → fs1`（API `hops` 字段）。它来自
   该通话全部信令消息、媒体腿与 RTP 流出现过的 hop 去重；链上每个名字是一个
   `agent_id`。链短于预期通常说明某台 agent 没抓到/没上报。
2. **逐 hop 对读**：媒体腿表与 RTP 流表首列是 `hop`。同一条腿/流应出现在预期的
   两个采集点；只在一边出现即段间问题。
3. **R-HOP-01（信令段）**：文本点名“某请求在 hop A 观测到，hop B 未观测到
   （段间丢失/未转发）”，证据 `{type:"msg", ref:"hop:A→B"}`，`A→B` 即故障段。
   典型场景：kamailio 收到 BYE 但未转发到 FS，或 FS 的响应未回到 kamailio。
4. **R-HOP-02（媒体段）**：文本点名某方向五元组流在 hop A 观测到、hop B 未观测到
   （媒体段缺失），证据 `{type:"stream", ref:"hop:A→B"}`。典型场景：RTP 从 A 机
   发出、B 机没收到——A↔B 网络段或路由问题。
5. **读法**：先看 hop 链是否完整，再看 R-HOP-01/02 的 `hop:A→B` 指向哪一段；结合
   该 hop 的媒体腿（SDP 协商端点）和流表（包数/丢包/抖动）区分“没协商”“协商了
   没流”“有流但单向/高丢包”。
6. **已知局限**：RTP 旁路拓扑中，仅信令的采集点本来就没有媒体，R-HOP-02 可能报
   严重；R-HOP-01 的请求键为（方法, CSeq 方法），同向多个 re-INVITE 会合并。
   两者都留待后续按 hop 角色/序号细化。

## 部署（Linux + systemd）

`deploy/` 提供可复制的样例：

```
deploy/
├── agent.yaml.example          # agent 配置样例（改 agent_id/host/server_addr）
├── server.yaml.example         # server 配置样例（改 db/listen_addr/web_addr）
└── systemd/
    ├── siptrace-agent.service  # ExecStart ... agent -config /etc/siptrace/agent.yaml
    └── siptrace-server.service # ExecStart ... server -config /etc/siptrace/server.yaml
```

约定：配置在 `/etc/siptrace/`，数据在 `/var/lib/siptrace/`（SQLite `sip.db` 与
`pcap/` 证据环）。两个单元均 `User=siptrace`、`Restart=always`，并用
`StateDirectory=siptrace` 由 systemd 创建并授权数据目录。

```bash
# 1) 用户与目录
sudo useradd --system --home /var/lib/siptrace --shell /usr/sbin/nologin siptrace
sudo install -d -o siptrace -g siptrace /etc/siptrace /var/lib/siptrace

# 2) 二进制与配置
sudo install -m 0755 siptrace /usr/local/bin/siptrace
sudo cp deploy/agent.yaml.example  /etc/siptrace/agent.yaml    # 采集机
sudo cp deploy/server.yaml.example /etc/siptrace/server.yaml   # server 机

# 3) systemd（按机器选择单元）
sudo cp deploy/systemd/siptrace-agent.service  /etc/systemd/system/
sudo cp deploy/systemd/siptrace-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now siptrace-server     # server 机
sudo systemctl enable --now siptrace-agent      # 每台 kamailio/FS 机
sudo systemctl status siptrace-agent
```

- 端口：server gRPC `9090/tcp`（agent → server），Web `8080/tcp`（浏览器），
  agent metrics `9100/tcp`（Prometheus 抓取，可选）。
- live 抓包需要 root 或 `CAP_NET_RAW`/`CAP_NET_ADMIN`；样例单元以 `siptrace` 用户运行，
  生产可按需授予 capability 或用镜像口 + 权限调整。
- 停机：`systemctl stop` 发送 SIGTERM，agent 收尾上报、server 优雅停 gRPC 后收尾。

### Docker 与实验室部署

`deploy/docker/` 提供单镜像（server/agent 共用）与实验室编排：

```
deploy/docker/
├── Dockerfile                 # 多阶段：golang+libpcap-dev 构建，debian-slim 运行
├── docker-compose.lab.yml     # server + mockai + 6 个组件 sidecar agent
├── config/server.yaml         # 实验室 server 配置（topology/ai，idle 10s）
├── config/agents/*.yaml       # 6 份 sidecar agent 配置（agent_id=组件名，iface eth0）
├── agent-entrypoint.sh        # [legacy] M3 宿主 veth 模式入口，新部署不用
├── watch-agents.sh            # sidecar 生命周期对账（fault 重建组件后自动重挂）
├── install-lab.sh             # preflight + 构建 + 启动 + 逐 agent 校验
├── lab-scenarios.sh           # F1–F7 一键故障验证（调 fault.sh + baresip）
└── lab_report.py              # 按时间点打印通话与诊断
```

抓包点选择（M4 sidecar 模型，与生产同构）：每个 agent 是
`network_mode: container:siplab-<组件>-1` 的 sidecar，直接在组件 netns 内抓
`eth0`——不挂 docker.sock、不解析宿主 veth；agent → server 走组件网段网关；
指标端口在组件 netns 内（宿主以组件 IP 访问）。目标容器被 `fault.sh` 重建后
netns 销毁、sidecar 随之退出，`watch-agents.sh`（可装 systemd）自动重挂。
Windows 软电话禁装 exe 的采集替代方案（网络侧采集/SPAN/pktmon 转 pcapng 回放）
见 [docs/06 §1](docs/06-siptrace-topology-rootcause-ai.md)。

完整步骤与实测结果见 [docs/05-siptrace-lab-deployment.md](docs/05-siptrace-lab-deployment.md)。

## 数据与保留

SQLite（WAL）表：`calls`、`signaling_msgs`、`media_legs`、`rtp_streams`、`events`、
`diagnoses`；M3 新增 `agents`（采集点心跳）、`rtp_hop_streams`（按 hop 的流增量）、
`call_groups`（B2BUA 合组），并为消息/腿/流增加 `hop`、为 `calls` 增加 `group_id`。
迁移一律幂等。

- 通话数据默认保留 7 天（`retention_days`，维护协程每 24h 清理）。
- pcap 证据环默认 2GB（`ring_bytes`），本地滚动、不上传；历史证据已滚掉时降级为
  “统计数据 + 信令文本”。
- 结论与证据的幂等性分路径说明：**M3 server 收尾路径幂等**——规则结论先删同键
  再插，信令按部分唯一索引（`hop IS NOT NULL`）去重，重复收尾/agent 重试不会产生
  重复行；**M2 `replay` 路径部分幂等**——信令同样经该唯一索引（`hop=''` 也满足
  `hop IS NOT NULL`）与 `INSERT OR IGNORE` 去重，重复回放不新增；`media_legs`/
  `rtp_streams` 仍是追加写入，同一 pcap 重复回放会再次追加。需要干净结果时请
  换新库或先清理 `data/sip.db`。

## 开发与 CI

```bash
go build ./...
go test ./...
grep -rho --exclude='*_test.go' "R-[A-Z]*-[0-9]*" internal/rules/*.go | sort -u | wc -l   # 业务规则 21 条
```

- 依赖拉取：`GOPROXY=https://goproxy.cn,direct`。**非 live 构建**（replay/server/
  agent/standalone 的纯 Go 部分、离线回放、单元测试）只依赖纯 Go 模块、无需 CGO；
  **live 抓包需要 libpcap + CGO**（`internal/capture/capture_linux.go`，Linux 上用
  `CGO_ENABLED=1` 构建；Windows 只编译不执行 live 抓包，走 `replay_pcap` 回放）。
- 构建外部依赖：Go 模块镜像（goproxy.cn）与 npm 镜像（`web/.npmrc` 的
  npmmirror）均为第三方服务；镜像不可用/限流时构建会失败，CI 与离线部署需预置缓存
  或改用可达镜像。
- proto 生成物 `internal/ingestpb/*.pb.go` 已入库，日常构建不需要 protoc。重新生成
  需 `protoc 36.2` 与 `protoc-gen-go@v1.36.12`、`protoc-gen-go-grpc@v1.5.1`：
  `./scripts/gen-proto.sh`（Windows Git Bash 的 PATH 说明见脚本头注释）。
- CI（`.github/workflows/ci.yml`）三个作业：
  - `linux`：安装 libpcap-dev，`arduino/setup-protoc@v3` 固定 protoc 36.2，
    `gen-proto.sh` 后 `git status --porcelain -- internal/ingestpb` 必须为空（含未跟踪
    文件），`go build ./...`，`CGO_ENABLED=1 go test -race ./...`；
  - `windows`：`go build ./...` + `go test ./...`；
  - `web`：Node 24 `npm ci && npm run build`，`git status --porcelain -- web/dist`
    必须为空（产物与源码同步；`.gitattributes` 固定 web 源码与 dist 文本为 LF）。

## 里程碑

- M1（完成）：单机 standalone——抓包、SIP/SDP 解析、对话状态机、通话列表/详情、
  pcap 环、SQLite。
- M2（完成）：RTP/RTCP 统计、流表、媒体腿关联、17 条规则、诊断上屏、agent 级
  `/metrics`、live 抓包入口。
- M3（完成）：agent/server 分离、gRPC 批量上报、跨机关联（含 B2BUA A/B 腿）、
  按 hop 的出现/缺失定位（R-HOP-01/02，共 19 条规则）、详情页 hop 链、双平台 CI、
  部署样例。
- 实验室部署验证（完成）：Docker 单镜像 + 容器 veth 采集，F1–F7 实测；补充
  R-MEDIA-07（中途断媒体）、R-MEDIA-08（telephone-event 未协商）与 FreeSWITCH
  同向改写 B2BUA 合组，共 21 条规则。部署物见 `deploy/docker/`。
- M4-lite（完成）：组件 sidecar agent（与生产同构）、组件归属诊断（拓扑/组件段，
  ECharts 拓扑图与信令阶梯）、`has_problem` 含媒体规则命中且组内同步、确定性根因
  分析（因果链/故障段/下一步）、OpenAI 兼容 AI 深度诊断（覆盖度评估触发，本地
  mock 验证链路）、知识库 + 人工反馈闭环 + 自定义规则（`custom_rules` 运行时
  加载）。详见 [docs/06](docs/06-siptrace-topology-rootcause-ai.md)。
- M7（完成）：多项目/环境租户、管理台九标签、运行时参数热生效、版本化诊断
  Skill、公开页收敛。详见 [docs/07](docs/07-siptrace-multi-tenant-admin-skill.md)。
- M8（完成，2026-12-24 实验室 192.168.21.144 落地验收）：server HEP3 双采集
  入口（kamailio 信令 + rtpengine RTCP；双 chunk 布局兼容、JSON/RTCP 双路径
  解析、流表 last-writer-wins 防双计）、agent 原始包上送（双闸门限流 + 独立
  包通道）、服务端统一证据（分片落盘 + 管理台证据页 + 单通话 pcap 导出）；
  采集模型 6→4 sidecar。HEP 按项目区分走 `capture_ids` 静态映射（§1.2a）。
  遗留：rtpengine 中继展示行时序竞态（M8.1）。
  详见 [docs/08](docs/08-siptrace-m8-hep-evidence.md)。
- M9（完成，2026-12-25）：管理台运营优化——知识库/规则/Skill 全局两层
  （全局只读、诊断回落、项目同触发键规则遮蔽全局、发布/复制为项目自定义）、
  组件自动登记（未登记 IP 候选 → 管理台确认并入清单，采集点标注
  agent/HEP 来源）、信令拓扑重做（修复 echarts 6 `api.coord` 空白根因，
  sngrep 式时间流主视图，媒体带 A腿/B腿 分组标注）、通话列表去 AI 按钮
  （诊断统一收敛详情页）。
  详见 [docs/09](docs/09-siptrace-m9-admin-ops.md)。
- 后续：server 话务指标聚合与拓扑页、性能压测与样本库回归、真实 LLM 端点接入、
  M8.1 中继展示行时序修正与 F2–F7 信令场景补测。
