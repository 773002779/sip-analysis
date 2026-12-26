# 10 · M10：Token 用量与周期上限、诊断防重、Agent 心跳热切与自识别、自然语言规则

M10 围绕生产运营治理与易用性完成 5 项核心增强，并沉淀 Windows/浏览器无管理员权限终端的抓包上报架构方案。

## 1. 大模型 Token 用量展示与按天/按周/按月上限控制

### 1.1 Token 采集与流水记账
- `internal/ai/ai.go`：`Client.Complete` 返回 `CompleteResult{Content, Usage}`，同时兼容 OpenAI（`usage.{prompt_tokens, completion_tokens, total_tokens}`）与 Anthropic（`usage.{input_tokens, output_tokens}`）；即使输出在 `max_tokens` 处截断也如实保留并记录本次消耗。
- `internal/store/schema.go` & `ai_usage.go`：
  - `ai_jobs` 扩展单通话用量列（`prompt_tokens`, `completion_tokens`, `total_tokens`, `model`）；
  - 新建 `ai_token_usage` 流水表（按 `project, created_at` 索引），保证同一通话补充新现象多次重诊断每次调用都准确记账；
  - `SumProjectAIUsage(project, now)` 按本地时区精确汇总 **今日（00:00 起）**、**本周（周一 00:00 起）**、**本月（1 日 00:00 起）** 及历史累计用量；
  - 新增 Prometheus 指标 `siptrace_ai_tokens_total{project, type="prompt|completion"}`。

### 1.2 三周期上限与三道阻断闸门
- `internal/config/config.go` & `internal/settings/settings.go`：`AIConfig` / `AIOverride` / `AI` 新增 `token_limit_day`、`token_limit_week`、`token_limit_month`（`0` 表示不限，支持 `项目 → 全局 → YAML` 三层继承）。
- `internal/server/ai_queue.go` 在 **入队（`Enqueue`）、自动入队（`AutoEnqueue`）、调用大模型前（`doProcess`）** 三处强制校验，任一已设周期达到上限即返回 `ai.ErrTokenLimitExceeded`（Web 层映射 **HTTP 429**）并阻止继续调用大模型。
- 管理台「项目参数」展示今日/本周/本月用量看板与三项上限输入，支持一键「清零本项目用量」（`POST /api/admin/settings/ai-usage/reset`）；「概览」卡片与通话详情页「根因与诊断」同步展示用量与超限预警。
- 可用性测试（`POST /api/admin/settings/ai-test`）回显本次测试消耗的 `usage`，但不扣减项目诊断配额（避免额度耗尽后无法验证新模型/Key）。

## 2. 已诊断防重与诊断中状态同步

- **实时活跃态同步**：`UpsertAIJob` 入队同步写 `calls.ai_status='queued'`（保留既有 `ai_json`），`TakeAIJob` 认领同步写 `calls.ai_status='running'`；服务端重启时执行 `ResetStaleRunningAIJobs` 将异常中断的遗留任务收敛为 `error`，防止通话永久锁死。
- **后端强校验**：
  - 诊断中（`queued`/`running`）→ `POST /api/calls/{id}/analyze` 返回 **409**（`该通话正在 AI 诊断中，请等待当前结果完成`）；
  - 已成功诊断（`done`）且未提供新现象或与上次内容哈希一致 → 返回 **409**（`该通话已完成 AI 诊断，未提供新的故障现象或信息前不允许再次诊断`）；
  - 上次诊断失败（`error`）允许重试；已诊断通话输入非空且不同的新现象允许重新诊断。
- **前端交互**：`CallDetail.vue` 在 `queued`/`running` 期间每 2.5s 自动轮询直到出结果；`RootCausePanel.vue` 在诊断中禁用按钮、已诊断时折叠为「补充新信息重新诊断」并禁用空输入/重复现象提交。

## 3. Agent 启动即上报、控制台改归属热生效与本机组件自动识别

### 3.1 协议扩展（`api/ingest.proto`）
- 新增 `rpc Heartbeat(HeartbeatReq) returns (HeartbeatAck)`，并在 `Ack` 与 `HeartbeatAck` 中增加生效 `project`/`env` 字段。

### 3.2 启动即上报、周期心跳与租户热切换
- `internal/agent/agent.go`：agent 启动即发首次 `Heartbeat`（若服务端尚未就绪则按 1s/2s/4s 快速补报），此后每 `heartbeat_interval_sec`（默认 15s）周期上报；
- `internal/store/agents_m10.go` & `internal/web/admin_env.go`：超管可在「环境组件 → 采集点」（含「当前环境 / 全平台」切换视图）点击「改归属」（`PUT /api/admin/agents/{agent_id}/tenant`），写入 `agent_overrides` 并迁移 `agents` 行；服务端在下次 `HeartbeatAck` 或 `Send` `Ack` 中下发新 `(project, env)`，agent 无需改本地 YAML 或重启即并发安全热切换上报租户。

### 3.3 本机网卡与组件自动识别
- `internal/capture/capture_linux.go`：`iface: auto`（或缺省留空）自动选取默认路由或主业务网卡（容器 sidecar 自动选 `eth0`）；
- `internal/agent/discover.go`：扫描本机网卡 IP、Linux netns 监听端口（`/proc/net/{udp,tcp}`，容器 sidecar 同样可见业务容器 5060/5080/5061/22222 等端口）与常见 VoIP 进程名（`kamailio`/`opensips`/`freeswitch`/`asterisk`/`rtpengine`/`sipp`/`baresip`/`pjsua`）；
- 抓包分流新增 `sip_ports` 配置与 `looksLikeSIP` 载荷快速探测，自适应捕获非 5060 端口（如 5080）上的 SIP 流量；
- 识别到的未登记组件自动写入 `component_candidates`（带预填 `suggestedName`、`suggestedRole`、`ports`），管理台一键确认并入组件清单。

## 4. 诊断规则自然语言展示（去掉新增功能）

- `internal/rules/catalog.go` 为全部 **21 条内置诊断规则** 补齐结构化自然语言元数据（触发条件、影响说明、排查建议），并通过单测强制与 `registry` 1:1 对齐；
- `GET /api/admin/rules` 返回 `builtinRules`（21 条内置规则）与 `rules`（历史自定义规则，附中文自然语言翻译 `naturalText`）；
- 管理台「诊断规则」页移除「新增规则」及新建/编辑/复制/发布入口，以分类筛选 + 关键字搜索 + 自然语言卡片展示全部内置规则与历史自定义规则；「通话反馈」页同步移除「同时生成自定义规则」勾选框，反馈专注沉淀知识库。

## 5. 知识库 2 处细节修复

1. **B2BUA 组收尾指纹一致（`internal/server/finalize.go`）**：收尾期与详情/反馈页统一使用组级合并 `findings` 计算症状指纹，避免双腿通话漏命中知识库；
2. **全局条目命中计数（`internal/store/kb.go`）**：`BumpKBHits` 按 `KBByFingerprintEffective` 实际命中的条目 ID 累加 `hit_count`（全局条目内容保持只读，仅统计命中次数）。

## 6. 生产环境 Windows / 浏览器无管理员权限抓包上报架构方案

在无管理员权限且限制安装驱动（Npcap/WinPcap）的 Windows 终端及浏览器内置软电话场景，不能依赖终端底层抓包驱动，推荐采用**「网络/服务端侧全覆盖 + 终端应用层免安装上报」**双路组合：

1. **核心网元原生 HEP3（首选，零终端部署）**：Kamailio / OpenSIPS / FreeSWITCH / RTPengine / SBC 开启 HEP3 直报 siptrace `:9060`（媒体强制锚定经 RTPengine/SBC 转发，禁用 ICE 旁路 P2P）；
2. **核心交换机 SPAN 镜像 / TAP 分光 + Linux 独立探针机**：在汇聚/核心交换机将语音 VLAN 或 SBC/媒体网关端口流量镜像至一台 Linux 探针机运行 `siptrace agent`，单台探针覆盖全网终端，员工 PC 零安装、零管理员权限；
3. **浏览器 WebRTC 软电话端侧免安装上报（后续独立扩展）**：利用浏览器标准 `RTCPeerConnection.getStats()`（每 5s 及挂断时采集 `inbound-rtp`/`outbound-rtp` 收发包、丢包、抖动、RTT、`audioLevel`、ICE 候选）+ JS SIP 钩子明文信令，通过 HTTPS POST 上报至服务端轻量 Telemetry 接口，可精准补齐浏览器端最后一公里听感与麦克风/网络问题区分；
4. **自研 Windows 软电话 SDK 回调上报**：在 PJSIP / Electron / WebRTC 应用层挂载 SIP 收发回调与 RTCP SR/RR 回调，以普通用户权限直接上报，无需驱动。
