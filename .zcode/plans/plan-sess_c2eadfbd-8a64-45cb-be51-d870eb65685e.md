## Context

当前部署与诊断链路的 6 个问题，根因已定位：

1. **agent 不在组件里**：`deploy/docker/docker-compose.lab.yml` 让 agent 用 host 网络抓宿主 veth，靠 docker.sock + 宿主 docker CLI 找网卡；生产是「每台 kamailio/FS/媒体机旁一个 agent」。
2. **RTP 异常不标记问题**：`calls.has_problem` 只来自 SIP 状态机（`internal/dialog/dialog.go:73-79`，>=300 且非 401/407/487），规则结论完全不参与；`internal/server/finalize.go:515` 原样写入。
3. **无组件归属**：`rules.Finding` 只有 RuleID/Category/Severity/Confidence/Text/Evidence；`rtp.StreamStats`、`media.LegRow` 没有 hop，收尾时还把各 hop 压平（`finalize.go:349-352`），规则看不到「哪个组件到哪个组件」。
4. **无拓扑/时序图**：前端只有表格（`web/src/views/CallDetail.vue`），无路由、无图表库；消息只有 `Hop`/`SrcIP`，API 不返回组件或边。
5. **只有现象没有根因**：规则输出的是「丢包/单向/488」等现象，没有因果链、故障域、下一步动作。
6. **无 AI**：代码里没有任何 LLM 客户端/配置/异步任务表；只有 `diagnoses.source` 预留。

目标：在不破坏现有实验室的前提下，做成 M4-lite——**组件级 sidecar agent + 组件归属诊断 + 确定性根因分析 + ECharts 拓扑/信令阶梯 + 可选 OpenAI 兼容 AI 深度诊断**。

## 1. Agent 改为每组件 sidecar（回答 #1）

- 重写 `deploy/docker/docker-compose.lab.yml`：`server` 保持 host 网络；新增 6 个 agent 容器（ua-a/ua-b/kamailio/freeswitch/rtpengine/natsim），每个 `network_mode: "container:siplab-<组件>-1"`，抓共享 netns 的 `eth0`。不再挂 `/var/run/docker.sock`、不再挂宿主 docker CLI、不再解析 veth。
- 新增 `deploy/docker/config/agents/*.yaml`（6 份）：`agent_id` = 组件名（kamailio/freeswitch/rtpengine/natsim/ua-a/ua-b），`iface: eth0`，`metrics_addr: 0.0.0.0:910X`，ring 目录按 agent 分开。指标端口在组件 netns 内，宿主可用 `172.20.0.x:910X` / `172.21.0.3:9102` 访问。
- 新增 `deploy/docker/watch-agents.sh` + `deploy/systemd/siptrace-agent-sidecars.service`：每 5s 检查 agent 容器的 netns 是否还是当前组件容器（fault.sh 会 recreate kamailio/FS），不一致就 `docker compose up -d --force-recreate`。只做生命周期，不参与抓包。
- `install-lab.sh`：校验 siplab 容器存在 → 构建镜像 → 启动 → 逐个校验 agent 日志 `iface=eth0` 与指标可达。
- 生产映射写文档：每台组件机跑 systemd `siptrace-agent.service`（`deploy/systemd/` 已存在），`agent_id` 用组件名；实验室的 sidecar 只是同一模型的容器化模拟。旧的 `agent-entrypoint.sh`（veth 模式）标记 legacy 保留。

## 2. 组件模型与拓扑数据（回答 #3/#4 的基础）

- `internal/config`：新增
  ```yaml
  topology:
    components:
      - {name: ua-a, role: endpoint, ips: ["172.20.0.101"]}
      - {name: kamailio, role: sip-proxy, ips: ["172.20.0.10"]}
      - {name: freeswitch, role: b2bua, ips: ["172.20.0.20"]}
      - {name: rtpengine, role: media-relay, ips: ["172.20.0.30"]}
      - {name: natsim, role: nat, ips: ["172.20.0.50"]}
      - {name: ua-b, role: endpoint, ips: ["172.21.0.3"]}
  ```
  校验：name 唯一、IP 合法、role 枚举；`standaloneServerConfig` 同步。未标注 IP 自动落成 `role=unknown` 的节点，保证图不丢数据。
- 新增 `internal/topology`：`Inventory`（IP/hop → 组件）、`Build(call, msgs, legs, streams, findings)` 产出：
  - 节点：涉及的组件 + 观测 IP；
  - 信令边：对每条消息，`src=IP→组件`、`dst=观测 hop`，`src!=hop` 时记一条边（发送方自己的捕获点会跳过，下一跳的捕获点补上），带次数、方法集合、首末时间；
  - 媒体边：由流的 `src_ip→dst_ip` 直接映射，聚合双向包数/丢包/抖动，异常边标红；
  - `order`：从 UA 出发按信令边 BFS，保证从左到右的链路顺序。
- 新增 `internal/topology/ladder.go`：按「`srcComp != hop` 的观测」生成信令阶梯事件（发送方→接收方、方法/状态、相对时间），天然去重，不需要跨 hop 匹配原文。

## 3. 诊断结论带组件与「问题」语义（回答 #2/#3）

- `rules.Finding` 增加 `Hop`、`SrcIP`、`DstIP`、`Problem bool`；`media.LegRow`/`rtp.StreamStats` 增加 `Hop`，在 `buildViews` 填 hop（`finalize.go`）。
- 规则赋值：R-MEDIA-01..05/07/08、R-SIG-01/02/05、R-INT-01/03、R-HOP-01/02 标 `Problem=true`；R-SIG-03/04、R-INT-02、R-MEDIA-06、R-NAT-03 只是提示。R-MEDIA-08（DTMF 协商失败）虽为「提示」但 `Problem=true`（RTP 业务异常）。
- `calls.has_problem = 原 SIP 判定 || 任一 Problem finding`；同一 GroupID 收尾完后用 `store.UpdateGroupProblem` 把问题标记同步到 A/B 两条腿，列表/过滤不再漏标。
- 新增 schema（幂等 ALTER，兼容旧库）：`diagnoses` 加 `hop/src_component/dst_component/segment/is_problem/cause`；`calls` 加 `root_cause/root_cause_json/ai_status/ai_json`；新增 `ai_jobs(call_id, status, attempts, hash, error, created_at, updated_at)`。
- 收尾时把每条 finding 的 `hop`、`src/dst` 映射成组件名并写 `segment`（如 `natsim→ua-b`）、`cause`；`rules.Summarize` 增加「问题 N 条」口径。

## 4. 确定性根因分析（回答 #5）

新增 `internal/analysis`，输入 call + findings（含 hop/segment）+ topology，输出：

```go
type Hypothesis struct {
    Title, Cause, Component, Segment string
    Confidence float64
    RuleIDs []string
    Chain []string          // 症状 → 机理 → 影响
    Evidence []rules.Evidence
    NextSteps []string      // 具体排查命令/检查项
}
type Result struct { Summary string; Primary *Hypothesis; All []Hypothesis }
```

规则 → 根因映射（每条都有单测）：
- `R-HOP-02`：`X→Y 有流但 Y 没有` → 「X→Y 链路上媒体被丢弃/阻断」，定位到链路；
- `R-MEDIA-03`：单向后按方向给出「rtpengine→ua-b 入向未到达」；
- `R-MEDIA-07`：叫「UDP NAT/防火墙会话老化，媒体在通话中途中断」；
- `R-MEDIA-08`：被叫侧 answer 缺 telephone-event → DTMF 不可达；
- `R-SIG-02`：404=注册缺失/被叫不可达，488=编码协商失败，503=FS 并发上限；
- `R-SIG-01/05`：无响应/超时 → 下一跳未回；
- `R-HOP-01` + `R-SIG-03`：ACK 缺失导致 200 OK 重传/拆链；
- `R-MEDIA-01/02`：丢包/抖动网络段；
- `R-NAT-01`：若 SDP 地址属于 `media-relay` 角色则降级为「中继正常形态」，不再当故障（修掉已知噪声）。

根因写入 `calls.root_cause_json`（列表显示 `root_cause` 摘要），详情 API 直接返回结构化结论。`R-HOP-02` 的「信号点无媒体」误报同时用组件角色（relay/endpoint）门控。

## 5. Web：拓扑图、信令阶梯、RTP 路径、根因面板（回答 #3/#4/#5）

- 引入 `echarts`（`web/package.json`），重建并提交 `web/dist`（CI 有 dist 一致性校验）。
- 新增 `web/src/components/CallTopology.vue`：ECharts `graph`，固定坐标（按 `topology.order` 横排），信令实线/媒体虚线，边标签「N 包 / 丢包率」，问题边红色、问题节点高亮；点击节点/边滚动到对应诊断。
- 新增 `web/src/components/SignalLadder.vue`：ECharts `custom` series，X 轴为组件列、Y 轴为相对时间（向下），箭头标注 `INVITE/200 OK/...`；保留现有表格作为「原始事件」。
- `CallDetail.vue`：新增「根因分析」面板（结论、组件段、因果链、建议动作、置信度、来源 rule/ai），诊断表加「组件段 / 问题 / 来源」列，RTP 表加「源组件 / 目的组件」，媒体腿表加组件段；顶部显示 `diag_summary` + `root_cause`。
- `CallList.vue`：加「根因」列与问题标记（组内同步后两腿都标）；保留现有风格（`h3` + 表格）。
- API：`GET /api/calls/{id}` 增加 `diag_summary/analysis/topology/sequence/ai`；新增 `POST /api/calls/{id}/analyze`（手动 AI 深度诊断，202/409）。

## 6. AI 根因分析（回答 #6）

- `internal/config` 新增：
  ```yaml
  ai:
    enabled: true
    base_url: http://127.0.0.1:18081/v1   # OpenAI 兼容
    model: mock-rootcause
    api_key_env: SIPTRACE_AI_API_KEY      # key 只从环境变量读
    timeout_ms: 20000
    max_tokens: 1200
    temperature: 0
    trigger: uncovered                   # uncovered | manual | always
  ```
- 新增 `internal/ai`：`Client`（`POST {base_url}/chat/completions`，JSON object 输出）、`PromptBuilder`（只发结构化元数据：组件、腿、流统计、根因候选、信令时间线，不发音频/pcap 载荷）、`Parse`（严格校验根因/组件段/置信度/证据/建议）、`Sanitize`（超时、单次重试、限并发）。
- 触发：收尾后若 `call.HasProblem && 没有 Problem finding`（规则覆盖不到）自动入队；详情页「AI 深度诊断」按钮手动入队。`ai.enabled=false` 时按钮隐藏、接口 409。
- 异步：`internal/server/ai_queue.go`，`ai_jobs` 去重（按 findings+媒体哈希），完成后写 `diagnoses(source=ai, rule_id=AI-01)`、`calls.ai_status/ai_json`；AI 判定为故障时同步 `is_problem/has_problem`；指标 `siptrace_ai_requests_total{status}`。
- 测试：`httptest` 假 OpenAI 服务返回固定 JSON；覆盖 prompt 内容、JSON 解析、超时/错误、触发条件、幂等、禁用路径。实验室用同一个 mock 服务做端到端演示（不会伪造真实模型结论，文档注明）。

## 7. 变更文件（主要）

- 部署：`deploy/docker/docker-compose.lab.yml`、`deploy/docker/config/agents/*.yaml`、`deploy/docker/watch-agents.sh`、`deploy/docker/install-lab.sh`、`deploy/systemd/siptrace-agent-sidecars.service`、`deploy/docker/Dockerfile`（无需改）、旧 entrypoint 标 legacy。
- 后端：`internal/config/config.go`、`internal/store/{schema.go,store.go}`、`internal/rules/{engine.go,media_rules.go,signal.go,hop.go,interrupt.go,nat.go}`、`internal/media/legs.go`、`internal/rtp/stream.go`、`internal/server/{finalize.go,runtime.go,runtime_test.go,finalize_test.go}`、新增 `internal/topology/`、`internal/analysis/`、`internal/ai/`、`internal/server/ai_queue.go`、`internal/web/{handlers.go,server.go}`、`internal/pipeline/pipeline.go`（问题标记/分析）。
- 前端：`web/package.json`、`web/src/components/{CallTopology.vue,SignalLadder.vue,RootCausePanel.vue}`、`web/src/views/{CallDetail.vue,CallList.vue}`、`web/src/api.js`、重建 `web/dist`。
- 文档：新增 `docs/06-siptrace-topology-rootcause-ai.md`；更新 `docs/05-siptrace-lab-deployment.md`（部署模型/端口/指标/sidecar 跟随）、`README.md`（配置、规则/问题语义、AI、拓扑、计数）。

## 8. 验证

1. `go build ./...`、`go test ./...`（新增 topology/analysis/ai/rules/finalize/store/config/web 单测，含旧库迁移测试）。
2. `cd web && npm ci && npm install echarts && npm run build`，检查 `web/dist` 入库、页面可渲染；`go test ./internal/web` 断言新 API 字段。
3. 实验室：重建镜像 → sidecar 部署 6 agent → 基线通话；校验拓扑链 `ua-a→kamailio→freeswitch→…→ua-b`、RTP 双向边、阶梯列齐全、正常通话无问题标记。
4. F1–F7 全量复跑，期望：F1 `R-HOP-02 natsim→ua-b` + `R-MEDIA-03`，问题标记与根因「natsim→ua-b 入向媒体被丢弃」；F2 ACK 缺失段 kamailio→FS；F3 488 定位 FS；F4 `R-MEDIA-08` 标问题；F5 503 定位 FS；F6 `R-HOP-02 natsim→ua-b` + `R-MEDIA-07`；F7 404 注册/被叫。每项截图留档。
5. AI：启动本地 mock OpenAI 服务 → 手动「深度诊断」与「规则未覆盖」自动触发各一次，验证 `ai_jobs`、`source=ai` 结论、UI 面板、禁用时 409/隐藏；全程不发送真实数据到外部。
6. 生命周期：`fault.sh` 重建 kamailio/FS 后 supervisor 自动重挂 agent；server 重启历史数据/结论保留。
7. 回归：`go vet`、`go test -race ./...`（Linux CI 口径），更新文档并提交（分支 `feature/m4-topology-ai`）。

## 风险与取舍

- **ECharts 依赖**：需要 npm 安装与 dist 重建；若 registry 不可达，临时退回手写 SVG（会先与你确认）。
- **sidecar netns**：组件容器被 recreate 后 docker 不会自动重挂，supervisor 兜底；已列为验收项。
- **AI 无真实端点**：本轮按你的选择只用 mock 验证，配置留好，换成真实 `base_url/model/key` 即可启用；不会把实验室数据发到外部。
- **指标可达性**：agent 指标在组件 netns 内，通过组件 IP 访问（文档写清），生产每机独立 IP 不受影响。
- **历史库**：schema 只做新增列/表，旧 M3 库可平滑迁移；旧数据没有组件归属时 UI 显示 IP/hop。