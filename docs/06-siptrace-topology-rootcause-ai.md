# M4：组件级拓扑、根因分析与 AI 诊断（含知识库闭环）

本文覆盖 M4-lite 的四块能力，以及它们组成的一条完整排障链路：

```
6 个组件 sidecar agent（生产同构）
        ↓ gRPC
组件归属诊断（hop/IP → 组件段）
        ↓
确定性根因（因果链/故障段/下一步动作）
        ↓                    ↘
规则已精准定位 → 完成        规则未覆盖 → AI 推测（OpenAI 兼容）
                               ↓
                    人工反馈「确认/修正根因」
                               ↓
                    知识库（kb_entries）──勾选──→ 自定义规则（custom_rules，
                    命中即展示已知根因          运行时加载，无需改代码重编译）
```

## 1. Sidecar agent 部署模型（与生产同构）

M3 实验室把 agent 放在宿主上抓 veth（依赖 docker.sock + 宿主 docker CLI + veth
动态解析）。M4 起改为**每组件一个 sidecar 容器**，与生产「每台组件机旁一个
agent」同构：

```yaml
# deploy/docker/docker-compose.lab.yml（节选）
agent-kamailio:
  image: siptrace:lab
  network_mode: "container:siplab-kamailio-1"   # 共享组件容器 netns
  command: ["agent", "-config", "/etc/siptrace/agents/kamailio.yaml"]  # iface: eth0
```

- **不再挂 docker.sock / 宿主 docker CLI / 不再解析 veth**：agent 直接在组件
  netns 内抓 `eth0`；
- `agent_id` = 组件名（kamailio/freeswitch/rtpengine/natsim/ua-a/ua-b），
  与 `topology.components[].name` 一致，这是组件归属的约定；
- agent → server 走组件所在网段的网关（宿主在 docker 桥上的地址，实验室
  sig-net `172.20.0.1:9090` / b-net `172.21.0.1:9090`）；
- 指标端口绑定在组件 netns 内，从宿主以组件 IP 访问
  （`http://172.20.0.10:9103/metrics`）；
- **生命周期**：fault 脚本重建组件容器后旧 netns 销毁、sidecar 随之退出，
  `deploy/docker/watch-agents.sh`（建议装成
  `deploy/systemd/siptrace-agent-sidecars.service`）每 5s 对账自动重挂；
- 6 份 agent 配置在 `deploy/docker/config/agents/*.yaml`；
  `deploy/docker/install-lab.sh` 做组件容器 preflight + 逐个校验。
- 生产映射：每台 kamailio/FS/媒体机跑 `deploy/systemd/siptrace-agent.service`，
  `agent_id` 用组件名即可，实验室的 sidecar 只是同一模型的容器化模拟。

**Windows 终端抓不了包怎么办（常见约束：禁装 exe）**，按优先级：

1. **网络侧采集（架构兜底，零终端侵入）**——软电话流量必经 SIP 代理；媒体走
   rtpengine 中继时也必经它。agent 部署在 kamailio/FS/rtpengine 侧（本模型的
   sidecar/每机 agent），信令与媒体都能看到，Windows 上一行代码不用装。仅
   P2P 直连媒体（不走中继）例外，用 2。
2. **交换机端口镜像（SPAN）**——把 Windows 机器端口镜像到旁路抓包机，适合
   「终端完全不可碰」的环境。
3. **pktmon（Windows 10 1809+ 自带，零安装）**——需管理员 PowerShell，
   `pktmon filter add -p 5060; pktmon start --capture -f sip.etl; pktmon stop;
   pktmon etl2pcapng sip.etl -o sip.pcapng`，产出的 pcapng 走已有的
   `siptrace replay -pcap sip.pcapng` 整条分析链路。限制：仍需管理员权限
   （只是不需要「安装」）。
4. Npcap 静默分发（IT 允许软件分发时）+ siptrace agent 绿色单文件直接跑。

## 2. 组件归属与「问题」语义

- `server.yaml` 的 `topology.components`（name/role/ips）把观测归到组件；
  role 影响：`sip-proxy` 不参与「有信令就该有媒体」的 R-HOP-02 比较与
  R-NAT-01 中继白名单（`media-relay`/`b2bua` 的 IP 不报 NAT 不一致）。
  未登记 IP 以 IP 本身作为节点（role=unknown），图不丢流量。
- 规则结论带 `hop / src / dst / segment / problem`；`calls.has_problem =
  原 SIP 状态机判定 || 任一 Problem 结论`，且 B2BUA 组内两腿同步
  （`UpdateGroupProblem`）——RTP 异常的通话不会再「漏标」。同步为问题时
  对端腿原本「未发现故障」的根因补写为组级说明，列表不再出现「标红但
  描述未发现故障」的自相矛盾；状态机判定异常而规则无问题结论时（如
  3xx），摘要带失败响应码而不是「未发现故障」。
- 非问题类规则修正：R-SIG-03 重传键包含报文全文（代理转发的 Via/Route 改写
  不再误判重传）；R-NAT-01 对中继 IP 白名单；R-HOP-02 只比较媒体型 hop。

## 3. 确定性根因分析（`internal/analysis`）

规则产出「看到了什么」，分析层产出「最可能是什么、在哪一段、下一步查什么」：

- `Hypothesis{Title, Cause, Component, Segment, Confidence, RuleIDs, Chain, Evidence, NextSteps}`
  ——每条 Problem 结论映射一条根因假设。
- **保守口径**：文案只陈述观测确证的内容（症状、故障段、断点位置）；
  证据不足的原因（拒绝码背后的策略、丢包的瓶颈）不下断言，明示「结合
  组件日志确认或交给 AI 深度诊断」——不做针对特定实验故障的猜测。
- `calls.root_cause`（列表列）/`root_cause_json`（详情 API `analysis` 字段）；
  组内多腿合并取最严重一条为主结论。
- **采集覆盖面**（`topology.BuildCoverage`）：无法采集全链路时显式声明
  「采集覆盖 X/N（已采集：…）；未采集：…」——详情 API `coverage` 字段 +
  详情页提示条；无问题结论时根因摘要改述为「已采集段未发现故障；未采集段
  不在判定范围」。跨 hop 比较只在已部署采集点之间进行，未部署的组件天然
  不参与，不会因覆盖不全产生假阳性。

## 4. Web：拓扑图 / 信令时序表 / 根因面板（ECharts）

> **M9 变更（2026-12-25）**：组件弧线拓扑图（CallTopology/topoModel.js）已
> 移除，详情页主视图改为 **sngrep 风格「信令拓扑（时间流）」**
> （LadderChart/ladderModel.js）：组件泳道列 + 消息自上而下按时间排布 +
> Δt 标注 + 媒体点线带（B2BUA 组带 [A腿]/[B腿] 徽标并按腿着色）。并修复了
> 梯形图空白：echarts 6 custom series 在 `coordinateSystem:'none'` 下
> `api.coord` 不是函数，renderItem 已改像素直绘。组件自动登记（候选 IP →
> 确认并入清单）见 docs/09 §3。下文「拓扑分图」为 M4–M8 历史记录。

- **拓扑分图**（`CallTopology.vue` + `topoModel.js`，M9 起移除）：详情页把组件拓扑拆成
  「信令拓扑」「媒体路径」两张可折叠卡片，上下排列、共用同一份
  `topology/streams` 数据与同一套节点布局——组件为圆角框（名称+IP），按
  拓扑顺序横排且**一高一低交错**，链路较长（7–8 个节点，含未登记 IP 的
  网关节点）时节点框自动收窄，宽度随容器自适应，所以两张图的节点位置完全
  对齐。信令图只画组件对之间的信令弧（向下方拱，悬停看条数与方法聚合，
  异常段红线加「⚠ 信令 N 条」）；媒体图只画有向 RTP 箭头线（向上一侧分档
  抬起，标注 `端口→端口 · 包数 · 丢包`，A/B 腿天然分开，异常段红线）。问题
  组件红框加 ⚠；两张图的画布高度均为 300px。连线合并/去重与布局是纯函数
  （`web/src/topoModel.js`），由 `cd web && npm test`（Node 内置测试）覆盖，
  CI 的 web 作业同步执行。各卡片的**标题栏可点击展开/收起**（收起即销毁
  图表，展开重建），无对应连线时显示空态。
- **信令时序表**：表格形式（采集点/**源 → 目的（IP:端口）**/方向/
  Method/Status/相对时间），目的端由 agent 抓包时上报（proto 字段
  `dst_ip/dst_port`，`signaling_msgs.dst_ip/dst_port`，旧数据两列为空显示 —）；
  **点击行弹框**展示该报文原文，弹框内提供「复制报文」（clipboard API，
  http 非安全上下文退回 `execCommand`），Esc / 点遮罩 / 关闭按钮退出。
- **列表筛选**：时间区间（datetime-local）、是否异常（三态）、Call-ID/
  主叫/被叫模糊匹配（`GET /api/calls` 参数化查询）。
- **根因面板**（`RootCausePanel.vue`）：规则分析 + AI 结论 + 知识库命中 +
  人工反馈表单（见 §6）；规则未定位根因时明示「交给 AI 或人工确认」。
- API：`GET /api/calls/{id}` 新增 `analysis/topology/sequence/knowledge/ai/aiEnabled/coverage`
  （`findings` 行新增 `Segment/Hop/Cause/Problem/Source`，`call` 新增
  `RootCause/AIStatus`）；`GET /api/calls` 支持 `problem/call_id/from/to/
  since/until` 筛选；新增 `POST /api/calls/{id}/analyze`（手动 AI，202/409）、
  `POST /api/calls/{id}/feedback`（人工反馈，见 §6）、`GET /api/kb`。

## 5. AI 根因分析（OpenAI 兼容，`internal/ai` + `internal/server/ai_queue.go`）

```yaml
ai:
  enabled: true
  base_url: http://172.20.0.1:18081/v1   # 实验室本地 mock；生产填真实端点
  model: mock-rootcause
  api_key_env: SIPTRACE_AI_API_KEY        # 密钥只从环境变量读，绝不写配置文件
  timeout_ms: 20000
  max_tokens: 1200
  temperature: 0
  trigger: uncovered                      # uncovered | manual | always
```

- **触发是覆盖度评估**（用户语义：规则能准确定位就不打扰 AI，优先准确率
  而不是诊断率）：
  - `covered` = 存在**定位型**问题结论（R-HOP-01/02、R-MEDIA-03——跨采集点
    不对称观测本身即故障点定位）且置信度 ≥0.7，或人工确认的自定义规则命中，
    **或** 知识库命中已知根因；
  - 症状型规则（拒绝码 R-SIG-02、丢包率 R-MEDIA-01、中途中断 R-MEDIA-07
    等）只陈述「看到了什么」，不构成根因定位——这类问题通话交给 AI 推测；
  - `uncovered`：未覆盖的问题通话自动入队；`manual`：只接受详情页按钮；
    `always`：问题通话一律入队（结论与规则并列展示）。
- Prompt 只含结构化元数据（组件清单/结论/腿/流统计/信令时间线前 80 条），
  不携带 SIP 原文与媒体载荷；输出严格 JSON（`root_cause/segment/component/
  confidence/problem/chain/evidence/next_steps`），校验失败计错误。
- 异步 `ai_jobs`（按 call_id 去重 + 内容哈希，重跑幂等）；结论落
  `diagnoses(source=ai, rule_id=AI-01)` + `calls.ai_status/ai_json`；AI 判定
  为故障时同步 `has_problem`（含组内同步）；指标 `siptrace_ai_requests_total{status}`。
- 实验室验证用 `siptrace mockai -addr :18081`（compose 的 `siptrace-mockai`
  服务）——固定返回一条合法 JSON，只验证链路，不代表真实模型能力；生产改
  `base_url/model` 并 export `SIPTRACE_AI_API_KEY` 即启用。
- **症状驱动再诊断**：列表页任一通话（正常/异常皆可）可展开「AI 诊断」
  输入用户报告的故障现象 → `POST /api/calls/{id}/analyze {"symptom": ...}`；
  现象随任务入库（`ai_jobs.symptom`）并入 prompt（与历史信令/媒体/规则观测
  互相对照再推理），参与内容哈希——同一通话补充/更换现象会重新入队。详情页
  根因面板的 AI 按钮同样可附带现象。现象只作为额外线索，不改变输出 schema。

## 6. 知识库闭环 + 自定义规则（`kb_entries` / `custom_rules`）

- **反馈**：详情页根因面板提交「最终确认的根因」（可带责任组件/备注）→
  `POST /api/calls/{id}/feedback` → 以该通话症状指纹（问题结论的
  `ruleID@segment` 升序拼接）写入 `kb_entries`。
- **命中**：新通话收尾时同指纹查询 `kb_entries`——命中即展示已知根因
  （详情 `knowledge` 字段），**并计为已覆盖（不再送 AI）**，同时累加
  `hit_count`；页面浏览不计数。
- **写入规则**：反馈勾选「同步生成自定义规则」→ 生成一条 `custom_rules`
  （条件：全部问题结论的规则 ID + 组件段，产出结论带人工确认根因）。收尾
  引擎每次加载启用中的自定义规则与内置规则并行评估，**无需改代码重新编译**；
  规则 ID 自增（C-0001 起）。这是 Go 编译型内置规则之外的「数据规则」通道，
  语义等同于知识反馈写回的 YAML 规则。

## 7. 验证口径（实验室）

1. 基线通话：拓扑链 `ua-a→kamailio→freeswitch→…→ua-b`、RTP 双向虚线边、
   阶梯列齐全、正常通话无问题标记。
2. F1–F7 复跑：结论带组件段（如 `R-HOP-02 natsim→ua-b`）、问题标记与根因
   面板、`has_problem` 组内同步。
3. AI：未覆盖通话自动入队 + 手动按钮；`ai_jobs/diagnoses(source=ai)/
   ai_status` 与面板展示；禁用 409。
4. 反馈闭环：提交根因 → `kb_entries`；再造同类故障通话 → 详情页命中已知
   根因、不再送 AI；勾选写规则 → `custom_rules` 生效（同症状通话直接产出
   「人工确认根因」结论）。
5. 生命周期：fault.sh 重建组件容器 → supervisor 自动重挂 sidecar。

## 8. 实测结果（2026-12-16，192.168.21.142 实验室）

部署：6 sidecar + server + mockai 一次启动成功；指标 6/6 可达
（组件 IP × 910x）。watch-agents 在 fault 重建后自动重挂全部 agent。

| 场景 | 结论 | 问题标记 | 组件段/根因 |
|---|---|---|---|
| 基线 normal | 无（仅提示级 R-INT-02/R-SIG-04） | False | 「未发现故障」 |
| F1 单通 | R-MEDIA-03（严重） | True（组内两腿同步） | `rtpengine→ua-b`，hop=natsim |
| F2 ACK 丢失 | R-HOP-01 + R-SIG-03（重传 11 次） | True | 「ACK 在 kamailio,ua-a 观测到、freeswitch 未观测到」 |
| F3 488 | R-SIG-02 | True | 呼叫被 488 拒绝（编码协商失败，FS 段） |
| F4 DTMF | R-MEDIA-08 | True | `hop=kamailio seg=kamailio`——改写点即故障点；FS 侧 `LAB_DTMF_DIGITS=` 为空佐证 |
| F5 503 | R-SIG-02（第三路 9196） | True | 呼叫被 503 拒绝（并发上限，FS） |
| F6 NAT 老化 | R-MEDIA-07 | True（组内两腿同步） | rtpengine→ua-b 入向停止 |
| F7 注册掉线 | R-SIG-02 | True | 呼叫被 404 拒绝（注册缺失） |

闭环实测（F1 样本）：

- AI 手动触发：`POST analyze` → `ai_jobs` queued → mock 端点 → `ai_status=done`、
  `diagnoses(source=ai, AI-01)`、面板展示 chain/evidence/next_steps；
- 反馈：`POST feedback`（rootCause=natsim iptables 丢 RTP、writeRule=true）→
  `kb_entries #1`（指纹 `R-MEDIA-03@rtpengine→ua-b`）+ `custom_rules C-0001`；
- 同类故障复跑：详情页「知识库命中（1 条同类案例）」直接展示人工根因；
  `C-0001（重要）人工确认根因（案例 #1）` 落库且带人工根因文本；
  AI 未被触发（`ai_status` 空——规则精准命中 + 知识库命中即覆盖）。

截图：`docs/lab-results/m4/`（列表页含根因列；详情页含拓扑图/阶梯/根因面板/
知识库命中/反馈表单）。

过程中修掉的三个多采集点才暴露的问题：

1. **R-HOP-02 端点触碰门控**：B2BUA/中继拓扑各 hop 看到的是不同段媒体
   （FS↔rtpengine 内部段 vs 终端接入段），不看端点会把别段流当对端缺媒体
   （基线通话复现）；
2. **R-MEDIA-08 按 hop 配对**：同一 answer 有改写前/后两份副本，跨 hop 的
   副本不能证明协商成功（F4 复现：kamailio 剥离点即定位点）；
3. **R-MEDIA-07 陈旧流守卫**：组件重启后端口复用，hop 流表旧流关联进新
   通话（基线复现：通话结束前 1583s 停止的“幽灵流”）。
   另修 `feedbackTarget`/`Fingerprint` 排除 AI 与自定义规则派生结论，
   否则指纹漂移导致知识库匹配错位。

## 9. M5 复测结果（2026-12-16，同实验室）

M5（采集覆盖面/列表筛选/拓扑重设计/时序表报文/症状驱动再诊断/保守根因
口径）在同一实验室全量复测：

- F1–F7 全部落地：症状型结论（488/503/404/DTMF/媒体中途中断）自动送 AI
  （`ai_status=done`）；定位型结论（媒体单向/信令段丢失）不送（覆盖即完成）；
- **根因一致性 0 矛盾**：15 条通话中「标红但根因=未发现故障」为 0——
  B2BUA 对端腿补组级说明、状态机异常带响应码、AI 判定故障后补写根因
  （`（AI 推测）` 后缀，规则真实根因不覆盖）三条路径都验证；
- 症状驱动再诊断：正常通话 UI 输入现象 → `ai_jobs.symptom` 落库 → prompt
  含现象段 → mockai 处理 → `ai_status=done`；换现象重跑（内容哈希变化）
  计数器递增、可反复再诊断；
- 筛选 API/UI：时间区间、异常三态、Call-ID/主叫/被叫模糊全部命中/排除
  用例通过；
- 拓扑图：画布渲染（含红色异常高亮），时序表点击行展开报文原文。
  截图：`docs/lab-results/m5/`（列表筛选页、F1 详情页含拓扑/时序表/报文）。

## 10. M6 打磨（2026-12-16，同实验室）

针对「完整链路看不清 / 时序表缺目的端 / 报文挤在表格下方」的体验问题：

- **拓扑交错布局**：节点按拓扑顺序横排，奇数位下沉 150px（一高一低），
  媒体弧向上一侧分档抬起（弧顶 24/54/80px）、信令弧向下一侧压（弧顶 76px），
  相邻节点的直连段有斜率，平行边与端口标签不再叠在一条水平线上；节点多
  （7–8 个，含未登记 IP 的网关节点）时节点框收窄到 104px，画布宽度随容器
  均分、窗口缩放自动重排。
- **标题折叠**：组件拓扑卡片标题栏整条可点击，右侧提示「收起 ▾ / 展开 ▸」；
  收起销毁 ECharts 实例、展开重建（不占位、不空转）。
- **时序表目的端**：agent 抓包时一并上报 `dst_ip/dst_port`（proto 字段
  8/9），`signaling_msgs` 加两列（`migrateM6`，旧行显示 —），时间线每行
  显示「源地址 → 目的地址:端口」。
- **报文弹框 + 复制**：点击时序表行弹出居中面板（#/采集点/方法/源→目的/
  绝对与相对时间 + 原文），按钮复制原文；失败时提示手动选中。
  截图：`docs/lab-results/m6/`（F1 详情页拓扑、报文弹框）。

## 11. M7.5 拓扑分图（2026-12-19）

针对「信令与媒体混在一张图里不好看」的问题，把组件拓扑图拆成两张：

- **信令拓扑 / 媒体路径**两张卡片：标题栏点击收起/展开（收起销毁 ECharts
  实例）；两张图共用节点布局（拓扑顺序、奇偶交错、节点多时收窄、宽度
  自适应），节点位置上下对齐，方便对照「哪条信令段对应哪段媒体」。
- **各画一侧**：信令弧向下方拱（仅异常段带「⚠ 信令 N 条」标签，悬停看
  条数与方法聚合）；媒体线向上一侧分档抬起（端口→端口 · 包数 · 丢包）。
  画布高度从 430px 降到 300px，不再为另一类连线留空。
- **纯模型可测**：连线合并/去重与布局计算抽到 `web/src/topoModel.js`
  （`deriveTopo` / `layoutTopo`），`cd web && npm test` 跑 Node 内置测试，
  CI 的 web 作业同步执行。
- **空态**：无信令边显示「无信令拓扑观测」，无媒体线显示「无媒体路径观测」。
- 实验室复验与截图：M7.6 补充。
