# 09 · M9：管理台运营优化——全局两层、组件自动登记、sngrep 时间流拓扑

M9 是验收后收集的 7 项体验/功能优化，围绕三条主线：

1. **全局两层配置**：知识库 / 自定义规则 / 诊断 Skill 分「全局默认（只读）」与
   「项目自定义」两层，诊断回落（项目 → 全局），项目同触发键规则遮蔽全局；
2. **组件自动登记**：上报数据里的未登记 IP 自动成为候选组件（含采集来源
   agent/HEP 标注），管理台确认后并入组件清单，拓扑不再出现无来由的 unknown；
3. **信令拓扑重做**：修复梯形图空白（echarts 6 `api.coord` 兼容问题），升级为
   sngrep 风格「时间流」主视图，媒体带按 B2BUA 腿（A腿/B腿）分组标注。

M9.1（验收追加）在 M9 基础上补三件事：**AI 接口双格式（OpenAI/Anthropic）**、
**AI 失败原因透传到详情页**、**信令/媒体分页签展示与压线修复**（见 §8）。
M9.2（验收二轮）修五件：**AI 输出截断报可读错**、**模型 Key 与模型一起配置
+ 一键可用性测试**、**媒体图补组件泳道**、**信令图卡片堆叠与未用组件**、
**通话列表去 AI 列**（见 §9）。
M9.3（拓扑专项）修四件：**B2BUA 组详情合并端到端信令/媒体**、**中继流两端
精确匹配与时间窗过滤**、**信令图排除纯媒体组件与同报文去重**、**分层双向
媒体拓扑图（FS bridge / rtpengine 媒体对 / NAT 映射 / 双向流量走向）**（见 §10）。

## 1. 管理台大模型 Key（无代码改动，配置解锁）

Key 录入功能 M7.2 已完整实现（管理台 → 项目参数 → 模型 Key）。它被禁用是因为
server.yaml 未配置 `admin.master_key`——**主密钥不是模型 Key 本身**，是用于加密
模型 Key 的 AES-256 密钥：

- 模型 Key 密文存 SQLite `settings` 表（`enc:v1:` 前缀，AES-256-GCM），
  响应只回「是否已录入 + 末 4 位掩码」，明文不进日志/审计/响应；
- 主密钥只放 server.yaml（64 位 hex 或 32 字节 base64），生成：
  `openssl rand -hex 32`；
- 配置后立即生效：`admin:` 段加 `master_key`，重启 server，管理台 Key 输入框
  解锁 → 录入 → 掩码回显 → 运行时下一个 AI 任务即用新 Key（无需重启）。

## 2. 知识库 / 规则 / Skill 全局两层

### 2.1 语义

| 层 | 作用域 | 读写 | 诊断时行为 |
|---|---|---|---|
| 全局默认 | `__global__`（KB/规则）/ `global`（Skill） | 只读（仅超管可见；写操作 400） | 项目未命中时回落 |
| 项目自定义 | 各项目 | 项目管理员管理自己的；超管任意 | 优先于全局 |

- **知识库**：指纹匹配 `项目 → __global__` 两级回落
  （`store.KBByFingerprintEffective`）；命中计数（BumpKBHits）只累计到项目层，
  全局条目只读。
- **自定义规则**：评估集 = 项目启用规则 + 全局启用规则中未被「同触发键」
  遮蔽者（触发键 = rule_ids 排序 + segment + sip_code，
  `rules.CustomRule.RuleIDsKey` / `store.ActiveCustomRulesEffective`）。
  项目同键规则**覆盖**（而非叠加）全局规则。
- **Skill**：`skill.Effective` 的 project → global 回落不变；全局改为只读
  （服务端四个写接口对 `scope=global` 一律 400；内容由 `skill.Bootstrap`
  随内置手册维护），项目覆盖整体替换全局（原语义）。

### 2.2 管理台

- 知识库 / 规则页作用域下拉增加「全局默认（只读）」；全局条目隐藏编辑/删除，
  提供：
  - **复制为项目自定义**：预填新建表单（落到当前选中的项目）；
  - **发布到项目**（仅超管）：`POST /api/admin/kb/{id}/publish`
    / `POST /api/admin/rules/{id}/publish`，一次复制到目标项目。KB 按指纹
    定位（目标已有同指纹条目则更新）；规则在目标项目重新取号（C-%04d），
    目标已有同触发键规则 → 409 显式冲突（规则影响诊断结论，不做静默覆盖）。
- Skill 页全局作用域隐藏编辑/保存/回滚/启停，显示只读提示。
- 项目名保留字：`__global__` 不能被项目占用（`config.ValidateProjectName`，
  项目创建/更新/参数接口统一拒绝）。

## 3. 组件自动登记与采集来源

### 3.1 采集来源标注（agents.source）

- `agents` 表新增 `source` 列（M9 迁移，幂等，旧行默认 'agent'）：
  - gRPC sidecar 上报（`UpsertAgent` / `TouchAgent`）→ `agent`；
  - HEP capture-id 直报（`UpsertAgentHEP` / `TouchAgentSrc(hep)`）→ `hep`；
- 已有行来源不降级：同一 agent_id 先后经两条路上报保留首次登记值；
  管理台可手工修正（后续可加接口，当前 DB 层 `SetAgentSource` 就绪）。
- 管理台「环境组件」页新增**采集点列表**：agent_id、主机、采集方式徽章
  （HEP 直报 / agent 抓包）、最近上报、在线状态（2 分钟口径同概览）。

### 3.2 未登记 IP 候选（component_candidates）

- 上报路径（`Runtime.registerCandidates`）把本批信令/流中**未命中组件清单**
  的 IP upsert 进 `component_candidates(project, env, ip)`：
  含首次/最近观测时间、观测采集点（agent_id）与采集来源；尽力而为，
  失败只记日志不影响落库；
- 已被管理员**忽略**的 IP 不再复活（`status='ignored'` 不被上报覆盖）；
- 管理台「环境组件」页新增候选表：
  - **确认**：填组件名 + 角色 → 并入该 (project, env) 的 `env_configs`
    组件清单（无覆盖时以全局清单为底复制一份）→ 删候选 → 失效清单缓存
    （`InventoryProvider.Invalidate`），后续拓扑/诊断立即识别；
  - **忽略**：标记后不再提醒。
- API：`GET /api/admin/envs/{p}/{e}/agents`、
  `GET /api/admin/envs/{p}/{e}/candidates`、
  `POST /api/admin/envs/{p}/{e}/candidates/confirm`、
  `POST /api/admin/envs/{p}/{e}/candidates/ignore`。

### 3.3 对拓扑 unknown 的改善

未登记 IP 在拓扑里仍以 IP 自成节点（role=unknown，图不丢流量），但现在会
**自动出现在候选列表**——确认一次即永久归属组件，unknown 从「无解」变成
「一次确认」。

## 4. 通话列表去 AI 按钮

列表页删除「AI 诊断」按钮与内联诊断表单（AI 状态列保留展示）；诊断入口统一
收敛到通话详情页「根因与诊断」面板（症状驱动再诊断语义不变）。

## 5. 信令拓扑：sngrep 时间流 + A/B 腿

### 5.1 空白根因与修复

`be337e9` 上线的梯形图从未在浏览器验证过。根因：**echarts 6 的 custom series
在 `coordinateSystem: 'none'` 下 `api.coord` 不是函数**——renderItem 第一行
`api.coord([x, y])` 即抛错，整图空白（本地可复现：SSR 渲染同配置抛
`TypeError: api.coord is not a function or its return value is not iterable`）。
修复：LadderChart.vue 的 renderItem 全部改为像素直绘（ladderModel 产出的即
画布坐标，本就无需坐标换算）。

### 5.2 sngrep 式时间流（详情页主视图）

- 详情页「信令拓扑（时间流）」成为唯一拓扑主视图：组件泳道列（首次出现定序）
  + 消息自上而下按时间排布 + Δt 标注 + 方法/状态 Homer 色卡 + 媒体点线带；
- 旧的两张组件弧线图（CallTopology/topoModel.js）整体移除。

### 5.3 A/B 腿标注

- B2BUA 组通话（`group.members` ≥ 2，按通话起始时间升序）时：
  第一条腿 = A 腿、第二条 = B 腿；媒体带前置 `[A腿]`/`[B腿]` 徽标并按腿
  着色（A 绿 `#0e9f6e`、B 紫 `#7c3aed`；丢包仍红优先）；
- 单通话 / 无法判定 CallID 归属时不标（行为与 M8 一致）；
- 判定依据：streams 行自带 `CallID`（组内成员的 CallID），前端
  `ladderModel.legOf(callID, members)` 纯函数可单测。

## 6. 配置与迁移汇总

| 项 | 内容 | 默认 |
|---|---|---|
| 迁移 | `agents.source` 加列；`component_candidates` 建表 | 幂等，旧行 source='agent' |
| server.yaml | `admin.master_key`（主密钥，解锁 AI Key 录入） | 空 = Key 功能禁用（原行为） |
| server.yaml / 运行时 | `ai.api_format`（openai \| anthropic） | openai |
| server.yaml / 运行时 | `ai.max_tokens` 默认 1200→2048（M9.2：防中文 JSON 截断） | 2048 |
| API | `POST /api/admin/settings/ai-test`（可用性测试，M9.2） | admin 会话内 |
| 保留名 | 项目名 `__global__` | 创建/更新拒绝 |
| API | KB/rules publish ×2；env agents/candidates ×4 | admin 会话内 |

## 7. 测试覆盖

- store：KB 全局回落（项目优先/独占/其它项目回落）、规则两层遮蔽
  （同键覆盖、独有并入、default 回落、触发键归一）、跨作用域查找
  （GetKBAny/FindCustomRuleByID 全局优先）、agents 来源登记/刷新不降级/
  手工修正、候选登记/幂等刷新/忽略不复活/确认删除/租户隔离；
- web：Skill 全局只读 400（四写接口）+ 项目作用域不受影响 + 审计不含内容；
- 前端：ladderModel 腿归属/腿徽标着色/无组不标（29 项 node 测试全绿）。

## 8. M9.1：AI 双格式、报错透传、信令/媒体分页签

### 8.1 AI 接口双格式（OpenAI / Anthropic）

大模型端点不再限于 OpenAI 兼容格式。项目参数（或全局默认）新增
**api_format** 字段（`AIOverride.APIFormat`，校验只允许 `openai|anthropic`）：

| 格式 | URL | 鉴权头 | system 注入 | 响应取值 |
|---|---|---|---|---|
| openai（默认） | `<base_url>/chat/completions` | `Authorization: Bearer <key>` | messages[0] system 轮 | `choices[0].message.content` |
| anthropic | `<base_url>/v1/messages`（base 已含 /v1 则拼 /messages） | `x-api-key: <key>` + `anthropic-version: 2023-06-01` | 独立 `system` 字段 | `content[].text`（首个 text block） |

- 客户端分支在 `internal/ai`（`Complete` → `completeOpenAI/completeAnthropic`）；
  重试语义两种格式一致（5xx/网络错误重试一次，4xx 不重试）；
- Anthropic 必填 `max_tokens`：配置为 0 时兜底 1024；
- base_url 写裸域名（如 `https://api.anthropic.com`）自动补 `/v1`；
- 实验室实测：openai 路径（mock 端点全链路落库）、anthropic 路径（/v1/messages
  协议调通，结论含 model 元数据）均验证。

### 8.2 AI 失败原因透传

此前 AI 任务失败时详情页只显示「AI 状态：error」，具体报错埋在服务端日志。
修复：`GET /api/calls/{id}` 的 `ai` 对象在 status=error 时带 `error` 字段
（取自 `ai_jobs.error`，`store.AIJobError`），前端 RootCausePanel 展示红色
「AI 诊断失败：<具体报错>」+ 配置检查提示。密钥不出现在任何报错文案里。
实测透传样例：`dial tcp: lookup api.scnet.cn on [::1]:53: connection refused`
（DNS 不可达）、`tls: failed to verify certificate: x509...`（缺 CA）。

**报错排查对照**（实验室验收收集）：

| 报错片段 | 根因 | 处置 |
|---|---|---|
| `x509: certificate signed by unknown authority` | 运行镜像无 CA 信任库 | M9.1 起 Dockerfile 自带 ca-certificates；私有 CA 另行导入 |
| `lookup <host> on [::1]:53: connection refused` | 容器无可用 DNS | 配置可解析的 base_url 或修容器 DNS |
| `no such host`（服务名） | server 为 host 网络，解析不了 compose 服务名 | base_url 用 `127.0.0.1:端口` |
| 401 + 端点错误体 | Key 未录入/失效 | 管理台录入 Key（§1） |
| `AI 输出在 max_tokens 处被截断` / `不完整的 JSON` | 输出上限太小，半截 JSON 解析失败（M9.2 前报 `unexpected EOF`） | 调大 `max_tokens`（默认已提至 2048）；客户端现在会主动识别截断并提示 |

### 8.3 信令/媒体分页签（压线修复 + 发起方→接收方）

- **媒体图独立**：`buildMediaLanes` 从梯形图拆出媒体——详情页拓扑卡片改为
  页签：`信令时间流`（纯信令，实线箭头+Δt）与 `媒体路径`（A腿/B腿 分组泳道，
  每流一条双向虚线箭头，标签=端口/包数/丢包/抖动）；「完整/紧凑」切换移除；
- **泳道排序**：列序按「发起方 → 接收方」——首条信令 SrcIP→DstIP 定方向，
  清单 order 与之相反时整体反转（未知 IP 仍按首现序追加尾部）；
- **压线修复**：行内标签（方法/状态、媒体统计、Δt）全部加白底圆角胶囊
  （先画线后画字 + backgroundColor/padding/border），列距 128→168px；
- 前端测试同步拆分：buildLadder 不再有 mediaBands，buildMediaLanes 覆盖
  去重/分组/着色（30 项 node 测试全绿）。

### 8.4 M8.1 遗留修正：中继视图缺失的真根因

M8.1 验收时 rtpengine 中继行不进 `rtp_streams`，当时结论是「RTCP 报告延迟的
时序竞态」。**真根因是 `appendRelayViews` 把中继视图 append 进局部切片后
`return nil`，调用方丢弃返回值**——修复为返回 `([]hopView, error)` 并在
`buildViews` 里接住（回归测试 `TestAppendRelayViewsReturnsViews` 钉住：
带 SDP 的 INVITE + relay agent 上报 HEP 流 → 返回 views 必含 relay hop）。
RTCP 延迟只影响「中继行出现的时刻」（BYE 后约 60–100s），不影响是否出现。

## 9. M9.2：验收二轮修复（AI 截断、可用性测试、拓扑堆叠）

### 9.1 AI「不是合法 JSON: unexpected EOF」的根因与修复

现象：配置真实大模型后诊断必报 `AI 输出不是合法 JSON: unexpected EOF`。
根因：**输出在 `max_tokens` 处被截断**——默认 1200 承载中文根因 JSON
（含 chain/evidence/next_steps，实测 800–1600 token）偏紧，端点返回
半截 JSON 且 finish_reason=length；此前服务端不看 finish_reason，把半截
JSON 交给 Parse 报出晦涩的 EOF。修复三层：

1. **客户端识别截断**：OpenAI `choices[0].finish_reason == "length"`、
   Anthropic `stop_reason == "max_tokens"` → 直接报「AI 输出在 max_tokens
   处被截断（输出未完整），请调大 max_tokens 后重试」（不再进 Parse）；
2. **Parse 兜底**：JSON 解析遇 unexpected EOF 时报错文案带上「多半在
   max_tokens 处被截断」（防端点不给 finish_reason）；
3. **默认值**：`ai.max_tokens` YAML 默认 1200 → 2048（deploy 配置同步）。

### 9.2 模型 Key 与模型一起配置 + 可用性测试

- 管理台「项目参数」的**模型 Key 输入行并入 AI 配置表单**（模型字段下方）：
  设置/清除 Key、已配置状态与掩码同屏可见；
- 新增**「测试可用性」按钮**（`POST /api/admin/settings/ai-test`）：
  用**表单当前值**（不必先保存；空字段沿用有效配置）+ 现填 Key（未录库
  也可测，Key 只经内存）向端点发一次最小补全（「请只回复 OK」）；
  成功显示 `模型 · 延迟 ms · 回复样例`，失败**透传具体报错**（与详情页
  同源）。测试限时 30s（有效配置可能到 300s，管理接口不等）；结果记审计
  `settings.ai_test`（只有 ok 布尔，无 Key 无地址）；
- 全局 scope 测试用 YAML 默认 + 全局覆盖合成（`settings.EffectiveAIGlobal`）。

### 9.3 拓扑二轮修复：卡片堆叠、未用组件、媒体图组件列

- **信令图首行穿进组件卡片**（M9.1 引入的堆叠）：信令行 y 从 10 起步，
  与列卡片（y 6..50）重叠——新增 `HEADER_H=60`，首行箭头从卡片之下起步；
- **未使用的组件不展示**：deriveColumns 只保留「清单 IP 出现在本通话任何
  消息/流的源或目的」的组件（`deriveColumns：未使用不展示` 测试钉住），
  空泳道与图宽膨胀消失；
- **媒体图有组件信息**：`buildMediaLanes` 返回与信令图同源的 `colInfo`，
  渲染层统一画列卡片+泳道垂线（此前媒体图只有流箭头，看不出端口归属
  哪个组件）；
- **媒体组间坐标堆叠修复**：此前每组 lane 都从 y=20 起步，A/B 两组在
  同一位置叠加——lane y 现从 HEADER_H 下起步并跨组累加；组标题改为按
  每组首 lane 的 `first` 标记画；单通话组标题固定「媒体流」。

### 9.4 通话列表去 AI 列

列表最后一列 `AI`（状态）移除（M9 已去掉按钮，状态列冗余）；AI 状态与
诊断入口统一在详情页「根因与诊断」面板（页脚提示同步改）。

## 10. M9.3：拓扑深度修复（B2BUA 合并视图、中继防污染、信令纯净列、分层双向媒体图）

以实验室 B2BUA 通话 `7098c4b4-7b20-1240-0496-0242ac140014`（B 腿）与
`e75ca8f53fa2d854`（A 腿）为例，定位并根治四类拓扑问题：

### 10.1 B2BUA 组详情返回端到端合并视图

- 此前 `GET /api/calls/{id}` 仅把 `LoadGroup` 用于 `topology`，返回给前端的
  `msgs`/`legs`/`streams` 仍是单腿数据——点开 B 腿时首条 INVITE 变成
  `freeswitch`，`ua-a` 全程没有请求；
- 修复：`store.LoadGroup` 将 `g.Calls`/`g.Members` 按 `StartedAt` 升序（A 腿
  在前、B 腿在后）、合并 `msgs` 按 `Ts` 稳定排序；`handleCallDetail` 返回
  全组合并后的 `msgs`/`legs`/`streams` 与 `hops`，无论点开哪条腿都呈现完整
  `ua-a → kamailio → freeswitch → kamailio → natsim → ua-b` 链路。

### 10.2 中继流精准匹配（防跨通话旧流污染）

- 此前 `appendRelayViews` 的 `touchesLegsRelaxed` 用单端 `||` 匹配端口差 ≤2 且
  未检查通话时间窗，rtpengine 复用端口（30000/30001 等）导致历史通话的数百万
  包旧流和其它通话的 `ua-a → rtpengine` 流混入本通话，连带污染 `topology.order`；
- 修复：双端齐全时要求流的两端端口同时满足差 ≤2，至少一端 IP 精确匹配，另一端
  允许 NAT/中继/B2BUA 组件 IP（精准保留 `natsim` 伪装 RTCP 流）；同时强制要求流
  时间窗 `[FirstTs, LastTs]` 与通话活跃窗重叠。

### 10.3 信令时间流排除纯媒体组件 + 多采集点去重

- 信令图 `buildLadder` 不再将 `streams` 传入 `deriveColumns`，仅依据实际信令
  消息（含 L3 透明抓包的 NAT `m.Hop`）按首次出现序出列——纯媒体中继 `rtpengine`
  彻底不显示在信令图，发起方永远在最左；
- 同一 SIP 报文被多个采集点（sidecar + HEP）重复捕获时，按 `(CallID, SrcIP, DstIP,
  方向, 标签, CSeq, Via branch, tags)` 合并为单箭头并汇总采集点，真实重传（不同
  branch）完整保留；B2BUA 组标签带 `A腿`/`B腿` 前缀，箭头跨越整段起止泳道。

### 10.4 分层双向媒体拓扑图（`MediaTopology.vue` + `mediaTopologyModel.js`）

- 自动识别 RTP 与 RTCP 流（端口 +1 偏移与 NAT 伪装映射），按节点对与腿归属配对
  成**双向通道**，统一配色：`A→B` 正向流绿、`B→A` 反向流紫、任一方向丢包标红；
- B2BUA + Media Relay 场景采用双翼分层架构：
  - 顶层 **FreeSWITCH**（A-leg / B-leg 端点 RTP/RTCP 端口 + 内部 `bridge` 双向虚线）；
  - 中层 **RTPENGINE**（A-leg / B-leg 媒体对 RTP/RTCP 端口 + 内部选路转发虚线）；
  - 底层 **A 端点**与 **NAT（MASQUERADE 映射）→ B 端点**；
  - 每段通道平行绘制正反两条实心箭头（端口、包数、丢包、抖动）及独立 RTCP 胶囊，
    点击任意流向展开五元组、SSRC、各采集点观测包数与 RTCP 明细；
- 单腿直连 / 无中继场景回落通用链式分层模式，兼容所有通话形态。

