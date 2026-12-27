# 12 · M12：采集准入（先建项目/环境）、AI 截断多轮续写、Windows 启动器与管理台易用性

M12 围绕「数据必有主、AI 必可用、界面必直观」完成 5 项优化：

1. **start.bat 启动器**（`scripts/start.bat`，与 PowerShell 探针同目录）；
2. **AI 输出截断自动多轮续写** + 原始输出落文件与页面展示；
3. **大模型配置表单重排**（参考主流客户端）+ 未配置时详情页直接提示；
4. **环境组件页改造**（第一列采集类型/采集端 IP、离线收缩、停止采集）；
5. **采集准入**：去掉候选组件与组件清单两张表，环境登记制——未登记租户一律拒绝上报。

---

## 1. start.bat 启动器（scripts/start.bat）

与 `siptrace-win-probe.ps1` 同目录的绿色启动器，双击即用：

- **首次运行交互式配置**：服务端地址、上报 Token、采集点标识（clientId）、
  **项目/环境**；保存到同目录 `siptrace-probe.settings`，下次运行直接复用，
  重跑可修改；
- **启动即上报自身状态**：探针启动时先发一次状态上报（`callId=status-<clientId>`，
  stats 携带本机 IP / 音频设备 / RTT），服务端把探针登记为 WebRTC 采集点，
  管理台「环境组件」页**立即可见**（采集类型=WebRTC 遥测、采集端 IP=本机 IP、
  状态=在线），并回显生效的 (project, env)；
- **项目/环境的确定**（M12 决策）：Token 在 server.yaml `webrtc.tokens` 中
  **可不绑定固定租户**（project/env 留空），此时上报载荷必须携带
  `project`/`env`，服务端校验该租户**已登记**（见 §5）；Token 绑定了固定
  租户时以绑定为准、忽略载荷值（防伪造）。
- 语法与解析已验证（cmd.exe 交互流程实测正常）；探针脚本新增
  `-Project/-Env` 参数与启动状态上报段。

## 2. AI 输出截断自动重试 + Skill 精简输出 + 原始输出追溯

- **客户端识别 + 截断翻倍重试**（`internal/ai`，M12.3 修订）：OpenAI
  `finish_reason=length` / Anthropic `stop_reason=max_tokens` 不再直接报错
  ——把 `max_tokens` 翻倍后**整单重发**（最多 `MaxContinuationRounds=2` 次，
  如 2048→4096→8192），模型重新输出完整 JSON，成功即返回。
  M12 初版采用「assistant 消息续写」（Anthropic 预填充），但 scnet 等
  转 DeepSeek 后端的兼容网关不支持 prefill 直接 400（实测
  `Model 'deepseek-v4.1-flash-261214' has no declared support for assistant
  prefill`），且续写每轮同样要重发全上下文——翻倍重试在成本相当的前提下
  对任何网关都兼容，也没有拼接缝，故整体替换。全部次数的 Token 如实合计
  记账（`ai_token_usage` 与 Prometheus 不漏计）；超过次数仍截断才报错
  （报错文案提示查看原始输出）。
- **Skill 精简输出（治本）**：输出格式 system prompt 与内置诊断手册加入
  硬约束——`root_cause ≤40 汉字`、`chain/evidence/next_steps 各 ≤4 条且每条
  ≤30 汉字`，从源头压缩输出体积（中文根因 JSON 实测 800–1600 token），
  2048 默认 max_tokens 稳定承载，不再依赖事后续写兜底；
- **原始输出落文件 + 页面展示**：
  - `ai_jobs` 新增 `raw_output` 列：每次诊断的全部请求次数（system/user 摘要、
    每次输出、截断翻倍重试标记、模型名、最终错误）由 `ai.FormatRawRounds`
    格式化后持久化；
  - 同时写 `<db 同目录>/ai_output/<project>_<env>_<callID>.log`（尽力而为），
    供线下直接查看与脚本分析；
  - `GET /api/calls/{id}` 的 `ai` 对象新增 `rawOutput`，详情页根因面板
    「查看原始输出」折叠展示（诊断成功或失败均可查看）。

## 3. 大模型配置表单重排 + 未配置直接提示

- 管理台「项目参数 → AI 配置」参考主流客户端（如 Cherry Studio / OpenAI
  Web 端）重排为四个分区卡片：**接口**（启用开关 + Base URL + 接口格式 +
  模型）、**认证**（API Key）、**生成参数**（超时/最大输出/温度/触发）、
  **Token 上限**（日/周/月三列）；
- **去掉「设置 Key / 清除 Key」按钮**：Key 是认证分区内的普通表单字段——
  输入新 Key 随「保存」一并加密录入；需要清除时勾选「同时清除已保存的
  Key」随保存生效（`PUT /api/admin/settings/ai` 新增可选 `apiKey` 字段，
  `"CLEAR"` 约定值为清除，明文只经内存不落日志/审计）；
- **未配置直接提示**：详情页根因面板在 AI 未启用/未配置时显示黄条
  「AI 诊断未配置——请先在管理台『项目参数 → AI 配置』填写接口地址、模型与
  Key 并启用后再使用」，不再静默隐藏触发区。

## 4. 环境组件页改造（采集点单视图）

- **第一列 = 采集类型 + 采集端 IP**：徽章区分 Agent 抓包 / HEP 直报 /
  WebRTC 遥测 + 在线状态；采集端 IP 取心跳上报的 `local_ips`（回落 host）；
- **第二列「采集方式」去掉**（合并进第一列徽章），Agent 与负责采集组件合并
  为一列；
- **离线采集点默认收缩**：离线行折叠为一行摘要（类型/离线徽章/agentId/
  上次上报），点击行首 ▸ 展开图标按钮再展开完整运行态（iface/版本/绑定
  组件/自动识别）；在线行始终完整展示；
- **操作列新增「停止采集 / 恢复采集」**（真停止）：`POST
  /api/admin/envs/{p}/{e}/agents/{agent_id}/capture-stop|capture-resume`
  写 `agents.capture_disabled`，agent 下个心跳（15s 内）经
  `HeartbeatAck.capture_disabled` 热下发——**agent 收到后直接丢弃抓到的
  信令与媒体包**（不解析、不组批、不上报；抓包与证据环继续），恢复后自动
  继续上报。停采的采集点带「已停止采集」徽章。

## 5. 采集准入：先建项目/环境，未登记一律拒绝

- **去掉「未登记组件候选」与「组件清单」**：
  - `registerCandidates`（流量观测自动登记）、Heartbeat 自动识别入候选
    逻辑整体移除；`/api/admin/envs/{p}/{e}/candidates*` 三个接口与
    EnvTab 候选表、组件清单表（含「继承全局」语义）全部删除；
  - `store/candidates.go`、候选迁移与相关测试一并删除；旧库遗留的
    `component_candidates` 表由 M12 迁移 `DROP TABLE IF EXISTS` 清理；
  - 组件拓扑识别改为随「配置采集组件」（agent_components 绑定）维护，
    数据面不变（拓扑/覆盖度/诊断口径不受影响）；
- **环境登记表 `envs`（M12）**：`(project, env, display_name, enabled)`；
  管理接口：
  - `GET /api/admin/envs`（超管，可按 project 过滤）；
  - `POST /api/admin/envs`（超管；项目不存在时同步登记项目）；
  - `PUT /api/admin/envs/{p}/{e}/enabled`（启停）。
  概览页项目卡片新增「+ 新增环境」入口；登记过但尚无上报的环境也出现在
  概览卡片（空卡片），便于确认「先建后报」已生效；
- **三个采集入口统一准入**：
  - gRPC `Send`/`Heartbeat`：未登记租户返回哨兵错误
    `store.ErrTenantNotRegistered`（agent 日志明确提示「先建项目/环境」，
    数据批次直接丢弃不重试——服务端没有该租户的落库位置）；
  - HEP：批次入库返回该错误时限频（10s/租户）丢弃并提示，不重试；
  - WebRTC：未登记租户 HTTP **403** 并带中文提示；
  - standalone（单机）：本机租户自动登记进自己的库（无跨进程登记流程）；
- **兼容旧库**：M12 迁移不自动登记历史租户——旧部署升级后需要在管理台把
  正在采集的 (project, env) 补登记一次（一次性操作），避免「未登记就上报」
  的存量行为继续产生无主数据。

## 6. 配置与迁移汇总

| 项 | 内容 | 默认 |
|---|---|---|
| 迁移 | `envs` 建表；`agents.capture_disabled`、`ai_jobs.raw_output` 加列；DROP `component_candidates` | 幂等 |
| proto | `HeartbeatAck.capture_disabled`（bool） | false=采集 |
| server.yaml | `webrtc.tokens[].project/env` 允许留空（= Token 不绑定租户，上报必须携带） | 空 |
| API | `POST /api/admin/settings/ai` 增可选 `apiKey`（"CLEAR"=清除） | 不传不动 Key |
| API | envs ×3 + capture-stop/resume ×2（admin 会话内） | — |
| 删除 | candidates 路由 ×3、EnvTab 候选/清单 UI、registerCandidates | — |
| 采集准入 | gRPC/HEP/WebRTC 未登记租户拒绝（standalone 自动登记本机租户） | — |

## 7. 测试覆盖

- store：envs 登记/查询/启停、capture_disabled 落库与读取；
- server：未登记租户心跳/批次拒绝、停采标记心跳下发（下发 true/false）、
  归属热覆盖回归；
- web：未登记租户 WebRTC 403 → 登记 → 202 落库、Token 绑定租户时忽略载荷
  租户（防伪造）、停止/恢复采集 API 与 AgentView 透出 `captureDisabled`、
  AI 内联 Key 保存（apiKey 随 settings/ai 提交）；
- ai：截断翻倍重试输出完整 JSON（全部次数 usage 合计）、持续截断超次数报
  TruncatedError 且 usage 为全部轮次合计；
- 前端 node 测试 44 项全绿；cmd/standalone/agent 全量 go test 全绿。
- 实验室 smoke：服务端 → 未登记上报 403 → 管理台建项目/环境 → 202 落库 →
  「环境组件」页可见 webrtc 采集点 → 停止采集 → gRPC agent 未登记拒绝 →
  登记后重放正常入库（standalone 库 calls=2/msgs=8）。
