# M7：多项目/环境租户、管理台与诊断 Skill

本文覆盖 M7 交付的多租户数据面、管理员控制面、运行时参数管理与版本化诊断
Skill，以及部署/备份/验收要点。设计与实施规格见
[specs/2026-12-18-siptrace-m7-multi-tenant-admin-skill-design.md](superpowers/specs/2026-12-18-siptrace-m7-multi-tenant-admin-skill-design.md)；
多租户数据面（agent 字段、升级顺序、Call-ID 假设）的部署视角见
[docs/05 §9.1](05-siptrace-lab-deployment.md)。

M7 交付内容一览：

- **项目/环境两级租户**：agent 上报带 `project/env`，通话、agent、RTP 跳流、
  知识库、自定义规则全部按 `(project, env)` 归属与隔离；列表与详情可按租户筛选。
- **管理台九标签**：概览、项目参数、环境组件、管理员、通话反馈、知识库、
  自定义规则、诊断 Skill、审计日志（`#/admin`，需登录会话）。
- **保留天数按项目**：管理台设置后立即触发一次清理，无需重启。
- **AI 配置按项目热生效**：项目覆盖全局、全局覆盖 `server.yaml`，逐字段合并；
  保存后下一个 AI 任务即用新值。
- **环境组件清单**：按环境覆盖全局 `topology.components`，未配置时继承。
- **诊断 Skill 版本化**：全局默认 + 项目覆盖，版本历史/回滚/恢复内置/恢复继承。
- **公开页收敛**：匿名只能看列表/详情/触发 AI 诊断；人工反馈与公开知识库
  接口下线，全部收进管理台。
- **拓扑分图**：详情页「信令拓扑」与「媒体路径」两张可折叠卡片（M7.5）。

## 1. 首次启动与初始密码

`server.yaml` 新增 `admin` 段：

```yaml
admin:
  session_hours: 12   # 会话时长（小时），1..720
  master_key: ""      # 64 位十六进制或 32 字节 base64（AES-256 主密钥）
```

- 严格字段校验：`admin` 段出现未知键启动失败；`master_key` 非空时必须是
  32 字节（64 hex 或 32 字节 base64），格式错误启动终止。
- **首启超管**：`admins` 表为空时自动创建超级管理员 `admin`，随机 16 位初始
  密码（字母+数字，去掉易混字符）。初始密码**只在创建那一刻打印一次到
  stdout**（不写日志文件）：

  ```
  首次启动：已创建超级管理员 admin，初始密码：xxxxxxxx（请立即登录修改）
  ```

  已有账号的二次启动不再打印。注意：`docker logs` 可以重看，但生产请
  首启后立即改密。
- **强制改密**：新账号带 `must_change` 标记，登录后除 `GET /api/admin/me`、
  `POST /api/admin/password`、`POST /api/admin/logout` 外，所有管理接口返回
  `403 {"error":"must_change_password"}`；前端强制进入改密页。
- **密码策略**：≥10 字符且不能等于用户名；存储为 PBKDF2-HMAC-SHA256
  （210000 次迭代、16 字节盐、32 字节输出）；改密成功后删除该账号其它会话
  （保留当前会话）。

## 2. 账号模型与会话

- **两级账号**：`role = super`（超级管理员，可管理全部项目与环境、账号、
  审计）与 `role = project`（项目管理员，绑定一个项目，只能管理自己项目下
  的环境与数据）。超级管理员不提供删除接口；最后一个启用的超级管理员不能
  被停用/删除。
- **项目隔离**：项目管理员的一切读写被限制在自己项目内；请求里出现其他项目
  名的路径/参数统一返回 **404**（不泄露资源是否存在）。知识库、自定义规则、
  通话反馈、审计日志都按项目过滤；自定义规则只作用于同项目通话。
- **会话**：cookie 名 `siptrace_admin`，`HttpOnly`、`SameSite=Lax`、
  `Path=/`，HTTPS 下加 `Secure`；`Max-Age = admin.session_hours × 3600`
  （默认 12 小时，固定过期，登录不延长）。库中只存 token 的 SHA-256。
  停用/删除账号立即吊销其全部会话；维护循环定期清理过期会话。
- **CSRF 防护**：所有非 GET 管理接口要求请求头
  `X-Requested-With: siptrace-admin`，缺失返回 `403 {"error":"csrf_check_failed"}`
  （登录接口除外）；配合 `SameSite=Lax`。
- **登录限流**：同一 `username|ip` 在 5 分钟窗口内失败 **5 次**后返回 429，
  窗口过后自动解除，成功登录清零。
- **公开 AI 诊断限流**：`POST /api/calls/{id}/analyze` 按 IP 限流，每分钟
  10 次、每小时 60 次，超限 429。

### 2.1 权限矩阵

| 能力 | 匿名 | 项目管理员 | 超级管理员 |
|---|---|---|---|
| 通话列表/详情 | ✓ | ✓ | ✓ |
| 触发 AI 诊断 | ✓（限流） | ✓ | ✓ |
| 改自己密码 | — | ✓ | ✓ |
| 项目参数（保留天数/AI/密钥） | — | 仅自己项目 | 全部项目 |
| 环境组件清单 | — | 仅自己项目 | 全部项目 |
| 诊断 Skill | — | 本项目覆盖（可恢复继承） | 全局默认 + 全部项目覆盖 |
| 知识库/规则/通话反馈 | — | 仅自己项目 | 全部项目 |
| 账号管理 | — | — | ✓ |
| 审计日志 | — | 仅自己项目 | 全部 |

## 3. 参数管理（settings，保存即生效）

运行时参数存 `settings` 表（`scope` = `global` 或 `project:<name>`），全部
通过管理台「项目参数」/「环境组件」标签修改，**保存后无需重启**。

### 3.1 保留天数（按项目）

- 有效值 = 项目 `retention_days` → `server.yaml` 的 `retention_days`（仅项目
  作用域生效；范围 1–36500，防 `time.Duration` 溢出上限）。
- 维护循环每小时按项目各清理一次；管理台保存后**立即触发一次清理**（回调
  信号，与 ticker 共用同一 purge 串行执行）。清理范围：该项目的到期通话及
  其信令/腿/流/事件/诊断/合组、跳流与到期 AI 任务；时间戳为 0 的通话永不删除。
- 项目未配置时用 YAML 默认值；YAML 值非法（<1 或超上限）时回落 30 天并告警。

### 3.2 AI 配置（按项目覆盖）

- 合并顺序：**项目 → 全局 → `server.yaml` 的 `ai`，逐字段覆盖**（项目未设置
  的字段继承上层）；有效密钥 = 项目 `ai_key` → 全局 `ai_key` →
  `ai.api_key_env` 环境变量（兼容旧部署）。
- `GET /api/admin/settings` 返回有效配置与每个字段的来源（`aiSource`：
  `project`/`global`/`yaml`），管理台据此显示来源徽章；保存响应同样带来源。
- AI 队列每个任务开始时读取有效配置构造客户端：改 `base_url/model/...` 后
  **下一个任务即生效**；项目关闭 AI（`enabled=false`）时不再自动入队，手动
  触发返回 409。

### 3.3 API Key 加密存储

- 主密钥来自 `admin.master_key`（AES-256-GCM，随机 12 字节 nonce，附加数据
  固定 `siptrace-ai-key-v1`），存储格式 `enc:v1:<base64(nonce||ciphertext||tag)>`。
- `master_key` 为空：可登录、可改非密钥参数，但保存模型 Key 返回 400
  「未配置 admin.master_key」；启动不失败（未用 AI Key 的部署不受影响）。
- 任何接口/日志/审计都不返回明文 Key；GET 只返回 `apiKeySet`（是否已录入）
  与末 4 位掩码 `apiKeyMasked`。审计只记 `{"api_key_set":true/false}`。
- 解密失败（主密钥变更/数据损坏）视为未配置：告警并回落上一层密钥。
- **密钥轮换**：更换 `master_key` 后旧密文全部失效，需在管理台重新录入各
  项目 Key。配置文件含主密钥，请 `chmod 600 server.yaml`，主密钥与数据库
  分开备份。

### 3.4 环境组件清单（按环境覆盖）

- `server.yaml` 的 `topology.components` 是全局默认；管理台「环境组件」
  标签可为某个 `(project, env)` 写入覆盖（存 `env_configs` 表），保存后
  组件归属缓存立即失效、即刻生效。
- 未配置覆盖的环境继承全局清单（GET 返回 `inherited=true` 与全局清单）；
  删除覆盖（DELETE）即恢复继承。保存时复用与 YAML 相同的校验（组件名唯一、
  role 枚举、IP 合法），非法内容拒绝。
- **新环境上线步骤**：agent 部署后项目自动登记；若该环境 IP 与全局清单不同，
  先在管理台覆盖组件清单，否则拓扑按 IP 成节点、组件角色门控退化。

## 4. 诊断 Skill（版本化诊断手册）

Skill 是注入 AI 诊断 system prompt 的固定段，用数据库版本化管理，管理台
「诊断 Skill」标签页维护。

- **作用域**：`global`（全局默认）与 `project:<p>`（项目覆盖）。有效 Skill =
  项目记录启用 → 全局记录启用 → 无 Skill（只用基座规则 + 输出 schema）。
- **版本化**：每次保存生成新版本（`current_version+1`，记录作者/备注），
  不覆盖历史；回滚 = 以历史版本内容创建新版本（备注「回滚自 vN」）；「恢复
  内置默认」以内置手册常量生成新版本；项目作用域「恢复继承」= 停用项目
  记录（历史与版本保留，可再次编辑启用）。内容上限 **64KB**（按字节），
  空内容拒绝。
- **权限**：全局作用域仅超级管理员可写；项目作用域超级管理员或该项目管理员
  可写；越权 404。**审计不含 Skill 内容**，只记动作与版本号。
- **生效与追溯**：每个 AI 任务读取有效 Skill；保存/回滚/启停后下一个任务
  即生效。诊断结果 JSON 带 `skill_scope`/`skill_version`/`model` 元数据
  （服务端写入），详情页可核对实际使用的手册版本。
- **服务端护栏**（限制模型只做诊断）：无自由对话接口、`response_format=json_object`
  + 严格解析（未知字段拒绝）、组件/组件段对照该环境清单校验（清单外清空）、
  解析失败任务置 `error` 不落结论。

## 5. 部署

### 5.1 实验室（sidecar 模型）

```bash
cd /opt/siptrace/src
bash deploy/docker/install-lab.sh
```

`install-lab.sh`：preflight（siplab 六组件容器在位）→ 拷贝配置 →
`docker build --network host` → `docker compose up -d` → 校验
`/api/health`、六个 sidecar agent 日志、组件 IP 指标端口、AI mock 端点。
部署形态：server（host 网络，gRPC :9090 / Web :8080）+ 6 个
`network_mode: container:siplab-<组件>-1` 的 sidecar agent + mockai，共 8 容器。

首启后从 server 容器 stdout 取初始密码（`docker logs siptrace-server`），
打开 `http://<VM>:8080/#/admin` 登录并改密。

### 5.2 agent 的 project/env 字段

```yaml
agent_id: kamailio
project: default    # 项目（租户一级键），默认 default
env: default        # 环境（一套集群一个环境），默认 default
```

校验规则与 `agent_id` 相同（非空、≤64 字节、`[A-Za-z0-9._-]`）。升级顺序：
**先升 agent，再升 server**（旧 agent 批次无租户字段会被新 server 整批拒绝）。

### 5.3 第二套集群接入

1. 新集群每台采集点部署 agent，配置写 `project: <项目>`、`env: <环境>`；
   `agent_id` 沿用组件名即可——agent 身份是 `(project, env, agent_id)`，
   **不同环境同名 agent（如都叫 `kamailio`）互不覆盖**，各自独立在线/统计。
2. agent 首次上报自动登记项目（无需预建）；`GET /api/meta/projects` 可见
   新 `(project, env)`。
3. 组件 IP 与全局清单不同时，在管理台覆盖该环境组件清单（§3.4）。
4. 回放验证时**必须用与现有环境不同的 pcap**（Call-ID 按 RFC 3261 假设全局
   唯一，同一 Call-ID 跨租户出现会按多数归属裁定并打告警，不跨租户合并）。
5. 如需项目隔离的参数/AI/Skill，用超级管理员在管理台为该项目设置，或创建
   项目管理员交由项目侧维护。

## 6. 管理 API 速查

除登录外均需会话 cookie；非 GET 需 `X-Requested-With: siptrace-admin` 头。
统一错误格式 `{"error":"..."}`：401 未登录、403 需改密/无权限、404 越权或
不存在、409 冲突、429 限流。

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/admin/login` | 登录（匿名；5 次失败限流） |
| POST | `/api/admin/logout` | 登出 |
| GET | `/api/admin/me` | 当前账号（含 mustChange） |
| POST | `/api/admin/password` | 改自己密码 |
| GET | `/api/admin/overview` | 概览（项目/环境卡片、有效参数、版本） |
| GET/POST | `/api/admin/projects`；PUT `/api/admin/projects/{name}` | 项目列表/登记/改名停用（超管） |
| GET | `/api/admin/settings?project=` | 项目有效设置（含 aiSource、apiKeySet/Masked、masterKeyConfigured） |
| PUT | `/api/admin/settings/retention` | 保存保留天数（立即触发清理） |
| PUT/DELETE | `/api/admin/settings/ai`、`/api/admin/settings/ai-key` | AI 配置与密钥（密钥 DELETE = 清除） |
| GET/PUT/DELETE | `/api/admin/envs/{project}/{env}/components` | 环境组件清单（DELETE = 恢复继承） |
| GET/POST/DELETE | `/api/admin/admins[/{id}]`、`.../reset-password`、`.../disable`、`.../enable` | 账号管理（超管） |
| GET | `/api/admin/calls?project=&env=&q=` | 管理台通话检索（项目过滤） |
| POST | `/api/admin/calls/{callID}/feedback` | 人工反馈（可同步写规则） |
| GET/POST/PUT/DELETE | `/api/admin/kb[/{id}]`、`/api/admin/rules[/{id}]` | 知识库/自定义规则（项目隔离） |
| GET | `/api/admin/skill?scope=`；GET `/api/admin/skill/versions?scope=` | Skill 视图与版本历史 |
| PUT | `/api/admin/skill`；PUT `/api/admin/skill/enabled` | 保存新版本；启停（项目停用=恢复继承） |
| POST | `/api/admin/skill/versions/{version}/restore`；POST `/api/admin/skill/builtin` | 回滚；恢复内置默认 |
| GET | `/api/admin/audit?project=&limit=` | 审计日志（项目隔离） |

公开接口（对照）：`GET /api/calls`（`project/env` 筛选）、`GET /api/calls/{id}`、
`POST /api/calls/{id}/analyze`（限流/409）、`GET /api/meta/projects`、
`GET /api/health`、`GET /metrics`。公开的 `POST /api/calls/{id}/feedback`
与 `GET /api/kb` 已下线（404/405）。

## 7. 备份与升级注意

- **SQLite 单文件**：全部业务数据在 `<db>`（默认 `/var/lib/siptrace/sip.db`，
  WAL 模式，另有 `-wal/-shm`）；备份即拷贝文件（建议停机或用
  `sqlite3 .backup` 保证一致性）。pcap 证据环（`pcap/<agent>/`，默认 2GiB
  滚动）独立于库，按需另备。
- **schema 迁移幂等**：server 启动时自动迁移（M7 重建 `agents`/
  `rtp_hop_streams` 复合主键、给 `calls/signaling_msgs/ai_jobs/kb_entries/
  custom_rules` 补租户列并回填 `default/default`、新建 `projects/
  env_configs/settings/admins/admin_sessions/admin_audit/skills/
  skill_versions`）。重复启动不重复迁移；迁移在事务内完成，失败回滚、启动
  报错，不留半迁移状态。旧库（M6 及以前）直接升级启动即可，历史通话正常可查。
- **升级前备份 sip.db**：主键重建是一次性重操作，升级前先备份：
  `cp /var/lib/siptrace/sip.db /var/lib/siptrace/sip.db.bak-<日期>`。
- **升级顺序**：先升全部 agent（带 `project/env`），再升 server。
- **主密钥**：`server.yaml` 含 AES 主密钥，权限 600；主密钥与 `sip.db`
  分开备份；更换主密钥后需在管理台重新录入各项目 AI Key（§3.3）。
- 重启/重建容器后 sidecar agent 由 `watch-agents.sh` 自动重挂（与 M4 一致）。

## 8. 验收记录（2026-12-22，VM 192.168.21.144）

镜像构建自分支 `feature/m7-multi-tenant` HEAD `0b83b36`；部署形态为
server（host 网络）+ 6 sidecar agent + mockai 共 8 容器全部 Up。

- **首启与登录**：初始密码出现在 server stdout（仅一次）→ `#/admin` 登录
  返回 `mustChange=true` → 强制改密成功 → 概览 200，AI 来源徽章
  （`source=yaml`）数据齐。
- **Skill 版本链**：首启自动写入全局内置 v1 → 管理台保存 v2 → 版本历史
  2 条 → 回滚/恢复内置均生成新版本（本地端到端亦已验证）。
- **权限面**：匿名 `POST /api/calls/{id}/feedback` 405、公开
  `GET /api/kb` 404、匿名 `GET /api/admin/overview` 401 —— 公开接口收敛
  与登录门禁符合规格。
- **F1 故障注入**：natsim 丢 rtpengine→B 方向 RTP，通话入库后命中
  R-MEDIA-03（严重，媒体腿单向），定位结论与 M4 基线一致。
- **AI 链路**：手动 `analyze` 返回 202 queued → `AIStatus=done`，
  `AIJSON` 携带 `skill_scope=global`、`skill_version=2`、
  `model=mock-rootcause` —— 管理台保存的 Skill v2 在诊断中真实生效。
- 完整 F1–F7 场景读数见 [docs/05 §6](05-siptrace-lab-deployment.md)；
  双租户回放验证步骤见 [docs/05 §9.1](05-siptrace-lab-deployment.md)。
