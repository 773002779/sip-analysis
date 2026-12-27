# 13 - M13：AI 诊断质量改进（时间线压缩 + 采集覆盖面 + Skill v2）

M12 交付后对实验室真实通话的诊断复盘发现三类质量问题：时间线 80 条硬上限把
通话尾部的关键终态（408 Request Timeout）截在 prompt 之外；模型不知道系统已
在各组件部署采集点，next_steps 反复建议「去抓包/开 siptrace」这类重复劳动；
部分建议无核查对象（如「确认被 SIGINT 终止的触发源」），运维拿到后不知道查
什么。M13 从 prompt 信息、观测语义、Skill 手册三方面治理。

## 1. 信令时间线：重传压缩 + 异常优先保留（internal/ai）

- **重传合并**：`BuildPrompt` 的时间线渲染改为 `compressTimeline`——同一
  `(hop, 源 IP, 方法/状态, Raw 原文)` 的消息合并为一行（与 R-SIG-03 的重传
  判定同键：Raw 字节相同才算同一消息的重传），输出
  `+7680ms BYE 172.20.0.20→kamailio（重传 11 次，至 +34692ms）`；
  `Raw` 为空（M5 前旧数据）不合并，防止把不同事务误并。
- **上限 80 → 150 行**：合并后行数大幅下降，150 行覆盖长通话完整事务
  （含最终 4xx/5xx），prompt 总量仍在数 KB 量级。
- **超限按优先级保留**（此前按时间顺序硬截，尾部终态必丢）：
  - P0：最终响应 ≥300（408/486/5xx…）、BYE/CANCEL/ACK；
  - P1：INVITE/UPDATE/PRACK、2xx、重传组（count≥2）；
  - P2：1xx 等其余。
  同优先级保最早；被裁剪时输出
  `…（已按优先级省略 N 条低关键度消息…）`。
- 效果：M12 复盘的 85 条样例通话（BYE/200 OK 逐条重传 11 次）由 85 行压缩到
  约 40 行，freeswitch 侧 `+37679ms 408` 必在 prompt 内。

## 2. 采集覆盖面 + 观测语义进 prompt（internal/server + internal/ai）

- `ai.PromptInput` 新增 `Coverage *topology.Coverage`；`AIQueue.coverageOf`
  复用 `topology.BuildCoverage` 计算：观测 hop 取消息/媒体腿/RTP 流的
  distinct hop，在用采集点取 `CollectingComponentNames`（空时退回
  `ListAgentsByTenant` 旧口径，与详情页 `coverageView` 一致）；无拓扑清单或
  无采集点返回 nil（不渲染，旧测试与无拓扑环境行为不变）。
- prompt 在组件清单后渲染：
  `采集覆盖：采集覆盖 5/7（已采集：…）；未采集：…——结论仅覆盖已采集段`。
- `baseRules` 新增观测语义（始终存在）：「未观测到」＝该 hop 已部署采集点但
  未捕获到该消息，属可靠观测；未部署采集点的组件不参与观测比较。

## 3. Skill v2：next_steps 质量约束（internal/skill + internal/ai）

- **内置手册升级（builtin.go）**：诊断流程 7 重写——先判断证据覆盖：根因段
  已采集（组件在「已采集」名单、时间线/规则结论有该段观测）→ 直接下结论，
  next_steps 给具体处理动作（核对哪个组件的哪项配置/事务状态/日志关键字/
  计数器）；所需证据在未采集段 → 指明缺哪段观测，此时才建议补充采集。
  新增模式库条目「重传至 408」与反例两条（对已采集 hop 建议抓包；无宾语
  泛化动作）。next_steps 每条限长放宽到 40 汉字（动作需要具体对象）。
- **outputFormat 同步**（ai.go，无 Skill 时也生效）：
  `next_steps 只能要求观测中不存在的信息或具体修复动作，已由时间线/规则结论
  覆盖的事实不得再要求采集；动作须指明组件与核查点`。
- **存量部署自动升级**：`builtinV1` 常量保存旧版全文快照；`Bootstrap` 扩展
  —— global 当前版本内容 == `builtinV1`（从未人工修改）→ 以 BuiltinDefault
  存新版本（note=内置默认升级），旧版本保留可回滚；已是新版或人工定制过
  → 不动。旧部署重启即生效，管理台 Skill 页可见新版本。

## 4. 测试覆盖

- ai：`TestBuildPromptTimelineCompress`（重传合并格式、Raw 空不合并、原文不
  泄漏）、`TestBuildPromptTimelinePriority`（超限裁剪保留 408/BYE、省略说明）、
  `TestBuildPromptCoverage`（覆盖段渲染/nil 不渲染/观测语义在 system）；
- skill：`TestBootstrapUpgradesBuiltin`（新部署直写 v2、旧快照升级+旧版可回
  滚、人工定制不动、二次幂等）；
- server：`TestQueuePromptCarriesCoverage`（agent_components 登记后 prompt 含
  覆盖段与未采集名单；无采集点租户不渲染）；
- 全量 `go test ./...` 通过。

## 5. 验证路径

实验室服务器重启 → 管理台「诊断 Skill」页确认 global 新版本（note=内置默认
升级），v1 可回滚 → 对 M12 复盘通话带 symptom 重触发诊断 → 详情页「查看原始
输出」核对：时间线含 `+37679ms 408`、BYE 重传合并为一行、「采集覆盖」段存在、
next_steps 不再建议对已采集 hop 抓包且每条有具体核查对象。

## 6. 实验室部署记录（2026-12-28）与教训

复盘发现「重启 server 后 skill 没更新」：M13 全部改动当时仍在开发机工作区
**未提交、未构建镜像**，实验室容器跑的还是 M12.3 旧代码——重启自然无效。
教训：内置手册这类「启动期自动升级」的改动，必须走完整部署链
（提交 → 实验室同步源码 → `bash deploy/docker/install-lab.sh` 重建镜像重启），
单看重启容器不产生任何代码变化。M14 起修复后的部署步骤：

```bash
# 实验宿主机上（源码同步后）
cd /opt/siptrace/src && git pull
bash deploy/docker/install-lab.sh       # 重建 server/agent 两镜像并重启
# 验证：管理台「诊断 Skill」页 global 应出现新版本（note=内置默认升级（M13））
```

另：M13 初版 Bootstrap 在「当前版本内容缺失（数据损坏）」时静默返回，M14 补
了日志（跳过升级会打 `skill Bootstrap 跳过升级：…`），后续排查启动日志即可定位。
