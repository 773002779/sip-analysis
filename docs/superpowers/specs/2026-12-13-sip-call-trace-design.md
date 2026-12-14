# 通话网络追踪分析工具（siptrace）设计文档

- 日期：2026-12-13
- 状态：已确认（用户已逐节批准；v2 增补 §9 Prometheus 指标、§10 网络拓扑图）
- 项目代号：`siptrace`
- 部署目标：Linux 服务器（开发机为 Windows，Go 交叉编译）

## 1. 目标与背景

对一路通话做**完整的网络追踪分析**——覆盖 SIP 信令、SDP 协商、RTP/RTCP 媒体质量，通过实时抓包 + 自动诊断，**快速定位问题所在**。

需求要点（澄清确认）：

| 项 | 决定 |
|---|---|
| 数据来源 | 实时抓包（libpcap/镜像口） |
| 部署形态 | 集群：kamailio 与 FreeSWITCH 分布在不同机器；分析服务独立服务器 |
| 规模 | >1000 路并发通话 |
| 传输 | 明文 SIP（UDP/TCP）+ 明文 RTP |
| 问题范围 | SIP 信令、RTP 媒体质量、NAT/SDP 协商、通话中断/保持类——四类全覆盖 |
| 使用模式 | 实时监控 + 历史回溯（数据保留 7 天可配） |
| 诊断策略 | 规则优先；规则判不准时用 LLM + LLM Wiki 知识库判定 |
| 界面 | Web UI |
| 知识库 | LLM Wiki 技术路线：由 LLM 自主读写的持久化、结构化案例库；案例会持续更新 |
| 监控对接 | 话务核心指标以 Prometheus 格式暴露（agent 采集 → server 聚合） |
| 拓扑可视化 | 采集环境网络拓扑图（自动发现 + 人工标注） |

## 2. 总体架构

单一代码库，**同一二进制、三种运行角色**：`siptrace agent` / `siptrace server` / `siptrace standalone`（agent+server 同进程，单机场景不退化）。

```
┌─ kamailio 机 ─┐   ┌─ freeswitch 机 ─┐        ┌──── 分析服务器 ────┐
│ siptrace agent│   │ siptrace agent  │        │ siptrace server    │
│ 抓包+解析+统计 │─gRPC─│ 抓包+解析+统计  │─────────→│ 跨机关联+诊断引擎  │
│ 本地pcap环     │   │ 本地pcap环      │        │ SQLite+LLM Wiki+Web│
└──────────────┘   └────────────────┘        └────────────────────┘
```

进程内流水线（agent 侧）：

```
镜像口(NIC) → libpcap 抓包(BPF过滤) → 分发器 ─┬→ SIP/SDP 解析 → 对话状态机
                                               └→ RTP/RTCP 分析 → 流表统计
                                                            ↓ gRPC 上报
```

- **信令/媒体双路径并行**，汇合点是"通话对象"：信令建好对话（含 SDP 声明的媒体端点），RTP 流按端点匹配归属到通话。
- **性能预留**：分发器后挂 worker 池，流表分片锁；万路级时存储可换 ClickHouse、抓包可换 PF_RING/eBPF（接口边界已隔离，v1 不做）。

## 3. 技术栈

| 部件 | 选择 | 理由 |
|---|---|---|
| 抓包 | gopacket + libpcap | 成熟；BPF 内核态过滤先剪枝 |
| SIP 解析 | 自研轻量只读解析器（仅解析所需头部） | 千路级下比通用库更快更可控 |
| agent↔server | gRPC（protobuf） | 强类型上报通道 |
| 存储 | modernc.org/sqlite（纯 Go，无 CGO），WAL + 批量写 | 交叉编译零障碍 |
| 指标 | prometheus/client_golang（promhttp `/metrics`） | 标准暴露格式，Grafana 直接可接 |
| Web 服务 | net/http + gorilla/websocket（WS 推送） | 标准库为主 |
| 前端 | Vue 3 + ECharts，产物 go:embed 内嵌 | 单文件部署；时间线/抖动曲线可视化刚需 |
| LLM | OpenAI 兼容 API（baseURL/model/key 可配，需支持 function calling；可接 Ollama/vLLM 本地部署） | 运营商环境数据不出域 |

## 4. 角色分工

**agent（每台 kamailio/FS 机器旁）**
- 抓包、解析 SIP/SDP、RTP/RTCP 本地统计（不存载荷）
- 上报内容：SIP 消息全文（含关键头部与 raw 文本）、RTP/RTCP 流增量统计（默认每 5s，可配）、事件（重传/超时等原子证据）
- 本地 pcap 环形证据文件（默认 2GB，不上传）
- 无数据库；内存流表 + pcap 环，重启只丢未上报增量

**server（1 台聚合）**
- 跨机关联拼合通话、诊断引擎（规则 + LLM）、SQLite 存储、LLM Wiki、Web UI
- NTP 同步前提；server 以接收时间做锚定兜底

## 5. 跨机关联模型（集群排障核心）

- **信令关联**：Call-ID + From/To tag。kamailio 仅转发，同一 Call-ID 在多台机器出现 = 同一对话的不同 hop 观测。
- **媒体腿模型**：FreeSWITCH 锚定媒体时一次通话有两条媒体腿（caller↔FS、FS↔callee）。通话模型 = 1 个对话组 + N 条腿，不假设只有两个端点。
- **逐跳可见性**：跨 hop 的报文出现/缺失模式直接定位故障段——
  - RTP 从 A 机发出、B 机没收到 → 网络段 A↔B 故障
  - 信令到了 FS 但 FS 未回 183 → FS 本身
- 规则引擎用"跨 hop 报文出现/缺失"模式做定位（单机抓包做不到）。

## 6. 三层诊断引擎

```
通话结束/异常 ─→ ① 规则引擎（同步、确定性）
                  命中且置信度高 → 结论（带证据引用）
                  未命中/低置信/冲突 ─→ ② LLM + LLM Wiki（异步队列）
                  ↓                        ↓
              ③ 人工界面：规则结论 vs AI 结论并排展示，
                 确认/纠正 → LLM 更新 Wiki 案例 → 反哺
```

**① 规则引擎**：v1 四类约 25 条规则（信令超时/4xx5xx/注册失败/重传；丢包/抖动/单向语音/编解码不匹配；SDP/NAT 不一致；异常中断/BYE 原因等）。每条输出：结论 + severity + 置信度 + 证据引用。

**② LLM 层**
- 触发：规则未命中、置信度低于阈值、人工点"深度诊断"
- 输入：结构化证据包（时间线、信令摘要、媒体统计、规则命中部分）
- 多轮工具循环（见 §7 知识库工具）
- 输出 JSON：根因假设、置信度、证据引用、建议动作、依据案例条目 id
- 异步队列 + 超时/限流兜底；UI 标记 `source=ai`
- **隐私边界**：LLM 只见元数据和统计（SIP 头部、指标数字），不见音频、不见 pcap 载荷；号码可配置脱敏

**③ 人工闭环**：规则 vs AI 结论并排；确认/纠正后触发知识库更新。

## 7. LLM Wiki 知识库（自建协议，无 RAG/无索引）

**定位**：由 LLM 自主读写的持久化、结构化案例库。工具侧只提供结构化存储 + 读写接口；查阅和更新由 LLM 在工具循环中自主完成。**不做检索索引、不做向量化、不做关键词匹配。**

**存储格式**：markdown 条目（git 友好）：
- frontmatter：`title / category / severity / status / updated`
- 正文四段：**症状 → 环境 → 根因 → 解决方案** + **历史出现**（按日期追加，含 Call-ID 哈希与证据引用）
- 条目间 wiki 链接；目录按问题类别组织；目录可入 git 管理（版本历史免费，可选不强制）

**读取协议**（AI 诊断时的 agent 循环）：
- `kb_toc()` → 目录 + 每条目一行摘要 + 更新时间（起步 token 小）
- `kb_read(ids)` → 拉取 LLM 判断相关的条目全文
- "检索"动作由模型自身判断完成——这是不用 RAG 的原因
- 结论引用条目 id，UI 点击查看原文

**更新闭环**（案例会持续更新）：
- 人工确认诊断后，更新任务同样交给 LLM：
  - 相似旧条目存在 → `kb_write` 合并追加本次出现（不堆重复文件）
  - 无匹配 → 新建条目
- 写入前 UI 出 **diff 预览**，人工过目再 commit

**护栏**：读条目循环限深 ≤3 轮；TOC 超预算时按类别+新鲜度提示模型选择；单次诊断 token 预算可配（`ai_max_tokens_per_diag`）。

## 8. 数据模型（server 端 SQLite WAL）

| 表 | 内容 | 写入方式 |
|---|---|---|
| `calls` | Call-ID、双方、起止、结果、hop 列表、质量摘要、诊断摘要 | 结束/超时 upsert |
| `signaling_msgs` | method/status、CSeq、tag、hop、时间戳、关键头部、raw 文本、pcap 证据引用 | 攒批事务（100 条或 200ms） |
| `media_legs` | A/B 端点:端口、归属 agent、codec、SSRC、角色 | 协商出腿时写 |
| `rtp_streams` | 每腿每方向：包数、丢包、乱序、抖动 max/avg、RTT、MOS 估计 | agent 增量合并 |
| `events` | 诊断原子证据：重传、超时、NAT 不一致、单向语音… | 产生即记 |
| `diagnoses` | source=rule\|ai\|human、severity、置信度、证据引用 JSON、建议 | 各层写入 |
| `ai_jobs` | LLM 异步任务：状态、重试、耗时 | 队列化 |

（知识库无 `kb_chunks`/embedding 表——RAG 已裁剪。）

**证据引用**是贯穿性设计：`{type: pcap|msg|stream|leg, ref, ts}`（`leg` 指向媒体腿数组）——所有诊断结论统一通过此格式引用证据，UI 点击跳转的统一落点。

**保留策略**：通话数据 7 天（可配）、知识库常驻、pcap 环形 2GB 独立滚——三层生命周期解耦。pcap 载荷不进库。历史通话证据文件已滚掉时降级为"仅统计数据+信令文本"。

## 9. Prometheus 话务指标暴露

**暴露点**：server 与 agent 各自 HTTP 端口挂 `/metrics`（promhttp）——
- server `/metrics` = 话务核心业务指标（通话管线聚合）
- agent `/metrics` = 自身健康指标（抓包丢包计数、gRPC 发送队列、缓冲溢出）

**核心指标集（v1）**：

| 类别 | 指标 |
|---|---|
| 话务量 | `calls_total`、`calls_active`（gauge）、`call_duration_seconds`（histogram） |
| 接续质量 | `call_setup_success_ratio`（gauge，滑动窗口）、`pdd_seconds`（histogram）、ASR/NER |
| 信令 | `sip_requests_total{method,agent}`、`sip_responses_total{code,agent}`、`sip_retransmissions_total`、`registrations_failed_total` |
| 媒体 | `rtp_loss_ratio`、`rtp_jitter_ms`、`oneway_rtp_calls_total`、`codec_mismatch_total`、`calls_by_codec{codec}` |
| 诊断 | `diagnosed_issues_total{category,severity,source}` |

**纪律**：标签仅低基数维度（agent/method/code/codec/category/severity），禁止 Call-ID 类每通话标签；计数嵌在管线各环节，不扫库。

## 10. 网络拓扑图

**数据来源 = 自动发现 + 可选人工标注**（排障环境机器会动，手维护拓扑必腐化）：
- **节点**：观测流量中所有信令/媒体 IP 去重成节点；`topology.yaml`/设置页可给 IP 标注名字与角色（kamailio/FS/SBC/终端），未标注显示 IP
- **边**：`calls`/`media_legs` 按时间窗 SQL 聚合——信令边（实线）与媒体边（虚线）分样式，边标注包数、丢包率
- **健康着色**：边丢包超阈值标红、节点信令异常标红，与诊断 severity 联动

**UI**：新增"拓扑"页——时间窗选择器（近 N 小时重建图）+ ECharts graph 力导向布局（不引入 G6）；点节点/边 → 跳转过滤后的通话列表；通话详情页 hop 小图复用同一渲染组件。

**存储影响**：无新表（边靠聚合现有表、节点标注存配置）。

## 11. Web UI

1. **通话详情页（核心）**：头部摘要 → 跨 hop 信令瀑布（kamailio/FS 各一列，箭头跨机，点开原文）→ 媒体腿双向图（丢包/抖动曲线、单向语音红标）→ hop 拓扑小图（缺失标红）→ 诊断区（规则 vs AI 并排，证据跳转；"深度诊断"按钮；确认/纠正后导出案例）
2. 通话列表（时间/号码/结果/"有问题"过滤）+ Dashboard（实时告警）
3. 拓扑页（时间窗重建、节点/边健康着色、点击过滤通话）
4. 知识库页（浏览条目/TOC）、设置页（agent、LLM、保留、脱敏、拓扑标注）
5. WebSocket 实时推送：新诊断、列表刷新

## 12. 测试与验收

- **回放测试为主**：已知问题 pcap 样本库（丢包、单向语音、408 超时、NAT 不一致、多 hop 缺失）→ 断言诊断结论；多机场景用两份 pcap 模拟双 agent 输入
- 性能基准：伪造 1000 路并发信令+媒体，libpcap 丢包 <1%
- 验收线：信令上屏 <1s；样本库四类问题 ≥80% 正确定位；规则未命中场景 AI 给出带证据引用的可解释结论

## 13. v1 范围外（明确不做）

- SRTP/TLS 解密分析（环境为明文）
- PF_RING/eBPF 高性能抓包、ClickHouse（预留接口，规模到万路级再换）
- RAG/向量检索/embedding（采用 LLM Wiki 路线）
- 在线 wiki 平台（Wiki.js/Confluence）适配（用户知识库形态为 markdown 仓库）
- 音频内容分析

## 14. 里程碑（供实施计划参考）

1. M1：单机 standalone——抓包、SIP/SDP 解析、对话状态机、通话列表/详情、pcap 环
2. M2：RTP/RTCP 统计、流表、媒体腿关联、规则引擎四类规则、诊断上屏、agent 级 `/metrics`（管线计数就绪即暴露）
3. M3：agent/server 分离、gRPC 上报、跨机关联、hop 定位
4. M4：LLM 诊断层 + LLM Wiki（读写工具、diff 预览、闭环更新）；server 话务指标聚合、拓扑页
5. M5：性能压测、验收样本库回归
