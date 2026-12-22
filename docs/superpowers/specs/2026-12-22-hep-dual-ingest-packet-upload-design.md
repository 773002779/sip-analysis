# M8 设计：HEP 双采集 + agent 包上送 + 服务端统一证据

日期：2026-12-22
状态：设计已获用户逐节确认（4/4 ok），待评审定稿
前置：M4-M7 已合并 main（67bd14c）

## 1. 背景与目标

现有采集是纯抓包模型：6 个组件各挂一个 sidecar agent（gopacket 抓组件 netns 内 eth0），
本地写 2GB pcap 证据环，SIP/流统计批量 gRPC 上报。两个诉求：

1. kamailio/freeswitch/rtpengine 原生支持 HEP（Homer capture 协议），能否用 HEP 替代
   agent 抓包，简化部署、降低生产侵入；
2. 必须用 agent 的场景，原始包不要留在采集端，上送服务端统一保存。

### 1.1 VM 实测的原生能力（2026-12-22，192.168.21.144）

| 组件 | 版本 | HEP 原生能力 | 结论 |
|---|---|---|---|
| kamailio | 5.8.8 | `siptrace.so` 在镜像内（`/usr/lib/x86_64-linux-gnu/kamailio/modules/`） | 信令可全量 HEP3，等价替代 agent |
| freeswitch | 1.10.12 官方 deb | `fs_cli -x "module_exists mod_homer"` = false，模块目录无 HEP | 不可替代，保留 agent |
| rtpengine | 10.5.3 | 原生 `--homer/--homer-protocol/--homer-id` | 仅 RTCP 统计上报，无 SIP、无原始 RTP，本期不消费 |

### 1.2 资源与侵入对比（为什么优先切 kamailio）

按"包"付费 vs 按"条信令"付费：agent BPF 覆盖媒体口（20000+ 包/秒持续解码/落环/上送），
HEP 只重发 kamailio 本来就在内存里的信令（几十条/秒，fire-and-forget）。kamailio netns 内
没有媒体流量，HEP 能覆盖其 agent 全部职责。

- 常驻侵入：HEP 胜（少容器/进程/端口/CAP_NET_RAW/生命周期管理）；
- 变更侵入：agent 胜（HEP 需改 kamailio.cfg 并重建镜像，一次性且可回滚）。

**采集模型定为企业双路并行：能原生 HEP 的组件优先 HEP；拿不到 HEP 或需包级媒体证据
的位置保留 agent。单组件二选一防双计。**

### 1.3 已确认的决策（用户拍板）

- 双采集方式并存；实验室只切 kamailio（其余 5 个 sidecar 不动）；
- agent 场景：全量原始包（SIP+RTP）实时上送服务端；
- agent 允许上送延迟，**本地 2GB 证据环保留**（兜底证据，限流丢弃的包唯一可靠副本）；
- 防突增：**静态限流 + 丢包计数**（两道闸门，非自适应降级、非仅服务端熔断）；
- server 自实现 HEP3 解码（不引第三方库），独立包流 RPC 与现成 Homer 组件均不采用。

## 2. 总架构

```
                    ┌─ agent（sidecar，无 HEP 能力的组件照旧抓包）─┐
  网卡 eth0         │  gopacket 抓包                                │
   │  └─→ SIP/RTP/other 分类 → SipRecord/StreamDelta（不变）
   │                │  + PacketRecord{ts_us, orig_len, data}（新）   │── gRPC Send(Batch) ──┐
   │                │  本地 pcapring 保留（限流丢包的唯一副本）        │                      │
   │                └──────────────────────────┬───────────────────┘                      │
   │                                                                                      ▼
   ├─→ kamailio siptrace.so ──HEP3/UDP 9060──→ server internal/hep 入口 ─→ Runtime.Ingest  │
   │    （capture-id → agent_id/project/env 映射）                                          │
   │                                        ┌─────────────────────────────────────────────┘
   │                                        ▼
   │                              server：SIP/流统计照旧入库分析
   │                              Batch.packets → 服务端 pcapring
   │                              /var/lib/siptrace/pcap/<project>/<env>/<agent>/ring-{0,1}.pcap
   │                                        │
   ▼                                        ▼
  组件原生 HEP                     管理台「证据」页：列 pcap 分片 + 下载
```

两条采集路汇到同一落点 `Runtime.Ingest`，下游分析/规则/拓扑/AI 全部无感。
不变式保持：**hop 一律取服务器认定的上报者身份（agent_id），不信任载荷**。

## 3. server HEP 入口（internal/hep，新包）

### 3.1 协议实现

- UDP 监听 `:9060`（可配）。报文 = `HEP3` 魔数 + 变长 TLV（2B 类型 + 2B 长度 + 载荷）。
  预计 `hep.go`（解析）+ `hepserver.go`（监听/限流/攒批）约 400 行。
- TLV 消费：时间戳（秒 + 微秒）、四元组、Protocol Type、Capture Agent ID、Capture ID、
  Payload；Correlation ID（X-CID）本期不消费。
- **只收 SIP**（ProtoType=1）：Payload 复用 `sip.Parse`；其余类型丢弃并计数。
  rtpengine RTCP-HEP 消费列为后续可选增强。
- UTF-8 清洗点前移修正：`agent.go` 的 toValidUTF8 前提是"wire 生产侧是 agent"；
  HEP 打破该前提，internal/hep 内对 CallID/Method/Raw 等统一 ToValidUTF8。

### 3.2 capture-id 映射与租户

```yaml
hep:
  enabled: true
  listen_addr: :9060          # UDP
  max_msgs_per_sec: 500       # 全局令牌桶限流，超出丢弃并计数
  capture_ids:
    "1": {agent_id: kamailio, project: default, env: default}
```

- capture-id → 三元组一次性给出归属；生产多租户多 capture-id 共用一个监听口。
- 未映射/畸形/超限/非 SIP：静默丢 + 指标
  `siptrace_hep_dgram_total{result=ok|malformed|unknown_cid|non_sip|rate_limited}`，日志限频。
- 攒批与 agent 同口径（满 100 条或 200ms）转成同形批次进 Runtime.Ingest。

### 3.3 实验室切换（只动 kamailio）

- VM `/opt/lab/huawu/lab/kamailio/kamailio.cfg` 追加独立 siptrace 块（211 行 cfg 末尾）：
  loadmodule（模块已在镜像内）、`modparam("siptrace","duplicate_uri","sip:172.20.0.1:9060")`、
  `duplicate_with_hep=3`、`hep_capture_id=1`、`trace_to_database=0`，
  request/reply 路由各加 `sip_trace("d")`；
  **不碰 F3/F4 的 `#FAULT_F*#` 注入行**（fault.sh 用 sed 解注 + restart/recreate，不冲突）。
  重建 kamailio 镜像生效；回滚 = 删除该 cfg 块重建。
- 仓库：新增 `deploy/hep/kamailio-siptrace.inc`（cfg 片段，文档附合并说明）；
  `docker-compose.lab.yml` 注释掉 `agent-kamailio` 服务（留回滚痕迹）；
  `watch-agents.sh` 的 AGENTS 名单去掉 kamailio（6→5）。
- verify.sh：指标探测从 6 agent 改 5；新增 HEP 存活探测（发一条合成 HEP3 包看计数）。
- kamailio 原指标 9103 停止存在（agent 不再跑），文档端口表同步。

**明确不做**：HEP over TCP、HEP 鉴权 TLV、rtpengine RTCP-HEP 消费、payload 压缩。

## 4. agent 包上送 + 双闸门限流

### 4.1 proto 扩展（api/ingest.proto，向后兼容）

```proto
message Batch {
  ...
  repeated PacketRecord packets = 8;   // 新增
}
message PacketRecord {
  int64 ts_us = 1;
  uint32 orig_len = 2;
  bytes data = 3;
}
```

agent 主循环：每个包（写本地环之后、分类之前）追加 `pendingPackets`。
**入批即 copy(data)**——gopacket NoCopy 缓冲会复用，不拷必踩脏内存。
发送阈值：攒满 `packet_batch_bytes`（默认 1MB）或 200ms ticker，随现有 enqueue 语义入队；
`packets_enabled: false` 时零开销。

### 4.2 独立的包发送通道（内存上界扎死）

现有 4096 批队列不能装 1MB 级包批（极端 4GB）。内部分两条队列、一个 sender goroutine
select 双路：

- SIP/流批：现有 queue，语义全不变；
- 包批：`chan *Batch`，容量 = `packets_queue_bytes`(32MB) / packet_batch_bytes(1MB)，
  满即丢整批 + 计数。内存上界 = 通道容量 + 当前批 ≈ 32MB + 1MB。

### 4.3 双闸门静态限流（选定方案）

1. **agent 出口令牌桶** `packets_rate_limit_bytes_sec`（默认 8MB/s）：入包队列前按字节扣
   令牌；不够 → 该包不上送（本地环仍有），`siptrace_agent_packets_total{result=ok|rate_limited|queue_full}`。
2. **server 每 agent 收包限速** `evidence.ingest_rate_limit_bytes_sec`（默认 32MB/s）：
   grpc.go Send 对 packets 字段扣令牌，超出只丢包子，SIP/流统计照常入库；
   `siptrace_evidence_rate_limited_total{agent}`。

设计目标语义：**包的上送尽力而为，信令与诊断结论永不受影响**；两道闸门丢掉的包，
在 agent 本地环被覆盖前都可取证。

## 5. 服务端统一证据

### 5.1 落盘

- grpc.go Send 将 Batch.packets 写服务端 pcapring：
  `evidence.dir(默认 /var/lib/siptrace/pcap)/<project>/<env>/<agent>/ring-{0,1}.pcap`。
  直接复用 internal/pcapring.Ring（零改动），每环 2GB`evidence.ring_bytes` 封顶轮转覆盖。
- 懒建：首个包到达才 New；fd 保护 `evidence.max_open_rings`（默认 16）个活跃环，LRU 关闭
  （WritePacket 同步写，无缓冲丢失风险）。
- 环与配置绑定：server 配置缺 evidence 段时不落盘（packets 字段被忽略）；
  standalone/回放模式不建环。

### 5.2 管理台「证据」页（admin 鉴权内）

- `GET /api/admin/evidence?project&env`：枚举文件系统，列 agent → 2 分片 path/size/mtime；
- `GET /api/admin/evidence/file?project&env&agent&shard=0|1`：下载 pcap。
  **只接受结构化键**，路径拼接收敛在单函数并校验归一化前缀，杜绝目录穿越。
- retention 清理任务把超出保留期的 pcap 一并删除（轮转是主机制，retention 兜底）。

### 5.3 指标

`evidence_written_bytes_total{project,env,agent}`、`evidence_rate_limited_total{agent}`；
agent 侧 packets ok/rate_limited/queue_full 三计数。

## 6. 配置汇总（严格字段校验，全向后兼容，缺省=旧行为）

| 位置 | 新增键 | 默认 |
|---|---|---|
| server.yaml | hep.enabled / listen_addr / max_msgs_per_sec / capture_ids | enabled:false |
| server.yaml | evidence.dir / ring_bytes / ingest_rate_limit_bytes_sec / max_open_rings | /var/lib/siptrace/pcap、2GB、32MB/s、16 |
| agents/*.yaml | packets_enabled / packet_batch_bytes / packets_queue_bytes / packets_rate_limit_bytes_sec | true / 1MB / 32MB / 8MB/s |

## 7. 变更文件

- 新增：`internal/hep/`（hep.go, hepserver.go, hep_test.go）、`deploy/hep/kamailio-siptrace.inc`；
- 修改：`api/ingest.proto` + 重新生成 pb、`internal/server/grpc.go`（packets 落环/限速）、
  `internal/server/runtime.go`（闭包 evidence 管理）、`internal/config/config.go`（hep/evidence/agent 包字段）、
  `internal/agent/agent.go`（pendingPackets/令牌桶/copy）、`internal/agent/grpc_sink.go`（双队列 quiescing）、
  `internal/metrics/`、`internal/web/`（证据页路由 + admin 权限内）、
  `deploy/docker/docker-compose.lab.yml`（注释 agent-kamailio）、`deploy/docker/watch-agents.sh`（名单去 kamailio）、
  `deploy/docker/config/`（server.yaml + 5 份 agent yaml 增字段）、docs（05 部署、06 拓扑根因、新增 07 HEP 与证据）、verify.sh。

## 8. 测试与验收

- 单测：HEP3 解码全 TLV/畸形/截断、映射与租户校验、令牌桶边界、包批 copy 语义
  （改写原缓冲断言批内容不变）、proto round-trip、LRU 关环、目录穿越防护、config 校验。
- 实验室端到端：
  1. 基线通话经 HEP 反映到列表/详情（hop=kamailio）；
  2. F1-F7 全量复跑，kamailio 观测点结论与 M4~M7 记录逐条等价
     （消息/时序/R-HOP-02 组件段等）；
  3. 6→5 sidecar，watchdog 正常；9103 指标消失；
  4. 证据页下载含 F1 时段的分片，Wireshark 可读；
  5. 限流演练：agent 限速调极低 → rate_limited 升起、SIP 结论不受影响、
     本地环仍可取证。
- 回归：go vet、go test -race ./...；web/dist 不需重建（无新前端依赖）。

## 9. 风险与缓解

| 风险 | 缓解 |
|---|---|
| siptrace duplicate 放大 kamailio CPU | 实验室流量极小；生产启用前压测；只用 duplicate 不开 DB 模式 |
| HEP 与 agent 同组件双开双计 | 实验室只切一处；文档明令二选一；server 按 (call_id, ts, src_ip) 去重兜底切换窗口 |
| 包上送拖垮生产网络/内存 | 双闸门 + 上界扎死的 32MB 队列 + packets_enabled 一键关 |
| 服务端磁盘占满（C 盘红线教训） | 2GB/agent 轮转封顶 + max_open_rings + retention 扫 pcap 兜底 + 证据页 size 可视 |
| HEP3 无鉴权 UDP 9060 暴露 | 实验室 172.20/21 内网；生产文档明示防火墙限制；auth TLV 明确不做 |
| 老 server 收到 packets 字段 | protobuf 未知字段忽略，不报错不落盘；双向兼容成立 |

## 10. 验收定义（M8 完成口径）

HEP 与抓包两条采集路并存、同一诊断管线；agent 包级证据全部汇到服务端统一保存且受双闸门
保护；实验室 kamailio 完成 HEP 切换且 F1-F7 结论等价；证据页可下载可读。
