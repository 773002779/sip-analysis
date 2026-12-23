# 08 · M8：HEP 双采集、agent 包上送与服务端统一证据

M8 交付三块能力（设计规格见
[specs/2026-12-22-hep-dual-ingest-packet-upload-design.md](superpowers/specs/2026-12-22-hep-dual-ingest-packet-upload-design.md)）：

1. **server HEP3 采集入口**（`internal/hep`）：原生支持 HEP 的组件
   （kamailio 信令、rtpengine RTCP）直接外发到 server，不再部署 sidecar agent；
2. **agent 原始包上送**：必须用 agent 抓包的场景，原始包实时上送服务端统一保存
   （双闸门限流，本地证据环兜底）；
3. **服务端统一证据**：上送包按 `<dir>/<project>/<env>/<agent>/ring-{0,1}.pcap`
   落盘，管理台「证据」枚举/下载分片、按 Call-ID 导出单通话 pcap。

采集模型定为企业双路并行：**能原生 HEP 的组件优先 HEP；拿不到 HEP 或需包级
媒体证据的位置保留 agent。单组件二选一防双计。**

## 1. server HEP 入口（internal/hep）

### 1.1 协议与消费范围

- UDP 监听 `hep.listen_addr`（默认 `:9060`）；报文 = `HEP3` 魔数 + 变长 chunk。
- **chunk 头双布局兼容**（按首块自动探测，实验室实测 kamailio 5.8.8 输出 6B 布局）：
  - Homer 标准（Homer capture / rtpengine `--homer` 出口）：`type(2B) + length(2B)`，
    类型号 6/7=时间戳、8..15=四元组、19=capture-id、22=payload；
  - kamailio siptrace 变体：`vendor(2B) + type(2B) + length(2B)`（vendor 恒 0），
    类型号 1=family、3/4=IPv4、7/8=端口、9/10=时间戳、11=ProtoType、12=capture-id、
    15=payload（编号来自 `sipcapture/hep.h`，与标准不同，server 归一化后统一处理）。
- 消费字段：时间戳、四元组、协议族/协议、capture agent id、capture id、payload。
- **ProtoType 分流**：`1`=SIP（复用 `sip.Parse`，server 侧 ToValidUTF8）、
  `5`=RTCP（解析 SR/RR 报告块 → StreamDelta）；其余类型丢弃并计数
  （`siptrace_hep_dgram_total{result=non_sip}`）。
- 明确不做：HEP over TCP/TLS、鉴权 TLV、payload 压缩、XR MOS 落库。

#### kamailio siptrace 接线实测要点（2026-12-24，192.168.21.144）

1. **`sip_trace("d")` 是错的**——1 参数版首参是 dup URI 而不是 trace 类型，
   运行时按 URI 解析 "d" 报 `bad dup uri`。正确写法：3 参数
   `sip_trace("d", "", "m")`（dest 用 modparam 的语义下首参必须给个会被
   `is_null_pv` 兜底的值——实测传 "d" 让 dest 直接用 modparam duplicate_uri，
   第三参 `m`=只 trace 当前消息；`d`=dup uri 参数值不参与 URI 解析）。
2. **必须 `hep_mode_on=1`**——否则 duplicate 走 plain SIP 转发而不是 HEP 封装。
3. **`duplicate_with_hep` 参数不存在**（kamailio 5.8.8）——HEP 版本由
   `hep_version 3` 控制，capture-id 由 `hep_capture_id` 控制。
4. cfg 是 **COPY 进镜像** 的（非挂载）：改完 cfg 必须
   `docker compose build kamailio && docker compose up -d kamailio`。
5. loadmodule/modparam 必须放在 cfg **头部 loadmodule 区**（调用之前），
   放文件尾会启动失败 `unknown command, missing loadmodule?`。

### 1.2 capture-id 映射与租户

```yaml
hep:
  enabled: true
  listen_addr: :9060
  max_msgs_per_sec: 500       # 全局令牌桶；超出丢弃并计数（rate_limited）
  capture_ids:
    "1": {agent_id: kamailio, project: default, env: default}
    "2": {agent_id: rtpengine, project: default, env: default}
```

- capture-id → 三元组一次性给出归属；agent_id 即 hop（不信任载荷）。
- 未映射（unknown_cid）/畸形（malformed）/超限（rate_limited）静默丢 + 指标，
  日志限频每秒一条。
- 攒批与 agent 同口径：满 100 条或 200ms；**每租户独立缓冲**，多 capture-id
  异租户共用一个监听口时互不混淆。

#### 1.2a HEP 上报如何按项目区分（多租户部署指引）

HEP 协议本身没有租户概念，siptrace 模块只带一个 `hep_capture_id` 整数——
**项目/环境的区分完全靠 server 侧 `hep.capture_ids` 的静态映射**：

1. **每个（集群×环境）分配独立的 capture-id**。例如两套环境共用一个 server：

   ```yaml
   hep:
     capture_ids:
       "101": {agent_id: kamailio, project: projA, env: prod}
       "102": {agent_id: rtpengine, project: projA, env: prod}
       "201": {agent_id: kamailio, project: projB, env: prod}
       "202": {agent_id: rtpengine, project: projB, env: prod}
   ```

   生产集群 A 的 kamailio 配 `hep_capture_id=101`，集群 B 配 `201`；
   同一 server 的 UDP :9060 按 capture-id 把每包归属到
   `(project, env, agent_id=hop)`——落库、hop 链、诊断、知识库、自定义规则
   全部按租户隔离，与 agent 上报同一语义。

2. **一个 capture-id 只属于一个租户**：`hep_capture_id` 在组件侧只有一个值，
   该组件发出的全部 HEP 报文都归属这个映射。同一组件要换租户 = 改组件侧
   capture-id + server 侧映射，两处同步改。

3. **不同租户的 agent_id 可以同名**（如两个环境都叫 kamailio）——归属是
   `(project, env, agent_id)` 三元组，互不覆盖；与 M7 的 agent 租户规则一致。

4. **与 sidecar agent 混布时**：同一 server 既收 agent gRPC（批次自带
   project/env 字段）又收 HEP（靠 capture_ids 映射），两条路落同一套租户
   校验与隔离逻辑；单组件二选一的防双计纪律不变。

5. **防串扰兜底**：映射外/未配置的 capture-id 直接丢弃并计
   `siptrace_hep_dgram_total{result="unknown_cid"}`，不会落进任何租户。

### 1.3 RTCP-HEP（rtpengine 媒体统计）

#### 1.3a rtpengine 的 payload 实际是 JSON（实测修正）

抓包实测（rtpengine 10.5.3，`--homer 172.20.0.1:9060 --homer-id 2`）：ProtoType=5
的 payload **不是标准 RTCP 复合包，而是 JSON 文本**：

```json
{"sender_information":{"ntp_timestamp_sec":...,"packets":192,"octets":30720},
 "ssrc":2536428195,"type":200,"report_count":1,
 "report_blocks":[{"source_ssrc":2015314852,"highest_seq_no":29814,
                   "fraction_lost":1,"ia_jitter":13,"packets_lost":1,"lsr":0,"dlsr":0}],
 "sdes_report_count":1}
```

server 按「先 JSON、后二进制 RTCP」双路径解析：JSON 的 `sender_information.packets`
映射 SenderPackets、`report_blocks[].source_ssrc/fraction_lost/packets_lost/ia_jitter`
映射报告块（ia_jitter 即 ms 抖动）。标准 RTCP SR/RR/XR 二进制解析保留为兜底
（Homer capture 生态兼容）。XR 的 MOS 规格明确不落库。

- RTCP 无 call_id：归属完全按 capture-id（agent_id=rtpengine）+ 四元组 + SSRC，
  走现有 hop 流表路径入库（`rtp_hop_streams.src='hep'`）。
- **防双计（last-writer-wins）**：同一条流可能同时有 agent 包级统计与 RTCP
  统计两个来源。`rtp_hop_streams` 新增 `src` 来源标记列（M8 迁移，幂等），
  流表累加语义改为——同来源累加（原行为），**异来源整体替换该键累计值**
  （RTCP 报的是周期性累计值，叠加必双计）。切换窗口内旧 agent 增量被 RTCP
  覆盖，最终值正确；单一来源时退化为普通累加，与 M8 之前行为一致。

#### 1.3b rtpengine 中继展示行的已知问题（M8.1 遗留）

rtpengine RTCP 报告的端口与 SDP 协商端口系统性错位 ±1（上下游奇偶端口），
且最后一包 RTCP 常在通话挂断后才到达（上报周期数秒 + 收尾 idle 10s 竞态）。
已实现端口 ±2 容差匹配（`touchesLegsRelaxed`）与 pending 重试
（`markDirtyAt` +20s 幂等重收尾），Go 单测重放实测数据命中；端到端的展示行
仍偶发缺行，留待 M8.1 时序修正。**不影响诊断结论**（结论段由 hop 流表驱动）。

### 1.4 实验室切换（6→4 sidecar）

- **kamailio**：`deploy/hep/kamailio-siptrace.inc`（siptrace.so duplicate →
  `sip:172.20.0.1:9060`，hep_capture_id=1）；不碰 fault.sh 的 `#FAULT_F*#`
  注入行。回滚 = 删 cfg 块重建镜像。
- **rtpengine**：容器启动参数加 `--homer 172.20.0.1:9060 --homer-protocol udp
  --homer-id 2` 后 recreate（见 `deploy/hep/rtpengine-homer.txt`）。
- compose 注释 `agent-kamailio`/`agent-rtpengine`（留回滚痕迹）；watch-agents
  名单 6→4；9103/9105 指标停止存在。

## 2. agent 包上送与双闸门

### 2.1 批次扩展

`api/ingest.proto` 新增 `PacketRecord{ts_us, orig_len, data}` 与
`Batch.packets`（字段 8，向后兼容：旧 server 收到未知字段忽略）。agent 主循环
每个包（写本地环之后、分类之前）追加包批——**入批即 copy**（gopacket NoCopy
缓冲会复用，不拷必踩脏内存，单测断言）。

### 2.2 独立包通道与内存上界

- SIP/流批走现有 4096 批队列，语义不变；包批走**独立通道**，容量 =
  `packets_queue_bytes`(32MB 默认) / `packet_batch_bytes`(1MB 默认)，
  满即丢整批 + 计数（`queue_full`）。内存上界 ≈ 32MB + 1MB，扎死。
- 发送阈值：攒满 1MB 或 200ms ticker；发送 goroutine 双路 select，包批失败
  重试不连累信令送达。
- `packets_enabled: false` 一键关闭（零开销）。

### 2.3 双闸门静态限流

1. **agent 出口令牌桶** `packets_rate_limit_bytes_sec`（默认 8MB/s）：按字节扣
   令牌，不足该包不上送（本地环保留），
   `siptrace_agent_packets_total{result=ok|rate_limited|queue_full}`；
2. **server 每 agent 收包限速** `evidence.ingest_rate_limit_bytes_sec`
   （默认 32MB/s）：超出只丢包，SIP/流统计照常入库并 Ack，
   `siptrace_evidence_rate_limited_total{agent}`。

设计语义：**包的上送尽力而为，信令与诊断结论永不受影响**；两道闸门丢掉的
包，在 agent 本地环被覆盖前都可取证。

## 3. 服务端统一证据

### 3.1 落盘

- `grpc.go` Send 将 `Batch.packets` 写服务端证据环：
  `evidence.dir/<project>/<env>/<agent>/ring-{0,1}.pcap`（复用 pcapring.Ring，
  每环 `evidence.ring_bytes` 2GB 封顶轮转覆盖）。
- 懒建：首包到达才建环；fd 保护 `evidence.max_open_rings`（默认 16），
  LRU 关闭（WritePacket 同步写，无缓冲丢失风险）。
- 环与配置绑定：server 配置缺 `evidence` 段（默认）不落盘，`packets` 字段被
  忽略；standalone/回放不建环。
- 维护协程保留清理时顺带删除空壳 agent 目录（轮转是主保留机制，此项兜底）。

### 3.2 管理台「证据」API（admin 会话内）

| 接口 | 说明 |
|---|---|
| `GET /api/admin/evidence?project=&env=` | 枚举 agent → 两分片（name/size/mtime），按租户收口 |
| `GET /api/admin/evidence/file?project&env&agent&shard=0\|1` | 下载 pcap 分片（结构化键 + 归一化前缀校验，杜绝目录穿越） |
| `GET /api/admin/evidence/call?call_id=&agent=` | **单通话 pcap 导出**：按首末信令时间窗（±30s）+ 端点 IP 集合（信令四元组 + SDP 媒体地址）过滤分片包，命中包重写进响应（响应头 `X-Siptrace-Matched` = 命中包数） |

导出命中包在内存缓冲后统一写出（单通话命中包小），保证
`X-Siptrace-Matched` 与 `Content-Disposition` 在首字节前提交。

### 3.3 指标

| 指标 | 类型 | 含义 |
|---|---|---|
| `siptrace_hep_dgram_total{result}` | counter | HEP 报文处理结果（ok/malformed/unknown_cid/non_sip/rtcp_ok/rtcp_bad/rate_limited） |
| `siptrace_agent_packets_total{result}` | counter | agent 包上送结果（ok/rate_limited/queue_full） |
| `siptrace_evidence_written_bytes_total{project,env,agent}` | counter | 服务端证据环写入字节累计 |
| `siptrace_evidence_rate_limited_total{agent}` | counter | server 侧限流丢弃字节 |

## 4. 配置汇总（严格校验，全向后兼容，缺省 = 旧行为）

| 位置 | 新增键 | 默认 |
|---|---|---|
| server.yaml | `hep.enabled/listen_addr/max_msgs_per_sec/capture_ids` | enabled:false（入口不启动） |
| server.yaml | `evidence.dir/ring_bytes/ingest_rate_limit_bytes_sec/max_open_rings` | 未配置 = 不落盘（配置了 dir 则 2GB/32MB·s/16） |
| agents/*.yaml | `packets_enabled/packet_batch_bytes/packets_queue_bytes/packets_rate_limit_bytes_sec` | true/1MB/32MB/8MB·s |

## 5. 验收清单（实验室落地时逐项核对）

### 5.1 实测结果（2026-12-24，192.168.21.144，代码含双布局修复 build9）

| 项 | 结果 | 证据 |
|---|---|---|
| VM 上编译 + 单测 | ✅ | 容器内 `go test ./internal/{hep,store,agent,server,web}` 全绿 |
| M8 server 启动 | ✅ | 横幅 `HEP 入口：UDP :9060（capture-id 2 个，限速 500/s）` |
| 6→4 sidecar | ✅ | ua-a/freeswitch/natsim/ua-b 在跑；9103/9105 消失 |
| agent 包上送落盘 | ✅ | `siptrace_evidence_written_bytes_total` 四 agent 持续增长 |
| 基线通话经 kamailio HEP | ✅ | 双腿 hop 链含 kamailio（6~7 条消息，方向正确）；`hep_dgram{ok}` 增长 |
| RTCP-HEP（rtpengine） | ✅* | `rtcp_ok` 增长、hop 流表出现 `src=hep` 的 rtpengine 行（含 packets/lost/jitter）；**rtpengine 的 payload 是 JSON-over-HEP（见 §1.3a），已实现解析** |
| 防双计（LWW） | ✅ | hop 流表行带 `src` 标记；同键异来源整体替换（单测 + 线上行为一致） |
| F1 复跑 | ✅ | R-MEDIA-03 严重、结论段 `rtpengine→ua-b`、B 腿组内同步、A 腿 hop 正常 |
| 证据页 API | ✅ | 未登录 401；枚举 4 agent 分片；分片下载 200（pcap 头校验通过）；穿越/坏 shard 400 |
| 单通话 pcap 导出 | ✅ | 新通话导出 66 包 43KB，`X-Siptrace-Matched: 66`、`Content-Disposition` 正确；未知通话 404 |
| 限流演练 | ✅ | ua-a 出口压到 1B/s → `agent_packets_total{result="rate_limited"}=7` 升起；恢复后正常；信令结论全程不受影响 |

\* **遗留一例（M8.1）：rtpengine 中继展示行未进通话详情**。RTCP-HEP 数据链路
（解析、hop 流表入库、LWW）全部验证通过，但详情页 `streams` 里 hop=rtpengine
的展示行依赖 `appendRelayViews` 的腿端点匹配（ip:port 精确），而 rtpengine
RTCP 报告的端口与 SDP 协商端口系统性错位（±1，rtpengine 上下游奇偶端口的已知
行为）。已实现 `touchesLegsRelaxed`（IP 相同 + 端口差 ≤2）与收尾竞态的
pending 重试（markDirtyAt +20s），Go 单测重放实际数据命中，但实验室端到端
matched 仍为 0（竞态窗口比预期更深：最后一包 RTCP 在收尾之后才 flush）。
**不影响诊断正确性**（F1 结论段由 hop 流表数据驱动且已验证），留待 M8.1
补一次「通话结束后延迟拉取」的时序修正。

### 5.2 kamailio 接线的五个实测坑（详见 §1.1 的要点列表）

`trace_on=1`（默认关闭 → sip_trace 全部静默跳过）、`hep_mode_on=1`、
`sip_trace("d")` 单参数形式是错的（dest 参数被当 URI 解析）、cfg 是 COPY
进镜像的（改完必须 rebuild）、loadmodule 必须在路由调用之前。

### 5.3 验收环境备注

- 管理台 admin 密码为验收临时重置（`m8-accept-2026`），**验收后请在管理台改回强密码**。
- `docker logs siptrace-server` 中的 HEP/evidence 指标与 `/metrics` 一致。

## 6. 单测覆盖（本仓库内已验证）

- HEP3 解码：全 TLV/畸形（魔数/长度<4/截断/越界）/无 payload/未知类型跳过/
  IPv6 四元组；
- RTCP：SR（sender info + 报告块逐字段）、RR、坏包（版本错/截断/纯 SDES）；
- hepserver：SIP/RTCP 端到端 UDP 入库（真实 socket）、capture-id 租户隔离、
  未知 cid/坏报文/不支持类型拒绝、限流生效、GBK 字节 UTF-8 规整；
- last-writer-wins：同来源累加、异来源整体替换、空 src 回落 agent；
- agent 包路径：包批与 SIP 批分离不混装、copy 语义（复用缓冲不踩脏）、
  限流丢包计数且信令不受影响、packets_enabled=false 零开销、本地环保留
  限流丢包；
- 证据：落盘分片位置、未配置忽略、限速、LRU 关环重建、目录穿越拒绝、
  单通话导出（时间窗 + 端点过滤精确命中 1 包、`X-Siptrace-Matched`、
  未知通话 404、未启用 501）；
- config：agent 包字段默认/禁用/负数拒绝、hep 默认值与 capture-id 校验、
  evidence 默认值。
