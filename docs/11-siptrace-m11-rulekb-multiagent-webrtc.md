# 11 · M11：诊断规则知识库合并、单 Agent 多组件分流上报与 WebRTC/软电话接入方案

M11 完成三项架构与体验升级：
1. 将原「知识库」与「诊断规则」合并为统一的 **「诊断规则知识库」**，采用全量两层继承（全局默认 → 项目默认继承、覆盖定制/停用、恢复继承、单独新增）；
2. 突破「1 组件 = 1 agent_id」限制，实现 **单主机单 Agent 自动识别多组件、按组件分流采集上报**，并在「环境组件」页清晰呈现 Agent ↔ 组件的双向绑定关系与心跳热下发；
3. 落地浏览器 WebRTC 软电话零安装遥测接收端（`POST /api/ingest/webrtc`）与前端轻探针示例（`web/examples/siptrace-webrtc-probe.js`），并沉淀无管理员权限场景下 **浏览器 WebRTC + 闭源 Windows 软电话** 的完整生产接入方案。

---

## 一、诊断规则知识库（全量继承 + 项目覆盖启停）

### 1.1 统一数据模型与两层继承
- `internal/store/schema.go` & `migrate_m11.go`：`kb_entries` 扩展 `builtin_id`、`title`、`category`、`severity`、`problem`、`enabled`、`condition_text`、`explanation`、`advice`、`updated_at`，并建立唯一部分索引 `idx_kb_proj_builtin(project, builtin_id) WHERE builtin_id <> ''`。
- `internal/store/rule_kb.go`：`ListRuleKnowledge(project)` 将 21 条内置规则基线（`internal/rules/catalog.go`）、全局覆盖/全局案例（`__global__`）与项目覆盖/项目新增案例合并输出：
  - **全局层（`__global__`，仅超级管理员）**：可直接维护全局默认覆盖（覆盖 21 条内置规则或新增全局通用案例），对所有项目默认生效；
  - **项目层**：默认继承全部 21 条内置规则与全局案例；对任意继承条目点击「覆盖定制」即可修改级别、是否判为故障、自然语言条件/影响说明/根因结论/排查建议，或**在本项目停用**；删除覆盖行即「恢复继承全局」；
  - **实时命中计数**：内置规则直接按 `diagnoses` 表聚合真实触发次数，症状案例统计 `kb_entries.hit_count`。

### 1.2 运行时诊断联动生效
- `internal/rules/engine.go`：`Input` 新增 `BuiltinOverrides map[string]BuiltinOverride`，`Evaluate` 遇到当前项目已停用的内置规则直接跳过评估，遇到级别/故障判定/根因覆盖时实时应用覆盖值；
- `internal/store/kb.go`：`KBByFingerprintEffective` 遵循项目优先原则——若项目层主动停用某全局案例指纹，则直接屏蔽不再回落全局；
- 管理台导航将原「知识库」「诊断规则」合并为单一标签 **「规则知识库」**（`web/src/views/admin/RuleKBTab.vue`），通话反馈页（`FeedbackTab.vue`）同步沉淀至本项目规则知识库。

---

## 二、单主机单 Agent 按组件分别识别采集上报与关系管理

### 2.1 架构原理
- **多网卡抓包**：`internal/capture/capture_linux.go` & `multi.go` 支持 `iface: any`（Linux `libpcap` 伪网卡，一步抓全宿主机全部物理网卡、VLAN 与 Docker 网桥）或逗号分隔多网卡（如 `eth0,eth1` 并发聚合）。
- **精细化多组件自识别（`internal/agent/discover.go`）**：
  - Linux 宿主机/共享 PID：通过 `/proc/<pid>/fd` socket inode 关联 `/proc/net/{udp,tcp}{,6}` 并解析命令行参数（如 `kamailio -l udp:...`、`rtpengine --interface=...`），精确拆分同主机上的每个 VoIP 组件及其 `(IP, SIP端口, RTP端口)`；
  - 隔离 PID 命名空间（Docker sidecar）：按精确绑定 IP 与端口特征识别多组件。
- **按组件分流路由器（`internal/agent/router.go`）**：
  - 优先级：`控制台经 HeartbeatAck.AssignedComponents 热下发的绑定规则` > `Agent 本地 YAML components` > `启动自识别具名组件`；
  - **SIP 分流**：优先按 `(dst_ip, dst_port)` 匹配（同 IP 上 `kamailio:5060` 与 `freeswitch:5080` 精确分离，且与时间流 `to = NodeName(hop)` 语义一致）；外发流量按 `(src_ip, src_port)` 匹配；
  - **RTP 分流**：每个组件独立维护 `rtp.Table`，上报 `StreamDelta.Component` 携带各自组件名（`hop`）。
- **协议与服务端落库（`api/ingest.proto`、`internal/server/grpc.go`、`runtime.go`、`finalize.go`）**：
  - `SipRecord.component` / `StreamDelta.component` 携带逻辑组件名作为 `hop`，`Batch.agent_id` 保留物理采集器身份；旧版单组件 Agent（`component=""`）自动回落 `agent_id` 100% 兼容；
  - 新增 `agent_components` 表持久化 Agent ↔ 组件多对多绑定；`component_candidates` 升级为 `(project, env, candidate_key)` 主键，支持同主机同 IP 多端口组件同时入候选；
  - `correlate`、`appendRelayViews`、`mediaHops`、`coverageOf` 与 `coverageView` 统一基于在线 Agent 绑定的全部组件名计算，单 Agent 托管多组件时中继视图与覆盖度完全准确。

### 2.2 单主机多组件单 Agent 部署配置示例
```yaml
agent_id: host-voip-01
project: default
env: prod
server_addr: 10.0.0.10:9090
iface: any                  # 一键监听宿主机全部物理网卡/Docker网桥/VLAN
bpf: "udp and (portrange 5060-5090 or portrange 10000-65535)"
sip_ports: [5060, 5080]
heartbeat_interval_sec: 15
```
部署后在控制台「环境组件 → 采集点」即可看到该 Agent 及其识别出的全部组件；点击「配置采集组件」可维护每个组件的名称、角色、绑定 IP 与 SIP 端口，保存后 15 秒内经心跳热下发生效，无需登录主机改配置或重启。

---

## 三、生产环境软电话（浏览器 WebRTC + 闭源 Windows 软电话，无管理员权限）接入方案

### 3.1 浏览器内置 WebRTC 软电话（零安装、免管理员权限，已内置服务端接收端）
- **服务端配置（`server.yaml`）**：
```yaml
webrtc:
  enabled: true
  allowed_origins:
    - "https://softphone.example.com"
  tokens:
    - name: seat-web-app
      token: "<强随机Token>"
      project: default
      env: prod
```
- **前端探针接入（`web/examples/siptrace-webrtc-probe.js`）**：
  - 纯 JS 约 150 行，零外部依赖，随网页加载生效，不碰操作系统驱动；
  - 挂钩 JsSIP / SIP.js 会话收集明文 SIP 报文；
  - 通话中每 5 秒 + 挂断瞬间调用浏览器原生 `RTCPeerConnection.getStats()` 采集下行收包/丢包/抖动/`audioLevel`/`concealedSamples`（PLC 补包卡顿）、上行发包、RTCP RR 往返时延（RTT）、ICE 候选类型（`host`/`srflx`/`relay`）以及麦克风静音状态；
  - 通过 `fetch(..., { keepalive: true })` + 挂断 `navigator.sendBeacon` 兜底上报至 `POST /api/ingest/webrtc`（`Authorization: Bearer <token>`）；
  - 服务端写入 `signaling_msgs`、`rtp_hop_streams(src="webrtc")` 与 `webrtc_telemetry` 事件，通话详情页直接展示端侧遥测摘要并与服务端腿自动关联分析。

### 3.2 闭源第三方 Windows 软电话（无源码、无管理员权限、禁装 Npcap）
在无管理员权限的 Windows 终端上，操作系统安全机制禁止普通用户进程抓底层网卡原始包或安装 Npcap 驱动，生产环境推荐采用**「网络/服务端主路全覆盖 + 终端用户态轻量辅助」**组合方案：

1. **主路 1（首选，零终端部署）：核心网元原生 HEP3 直报**
   - 在 Kamailio / OpenSIPS / FreeSWITCH / RTPengine / SBC 上开启 HEP3 直报 siptrace UDP `:9060`；
   - 媒体策略强制 RTP 经 RTPengine / SBC 锚定转发（禁用终端间 P2P 旁路），即可在服务端完整捕获全部 SIP 信令与逐包 RTP 丢包/抖动/乱序，员工 PC 零安装、零管理员权限。
2. **主路 2（老旧网元/不支持 HEP3）：核心交换机 SPAN 镜像 + Linux 旁路探针**
   - 在汇聚/核心交换机将语音 VLAN 或 SBC/媒体网关端口流量镜像（SPAN/RSPAN）至一台独立 Linux 探针机运行 `siptrace agent`（`iface: eth1`），单台探针覆盖全网终端。
3. **终端辅助（按需，纯用户态绿色免安装，无需管理员权限）**
   - 当需要区分「坐席本机声卡/耳机/麦克风故障」与「网络侧故障」时，在闭源软电话（如 MicroSIP / Linphone / 商用软电话）开启本地 SIP/呼叫日志，运行 `scripts/siptrace-win-probe.ps1`（纯用户态 PowerShell，无需任何驱动或管理员权限），增量 `tail` 日志解析 SIP 并上报（详见 3.3）。

### 3.3 无管理员权限 PowerShell 探针（桌面软电话日志 + 浏览器 WebRTC 自动注入）
两款 Windows 探针均以**标准用户权限**运行、单文件绿色拷贝即用（Windows 10/11 自带 PowerShell 5.1 即可，无需安装任何依赖），上报复用现有 `POST /api/ingest/webrtc` 接口（Bearer Token 鉴权、租户绑定），服务端零改动。

#### 3.3.1 `scripts/siptrace-win-probe.ps1`：Windows 桌面软电话 + 终端侧遥测
- **能力**：
  1. 自动发现并增量监听常见桌面软电话在用户目录下的日志（MicroSIP / Linphone / Zoiper / 3CX / Bria / CounterPath / PhonerLite / tSIP，或 `-LogPaths` 自定义路径），解析明文 SIP（`INVITE/200 OK/BYE/4xx/5xx` 等）并按 `Call-ID` 归组上报；
  2. 通话期间周期采集终端状态并写入 `webrtc_telemetry` 事件：Windows Core Audio 默认麦克风/扬声器设备名、麦克风静音与音量（纯用户态 COM `IMMDeviceEnumerator`/`IAudioEndpointVolume`）、Wi-Fi SSID/信号/速率、VPN 适配器与默认路由变化、软电话进程与活跃 UDP 端口、本机到 SIP 服务器 RTT 与服务端时钟偏差；
  3. 全程 `FileShare.ReadWrite|Delete` 读取日志，不锁软电话写入；`OPTIONS` 等注册类噪音默认过滤；BYE/CANCEL 后自动重置等待下一通。
- **用法**：
```powershell
# 常驻采集（自动发现软电话日志；Ctrl+C 退出）
powershell -ExecutionPolicy Bypass -File .\siptrace-win-probe.ps1 `
    -ServerUrl http://192.168.21.144:8080 -Token <WebRTC-Token> -ClientId win-seat-1001

# 指定日志文件与 SIP 服务器 IP；-Once 单次上报；-TestOnly 本机能力自检（不上报）
powershell -ExecutionPolicy Bypass -File .\siptrace-win-probe.ps1 `
    -ServerUrl http://192.168.21.144:8080 -Token <WebRTC-Token> `
    -LogPaths "$env:APPDATA\MicroSIP\MicroSIP.log" -SipServerIP 10.0.0.10
```
- **实验室已验证**：解析 INVITE/200 OK/BYE 三条日志内 SIP 上报（`accepted=3`），服务端通话自动收尾为 `ended`，遥测事件携带 `spk=扬声器 (...) | SSID=... Signal=100% Radio=802.11ac Rx=286.8Mbps`。

#### 3.3.2 `scripts/siptrace-webrtc-edge-probe.ps1`：浏览器 WebRTC 软电话 CDP 自动注入
不打开 F12、不改软电话网页源码，以标准用户权限启动一个**独立的 Edge/Chrome 调试实例**（仅本机回环 `127.0.0.1` 监听 DevTools 端口，使用独立 profile 目录不碰原浏览器数据），并通过 .NET `ClientWebSocket` 连接 CDP，把 `web/examples/siptrace-webrtc-probe.js` 的自动挂钩（旁路 WebSocket 提取 SIP over WSS + 代理 `RTCPeerConnection` 周期 `getStats()`）**自动注入**到软电话页面；页面刷新或新开标签页自动重新注入。
```powershell
# 自动拉起独立 Edge 打开软电话并注入探针
powershell -ExecutionPolicy Bypass -File .\siptrace-webrtc-edge-probe.ps1 `
    -TargetUrl "https://softphone.example.com" `
    -ServerUrl http://192.168.21.144:8080 -Token <WebRTC-Token> -ClientId webrtc-1001

# 附着到已带 --remote-debugging-port=9222 的浏览器，仅注入 URL 匹配 softphone 的标签页
powershell -ExecutionPolicy Bypass -File .\siptrace-webrtc-edge-probe.ps1 -AttachOnly -UrlPattern "softphone" `
    -ServerUrl http://192.168.21.144:8080 -Token <WebRTC-Token>
```
- **实验室已验证**：CDP 注入后页面内 `__siptraceAutoInstalled=true`、`WebSocket→PWS`、`RTCPeerConnection→PPC`；在注入页面内真实建立 loopback `RTCPeerConnection`（`connectionState=connected`）并发送 INVITE/BYE，通话与端侧遥测自动上报入库。
- **安全提示**：调试端口仅绑定 `127.0.0.1`，关闭脚本后浏览器实例可继续使用；生产建议按坐席分发独立 Token 并定期轮换。
