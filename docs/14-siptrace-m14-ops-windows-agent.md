# 14 - M14：AI 手动化 + 运维说明 + Windows pktmon 抓包 Agent

M13 复盘后的四项跟进：skill 升级未生效的根因（M13 未部署，见 docs/13 §6）、
AI 自动触发默认关闭、agent 镜像体积说明、Windows 网络层抓包采集 agent。

## 1. AI 自动触发默认 manual（通话完成不再自动送 AI）

- 需求：通话完成后只用内置规则判定，AI 诊断由人在详情页「深度诊断」发起。
- 实现：`ai.trigger` 的**默认值**从 `uncovered` 改为 `manual`
  （`internal/config/config.go` setDefaults）——`AutoEnqueue` 的 `case "manual"`
  直接 return，收尾侧不再自动入队；手动路径 `POST /api/calls/{id}/analyze`
  不看 trigger，完全不受影响。
- 兼容性：**已显式配置** trigger（server.yaml 或管理台覆盖，settings 表）的
  部署不受影响；只有未配置的部署行为变化。
- 配套：`deploy/docker/config/server.yaml` 注释掉 `trigger: uncovered`（回落
  新默认）；管理台回显缺省同步改（`web/src/adminModel.js`），选项文案改为
  「仅手动（通话完成不自动诊断）」。
- 测试：`TestAITriggerDefaultManual`（config 默认值）、前端
  `settingsToForm` 缺省断言更新，44 项 node 测试全绿。

## 2. skill Bootstrap 可观测性

- M13 初版在「global 当前版本内容缺失（数据损坏）」与「人工定制」两个分支
  静默 return；现各打一行日志（含版本号），启动日志即可确认升级走了哪个
  分支（`skill Bootstrap 跳过升级：…`）。

## 3. agent 镜像为何与 server 一样大（docs/05 §4.1）

- 实测 server 107MB / agent 112MB：共用 `debian:bookworm-slim` 基础（~75MB）
  + 各自入口二进制（~25-30MB）；agent 多出 ~10MB 是 libpcap.so 闭包
  （libdbus/libsystemd 等 8 库，CGO 抓包必需）。
- 二进制层面 `cmd/siptrace-agent` 与 `cmd/siptrace-server` 共享 `internal/app`
  链接（入口仅做子命令白名单），角色分离镜像不再互相携带，但基础层占比
  决定了体积接近。
- 极限瘦身（scratch 基础 ~40MB）需放弃 shell/curl 排障，按需再做。

## 4. Windows pktmon 抓包 Agent（scripts/siptrace-win-agent.ps1）

### 4.1 定位与形态

- Windows 网络层抓包采集 agent，与 Linux gRPC agent 功能对齐（抓 SIP/RTP →
  解析 → 批量上报 → 组件归属），上报走已有 `POST /api/ingest/webrtc`
  （clientId 作 hop，服务端 `sip.Parse` 解析 raw），Token 用 server.yaml
  `webrtc.tokens`。
- 抓包引擎为 Windows 10 1809+ / Win11 **自带** pktmon——零安装、零第三方
  依赖；非实时窗口模式（ETL 攒批 → stop → etl2pcapng → 解析 → 上报 → 再
  start，默认 5s 窗口）。

### 4.2 权限模型（明确注明）

- **抓包路径需要管理员**，涉及命令（均为系统自带 pktmon）：
  `pktmon filter add/remove`、`pktmon start --capture`、`pktmon stop`、
  `pktmon etl2pcapng`（子命令需 Win10 2004+/Win11）。
- 启动时自动检测；非管理员进入**降级模式**：不抓包，仅组件发现 + 周期状态
  上报（免管理员能力），保证管理台「环境组件」页可见并知晓降级原因。
  `-Elevate` 可自动弹 UAC 提权重启。
- 无法绕过管理员：Windows 无用户态 RawSocket，Npcap 需安装（禁装环境不可
  用）——pktmon 是唯一免安装抓包途径。

### 4.3 功能

- **组件发现**：默认路由 IPv4、软电话进程指纹（MicroSIP/Linphone/Zoiper/
  baresip/pjsua 等）+ UDP 端口；`-ComponentName` 指定归属组件名（作 hop）。
- **SIP 解析**：pcapng EPB 块流式解析 → IPv4/UDP 载荷 → 起始行+空行边界切
  报文（含 Call-ID 过滤），方法/状态/Call-ID 提取。
- **RTP 粗计**：version=2 头判定 + SSRC 聚合，seq 差值估算丢包/乱序（尽力
  而为，无 gRPC agent 的完整流表语义）。
- **上报**：SIP 批随窗口上报；启动即报一次状态（capturing/error + 原因）；
  与 win-probe 相同的手工拼 JSON（规避 PS5.1 ConvertTo-Json 单元素数组
  拆包）。
- **参数**：-ServerUrl/-Token/-Project/-Env/-ClientId/-ComponentName/
  -SipPorts(5060,5061)/-RtpPortRange(10000-20000)/-IntervalSec(5)/-WorkDir/
  -Once/-TestOnly/-Elevate。
- **-TestOnly**：管理员权限、pktmon/etl2pcapng 可用性、本机 IP、VoIP 组件
  自检，不上报。

### 4.4 验证记录（2026-12-28，开发机）

- 语法解析通过（UTF-8 BOM 必需——无 BOM 时 PS5.1 按 GBK 读中文导致解析错）。
- `-TestOnly`：正确识别「标准用户（降级）+ pktmon 可用 + etl2pcapng 缺失
  （本机 Win10 < 2004）+ 本机 IPv4」。
- 降级模式实测：状态上报路径与 win-probe 同接口；当日实验室 192.168.21.144
  网络不可达（ping 100% 丢），上报超时属环境问题，待恢复后复测抓包路径
  （需管理员模式的 Windows 测试机）。

### 4.5 用法示例

```powershell
# 管理员 PowerShell：抓 SIP 5060/5061 + RTP 10000-20000 上报实验室
powershell -ExecutionPolicy Bypass -File scripts\siptrace-win-agent.ps1 `
  -ServerUrl http://192.168.21.144:8080 -Token lab-webrtc-token-2026 `
  -Project default -Env default -ClientId win-agent-1 -ComponentName softphone-win

# 非管理员：自动提权（UAC）
powershell -File scripts\siptrace-win-agent.ps1 ... -Elevate

# 能力自检
powershell -File scripts\siptrace-win-agent.ps1 -TestOnly
```

## 5. 测试与部署

- `go build ./...`、`go test ./...` 全绿；`web` npm test 44 项全绿；
  win-agent 语法解析 + `-TestOnly` 实测通过。
- **部署（修复 M13 未生效）**：实验室同步源码 →
  `bash deploy/docker/install-lab.sh` 重建镜像重启 → 管理台 Skill 页确认
  global 升级版本（note=内置默认升级（M13））→ 管理台「项目参数」AI 自动
  触发显示「仅手动」，通话完成不再自动出现 AI 结论，手动触发正常。
