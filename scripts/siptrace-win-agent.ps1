<#
.SYNOPSIS
  SIPTrace Windows 网络层抓包采集 agent（pktmon，PowerShell 5.1+ / 7+）

.DESCRIPTION
  与 Linux gRPC agent 功能对齐的 Windows 抓包采集端：抓 SIP/RTP → 解析 → 批量
  上报 → 组件归属，走服务端已有 POST /api/ingest/webrtc 接口（与桌面探针同一
  契约：clientId 作为 hop，服务端按 Call-ID 与核心网侧采集自动关联）。

  抓包引擎使用 Windows 10 1809+ / Win11 自带的 pktmon（零安装、零第三方依赖）。

  ── 权限说明（重要）─────────────────────────────────────────────────────
  抓包路径需要【管理员权限】，涉及的命令（均为系统自带 pktmon）：
    - pktmon filter add/remove   （安装抓包端口过滤器）
    - pktmon start --capture     （开始抓包，写 ETL）
    - pktmon stop                （停止抓包）
    - pktmon etl2pcapng          （ETL 转 pcapng 供解析）
  非管理员运行时自动进入【降级模式】：不抓包，只做组件发现 + 状态上报
  （免管理员能力：网卡/端口/软电话进程识别），保证管理台「环境组件」页
  仍能看到该采集点并知晓其降级原因。可用 -Elevate 自动弹 UAC 提权重启。

  ── 与 gRPC agent 的差异 ────────────────────────────────────────────────
  - 上报走 HTTP（/api/ingest/webrtc）而非 gRPC；Token 用 server.yaml webrtc.tokens；
  - RTP 统计为粗计（UDP 载荷按 RTP 头聚合包数与乱序/丢包估算），没有 gRPC
    agent 的完整流表语义；
  - pktmon 抓包有非实时窗口（ETL 攒批 → 周期转 pcapng → 解析），信令入库
    延迟 ≈ 一个采集窗口（默认 5s）。

.EXAMPLE
  # 管理员 PowerShell：抓本机 SIP/RTP 并上报（组件名作 hop）
  powershell -ExecutionPolicy Bypass -File .\siptrace-win-agent.ps1 -ServerUrl http://192.168.21.144:8080 -Token lab-webrtc-token-2026 -Project default -Env default -ClientId win-agent-1 -ComponentName softphone-win

.EXAMPLE
  # 非管理员：自动弹 UAC 提权后运行
  powershell -File .\siptrace-win-agent.ps1 -ServerUrl ... -Token ... -Elevate

.EXAMPLE
  # 能力自检（不上报）：pktmon 可用性 / 管理员权限 / 网卡 / 发现到的组件
  powershell -File .\siptrace-win-agent.ps1 -TestOnly
#>
[CmdletBinding()]
param(
    [string]$ServerUrl = 'http://192.168.21.144:8080',
    [string]$Endpoint = '',
    [string]$Token = '',
    [string]$ClientId = '',
    # 组件归属名（作 hop 上报；空则用 ClientId）。建议与 server 拓扑组件名一致。
    [string]$ComponentName = '',
    # M12：Token 未绑定固定租户时必填——服务端校验该 (project, env) 已登记。
    [string]$Project = '',
    [string]$Env = '',
    # SIP 端口（逗号分隔）与 RTP 端口范围（pktmon filter 按端口抓包）。
    [string]$SipPorts = '5060,5061',
    [string]$RtpPortRange = '10000-20000',
    # 抓包窗口秒数：pktmon 攒 ETL → stop → etl2pcapng → 解析 → 上报 → 再 start。
    [int]$IntervalSec = 5,
    # ETL/pcapng 工作目录（默认临时目录下 siptrace-win-agent）。
    [string]$WorkDir = '',
    [switch]$Once,
    [switch]$TestOnly,
    # 非管理员时自动 Start-Process -Verb RunAs 提权重启本脚本。
    [switch]$Elevate,
    [switch]$ReadTailOnStart
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {}

# ==================== 通用工具（与 win-probe 同风格） ====================

function Resolve-IngestEndpoint {
    param([string]$Url, [string]$Explicit)
    if (-not [string]::IsNullOrWhiteSpace($Explicit)) { return $Explicit.Trim() }
    $u = $Url.Trim().TrimEnd('/')
    if ($u -match '/api/ingest/webrtc$') { return $u }
    return "$u/api/ingest/webrtc"
}

function Resolve-SafeClientId {
    param([string]$Raw, [string]$Fallback)
    $id = if ([string]::IsNullOrWhiteSpace($Raw)) { $Fallback } else { $Raw.Trim() }
    $id = $id -replace '[^A-Za-z0-9._-]', '-'
    if ($id.Length -gt 64) { $id = $id.Substring(0, 64) }
    if ([string]::IsNullOrWhiteSpace($id)) { return 'win-agent' }
    return $id
}

function Test-IsAdministrator {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $p = New-Object Security.Principal.WindowsPrincipal($id)
        return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Test-PktmonAvailable {
    # pktmon 自带于 Win10 1809+（无参数即打印帮助）；etl2pcapng 子命令
    # Win10 2004(19041)+ / Win11 才有——缺转换时抓包无法落地，等价不可用。
    try {
        $v = & pktmon 2>$null | Out-String
        if ($v -match 'pktmon|filter|start') {
            $c = & pktmon etl2pcapng 2>&1 | Out-String
            if ($c -match '未知|unknown|unrecognized' -or $LASTEXITCODE -eq 1) {
                $script:PktmonNoPcapng = $true
            }
            return $true
        }
    } catch {}
    return $false
}

# Send-SipTracePayload 手工拼 JSON 上报（规避 PS5.1 ConvertTo-Json 把单元素
# 数组拆成对象的问题；sip 必须恒为 JSON 数组）。
function Send-SipTracePayload {
    param(
        [string]$TargetEndpoint,
        [string]$AuthToken,
        [hashtable]$Payload,
        [array]$SipItems = @(),
        [array]$StreamItems = @(),
        [string]$ReportProject = '',
        [string]$ReportEnv = ''
    )
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('{"clientId":').Append(($Payload['clientId'] | ConvertTo-Json -Compress))
    [void]$sb.Append(',"host":').Append(($Payload['host'] | ConvertTo-Json -Compress))
    [void]$sb.Append(',"callId":').Append((($Payload['callId'] | ConvertTo-Json -Compress)))
    if (-not [string]::IsNullOrWhiteSpace($ReportProject)) {
        [void]$sb.Append(',"project":').Append(($ReportProject | ConvertTo-Json -Compress))
    }
    if (-not [string]::IsNullOrWhiteSpace($ReportEnv)) {
        [void]$sb.Append(',"env":').Append(($ReportEnv | ConvertTo-Json -Compress))
    }
    if ($null -ne $Payload['stats']) {
        [void]$sb.Append(',"stats":').Append(($Payload['stats'] | ConvertTo-Json -Depth 8 -Compress))
    }
    [void]$sb.Append(',"sip":[')
    for ($i = 0; $i -lt $SipItems.Count; $i++) {
        if ($i -gt 0) { [void]$sb.Append(',') }
        [void]$sb.Append(($SipItems[$i] | ConvertTo-Json -Depth 6 -Compress))
    }
    [void]$sb.Append(']')
    # streams 是扩展字段（RTP 粗计）：老版本服务端忽略未知 JSON 字段无碍。
    if ($StreamItems.Count -gt 0) {
        [void]$sb.Append(',"streams":[')
        for ($i = 0; $i -lt $StreamItems.Count; $i++) {
            if ($i -gt 0) { [void]$sb.Append(',') }
            [void]$sb.Append(($StreamItems[$i] | ConvertTo-Json -Depth 6 -Compress))
        }
        [void]$sb.Append(']')
    }
    [void]$sb.Append('}')
    $json = $sb.ToString()
    if ($env:SIPTRACE_DEBUG_PAYLOAD -eq '1') {
        Write-Host "[debug] payload: $($json.Substring(0, [Math]::Min(400, $json.Length)))" -ForegroundColor DarkGray
    }
    $headers = @{}
    if (-not [string]::IsNullOrWhiteSpace($AuthToken)) { $headers['Authorization'] = "Bearer $AuthToken" }
    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
    try {
        $resp = Invoke-RestMethod -Uri $TargetEndpoint -Method Post -Headers $headers `
            -ContentType 'application/json; charset=utf-8' -Body $bytes -TimeoutSec 6
        return @{ ok = $true; response = $resp; error = '' }
    } catch {
        $errMsg = $_.Exception.Message
        try {
            if ($null -ne $_.Exception.Response) {
                $sr = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
                $bodyTxt = $sr.ReadToEnd()
                $sr.Close()
                if (-not [string]::IsNullOrWhiteSpace($bodyTxt)) { $errMsg = "$errMsg | $bodyTxt" }
            }
        } catch {}
        return @{ ok = $false; response = $null; error = $errMsg }
    }
}

# ==================== 组件发现（对齐 gRPC agent DiscoverLocal 的 Windows 面） ====================

$script:VoipProcNames = @('microsip', 'linphone', 'zoiper', '3cx', 'bria', 'x-lite', 'eyebeam',
    'phonerlite', 'tsip', 'baresip', 'pjsua', 'sipp', 'jitsi', 'mizudirect')

function Get-LocalComponentSnapshot {
    # 返回 @{ LocalIP; UdpPorts; Components }：本机活跃 IP、软电话进程的 UDP 端口、
    # 识别到的 VoIP 组件（名 + 进程 + 端口证据）。
    $snap = @{ LocalIP = ''; UdpPorts = (New-Object System.Collections.Generic.List[int]); Components = @() }
    try {
        # 默认路由网卡上优先取 IPv4（信令上报与拓扑归属按 IPv4 对齐）。
        $ifIndex = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
            Sort-Object RouteMetric | Select-Object -First 1).InterfaceIndex
        if ($ifIndex) {
            $ip = (Get-NetIPAddress -InterfaceIndex $ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Select-Object -First 1).IPAddress
            if (-not $ip) {
                $ip = (Get-NetIPAddress -InterfaceIndex $ifIndex -ErrorAction SilentlyContinue |
                    Where-Object { $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -notlike 'fe80*' } |
                    Select-Object -First 1).IPAddress
            }
            if ($ip) { $snap.LocalIP = $ip }
        }
    } catch {}
    $procs = @{}
    try {
        foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) {
            $lower = $p.ProcessName.ToLowerInvariant()
            foreach ($n in $script:VoipProcNames) {
                if ($lower.Contains($n)) { $procs[$p.Id] = $p.ProcessName; break }
            }
        }
    } catch {}
    $byName = @{}
    try {
        foreach ($ep in (Get-NetUDPEndpoint -ErrorAction SilentlyContinue)) {
            if ($procs.ContainsKey($ep.OwningProcess)) {
                $snap.UdpPorts.Add([int]$ep.LocalPort)
                $pn = $procs[$ep.OwningProcess]
                if (-not $byName.ContainsKey($pn)) {
                    $byName[$pn] = @{ name = $pn; ports = @(); evidence = "进程 $pn (pid=$($ep.OwningProcess))" }
                }
                $byName[$pn].ports += [int]$ep.LocalPort
            }
        }
    } catch {}
    $snap.Components = @($byName.Values)
    return $snap
}

# ==================== 抓包引擎（pktmon） ====================

function Start-PktCapture {
    param([string]$EtlPath, [string[]]$PortFilters)
    # 权限敏感命令（需管理员）：pktmon filter add / pktmon start --capture。
    foreach ($f in $PortFilters) {
        & pktmon filter remove SIPTRACE 2>$null | Out-Null
        & pktmon filter add SIPTRACE -p $f 2>&1 | Out-Null
    }
    $out = & pktmon start --capture --pkt-size 256 -f $EtlPath 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "pktmon start 失败: $out" }
}

function Stop-PktCaptureToPcapng {
    param([string]$EtlPath, [string]$PcapPath)
    # 权限敏感命令（需管理员）：pktmon stop / pktmon etl2pcapng。
    & pktmon stop 2>&1 | Out-Null
    & pktmon filter remove SIPTRACE 2>$null | Out-Null
    if (Test-Path $PcapPath) { Remove-Item $PcapPath -Force -ErrorAction SilentlyContinue }
    $out = & pktmon etl2pcapng $EtlPath $PcapPath 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $PcapPath)) {
        throw "pktmon etl2pcapng 失败（需 Win10 2004+/Win11）: $out"
    }
}

# Read-PcapngUdpPayloads 流式读 pcapng，吐 UDP 载荷字节。
# pcapng 结构：SHB → IDB → EPB 块；只关心 EPB（type=6）的 data 段，
# 以太网帧内解析 IPv4+UDP（本 agent 场景足够；VLAN/IPv6 跳过）。
function Read-PcapngUdpPayloads {
    param([string]$PcapPath)
    $payloads = New-Object System.Collections.Generic.List[object]
    $fs = [IO.File]::OpenRead($PcapPath)
    try {
        $br = New-Object IO.BinaryReader($fs)
        # SHB：0A0D0D50（little-endian magic）
        if ($br.ReadUInt32() -ne 0x0A0D0D50) { throw '不是 pcapng 文件' }
        $fs.Position += 20 # SHB 剩余（block len + bom + major/minor + len）
        $endian = [BitConverter]::IsLittleEndian
        while ($fs.Position + 8 -le $fs.Length) {
            $blockType = $br.ReadUInt32()
            $blockLen  = $br.ReadUInt32()
            if ($blockLen -lt 12 -or $fs.Position + $blockLen - 8 -gt $fs.Length) { break }
            if ($blockType -eq 6) {
                # EPB: ifid(4) tsHi(4) tsLo(4) capLen(4) origLen(4) data... pad... origLen(4)
                $tsHi = $br.ReadUInt32(); $tsLo = $br.ReadUInt32()
                $capLen = $br.ReadUInt32()
                $origLen = $br.ReadUInt32()
                $tsUs = ([uint64]$tsHi -shl 32) -bor $tsLo
                $frame = $br.ReadBytes($capLen)
                $dataEnd = $fs.Position
                $pad = (4 - ($capLen % 4)) % 4
                $fs.Position += $pad + 4 # pad + 尾部 origLen
                if ($capLen -ge 34) {
                    $ethType = ($frame[12] -shl 8) -bor $frame[13]
                    if ($ethType -eq 0x0800) { # IPv4
                        $ihl = ($frame[14] -band 0x0F) * 4
                        $proto = $frame[23]
                        if ($proto -eq 17 -and $capLen -ge (14 + $ihl + 8)) {
                            $ipStart = 14
                            $udpStart = $ipStart + $ihl
                            $srcIp = "$($frame[$ipStart+12]).$($frame[$ipStart+13]).$($frame[$ipStart+14]).$($frame[$ipStart+15])"
                            $dstIp = "$($frame[$ipStart+16]).$($frame[$ipStart+17]).$($frame[$ipStart+18]).$($frame[$ipStart+19])"
                            $srcPort = ($frame[$udpStart] -shl 8) -bor $frame[$udpStart+1]
                            $dstPort = ($frame[$udpStart+2] -shl 8) -bor $frame[$udpStart+3]
                            $udpLen  = ($frame[$udpStart+4] -shl 8) -bor $frame[$udpStart+5]
                            $plStart = $udpStart + 8
                            $plLen = [Math]::Max(0, [Math]::Min($udpLen - 8, $capLen - $plStart))
                            if ($plLen -gt 0) {
                                $payloads.Add(@{
                                    tsMs = [int64]($tsUs / 1000)
                                    srcIp = $srcIp; dstIp = $dstIp
                                    srcPort = $srcPort; dstPort = $dstPort
                                    bytes = $frame[$plStart..($plStart+$plLen-1)]
                                })
                            }
                        }
                    }
                }
                $fs.Position = $dataEnd + $pad + 4
            } else {
                $fs.Position += $blockLen - 8
            }
        }
    } finally {
        $fs.Close()
    }
    return $payloads
}

# ==================== SIP / RTP 解析 ====================

$script:SipStartRegex = '^(?:INVITE|ACK|BYE|CANCEL|REGISTER|OPTIONS|INFO|UPDATE|PRACK|REFER|NOTIFY|SUBSCRIBE|MESSAGE)\s+sips?:\S+\s+SIP/2\.0\s*$|(?i)^SIP/2\.0\s+[1-6]\d{2}\s+.*$'

function Split-SipFromPayload {
    param([byte[]]$Bytes)
    # UDP 载荷可能是完整 SIP 报文或 TCP 分段片段——按起始行+空行边界切。
    $text = [Text.Encoding]::UTF8.GetString($Bytes)
    $out = New-Object System.Collections.Generic.List[string]
    $buf = New-Object System.Collections.Generic.List[string]
    $inMsg = $false
    foreach ($ln in ($text -split "`r?`n")) {
        $line = $ln.TrimEnd()
        if ($line -match $script:SipStartRegex) {
            if ($inMsg -and $buf.Count -gt 0) { $out.Add(($buf -join "`r`n") + "`r`n"); $buf.Clear() }
            $inMsg = $true; $buf.Add($line); continue
        }
        if (-not $inMsg) { continue }
        if ([string]::IsNullOrWhiteSpace($line)) {
            if ($buf.Count -gt 0) { $out.Add(($buf -join "`r`n") + "`r`n") }
            $buf.Clear(); $inMsg = $false; continue
        }
        if ($line -match '^[A-Za-z0-9-]+:\s*.*$') { $buf.Add($line) }
        else { # 非头行（残片）：结束当前报文
            if ($buf.Count -gt 0) { $out.Add(($buf -join "`r`n") + "`r`n") }
            $buf.Clear(); $inMsg = $false
        }
    }
    if ($inMsg -and $buf.Count -gt 0) { $out.Add(($buf -join "`r`n") + "`r`n") }
    return $out
}

function Get-SipField {
    param([string]$Raw, [string]$Header)
    foreach ($ln in ($Raw -split "`r?`n")) {
        if ($ln -match ("^" + [regex]::Escape($Header) + ":\s*(.+)$")) { return $Matches[1].Trim() }
        # compact header：i= Call-ID
        if ($Header -eq 'Call-ID' -and $ln -match '^(?i)i:\s*(.+)$') { return $Matches[1].Trim() }
    }
    return ''
}

function New-SipItem {
    param([string]$Raw, [long]$TsMs, [string]$SrcIp, [string]$DstIp)
    $first = ($Raw -split "`r?`n")[0]
    $isReq = ($first -notmatch '(?i)^SIP/2\.0\s+\d{3}')
    $dir = 'out'
    return @{
        tsMs = $TsMs; dir = $dir; srcIp = $SrcIp; dstIp = $DstIp
        raw = $Raw; callId = (Get-SipField -Raw $Raw -Header 'Call-ID')
    }
}

# Update-RtpTables 粗计 RTP 流：首字节 0x80/0x81 + seq 差值估算丢包。
# 返回更新的流表（hashtable：key="srcIp:srcPort->dstIp:dstPort"）。
function Update-RtpTables {
    param([hashtable]$Tables, [object]$Pkt)
    $b = $Pkt.bytes
    if ($b.Length -lt 12) { return }
    $v = ($b[0] -shr 6) -band 0x03
    if ($v -ne 2) { return } # RTP version 2
    $seq = [uint16](($b[2] -shl 8) -bor $b[3])
    $ssrc = [uint32](($b[8] -shl 24) -bor ($b[9] -shl 16) -bor ($b[10] -shl 8) -bor $b[11])
    $key = "$($Pkt.srcIp):$($Pkt.srcPort)->$($Pkt.dstIp):$($Pkt.dstPort)#$ssrc"
    $t = $Tables[$key]
    if ($null -eq $t) {
        $Tables[$key] = @{ ssrc = $ssrc; packets = 1; lost = 0; reordered = 0
            maxJitterMs = 0; firstTsMs = $Pkt.tsMs; lastTsMs = $Pkt.tsMs
            srcIp = $Pkt.srcIp; srcPort = $Pkt.srcPort; dstIp = $Pkt.dstIp; dstPort = $Pkt.dstPort
            lastSeq = $seq }
        return
    }
    $t.packets++
    $diff = [int]$seq - [int]$t.lastSeq
    if ($diff -gt 0 -and $diff -lt 1000) { $t.lost += ($diff - 1) }
    elseif ($diff -lt 0) { $t.reordered++ }
    $t.lastSeq = $seq
    $t.lastTsMs = $Pkt.tsMs
}

# ==================== -TestOnly 能力自检 ====================

if ($TestOnly) {
    Write-Host '========== SIPTrace Windows 抓包 Agent 自检 ==========' -ForegroundColor Cyan
    $isAdmin = Test-IsAdministrator
    $pktOk = Test-PktmonAvailable
    $pcapng = if (Get-Variable -Name PktmonNoPcapng -Scope Script -ErrorAction SilentlyContinue) { -not $script:PktmonNoPcapng } else { $pktOk }
    Write-Host (" 运行权限   : {0}" -f ($(if ($isAdmin) { 'Administrator（可抓包）' } else { '标准用户（降级模式：仅组件发现+状态上报）' })))
    Write-Host (" pktmon     : {0}" -f ($(if ($pktOk) { '可用（Win10 1809+ 自带）' } else { '不可用（需 Win10 1809+ / Win11）' })))
    Write-Host (" etl2pcapng : {0}" -f ($(if ($pcapng) { '可用' } elseif ($pktOk) { '缺失（需 Win10 2004+/Win11）——抓包链路不可用' } else { '随 pktmon 一并不可用' })))
    try {
        $snap = Get-LocalComponentSnapshot
        Write-Host (" 本机 IP    : {0}" -f $(if ($snap.LocalIP) { $snap.LocalIP } else { '(未取到默认路由 IP)' }))
        Write-Host (" VoIP 组件  : {0}" -f $(if ($snap.Components.Count) { ($snap.Components | ForEach-Object { $_.name }) -join ', ' } else { '未发现（可继续上报，归属名用 -ComponentName）' }))
    } catch { Write-Host " 组件发现   : 异常 $($_.Exception.Message)" }
    Write-Host (" 上报地址   : {0}" -f (Resolve-IngestEndpoint -Url $ServerUrl -Explicit $Endpoint))
    Write-Host ' 抓包所需管理员命令：pktmon filter add / start --capture / stop / etl2pcapng'
    return
}

# ==================== 主流程 ====================

$resolvedEndpoint = Resolve-IngestEndpoint -Url $ServerUrl -Explicit $Endpoint
$fallbackId = if ($ComponentName) { "win-agent-$ComponentName" } else { "win-agent-$env:COMPUTERNAME" }
$resolvedClientId = Resolve-SafeClientId -Raw $ClientId -Fallback $fallbackId
$hopName = if (-not [string]::IsNullOrWhiteSpace($ComponentName)) { $ComponentName.Trim() } else { $resolvedClientId }
$isAdmin = Test-IsAdministrator
$pktOk = Test-PktmonAvailable

Write-Host '==========================================================' -ForegroundColor Cyan
Write-Host ' SIPTrace Windows 网络抓包 Agent（pktmon）' -ForegroundColor Cyan
Write-Host '==========================================================' -ForegroundColor Cyan
Write-Host (" 运行权限 : {0}" -f ($(if ($isAdmin) { 'Administrator（抓包可用）' } else { '标准用户 → 降级模式（仅组件发现+状态上报）' })))
Write-Host (" 组件归属 : {0}  (clientId: {1})" -f $hopName, $resolvedClientId)
Write-Host (" 上报地址 : {0}" -f $resolvedEndpoint)

if (-not $isAdmin) {
    if ($Elevate) {
        Write-Host ' 尝试提权重启（UAC）…' -ForegroundColor Yellow
        $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath,
            '-ServerUrl', $ServerUrl, '-Endpoint', $Endpoint, '-Token', $Token,
            '-ClientId', $ClientId, '-ComponentName', $ComponentName,
            '-Project', $Project, '-Env', $Env, '-SipPorts', $SipPorts,
            '-RtpPortRange', $RtpPortRange, '-IntervalSec', $IntervalSec)
        if ($Once) { $argList += '-Once' }
        try {
            Start-Process -Verb RunAs -FilePath 'powershell' -ArgumentList ($argList | Where-Object { "$_" -ne '' })
        } catch {
            Write-Warning "提权被拒绝或失败: $($_.Exception.Message) —— 继续以降级模式运行"
        }
        # 提权成功时本进程退出，让位给管理员实例。
        if ($?) { return }
    } else {
        Write-Warning ' 抓包需管理员权限。涉及命令（均为系统自带 pktmon）：'
        Write-Warning '   pktmon filter add / pktmon start --capture / pktmon stop / pktmon etl2pcapng'
        Write-Warning ' 以管理员 PowerShell 重跑本脚本，或加 -Elevate 自动提权。当前进入降级模式。'
    }
}
$captureReady = ($isAdmin -and $pktOk)
if ($pktOk -and $isAdmin) {
    # pktmon 在但缺 etl2pcapng（Win10 2004 以下）：抓包无法转 pcap 解析，等价降级。
    if (Get-Variable -Name PktmonNoPcapng -Scope Script -ErrorAction SilentlyContinue) {
        if ($script:PktmonNoPcapng) {
            Write-Warning ' 本机 pktmon 缺少 etl2pcapng 子命令（需 Win10 2004+/Win11），抓包链路不可用 → 降级模式。'
            $captureReady = $false
        }
    }
}

$work = if ([string]::IsNullOrWhiteSpace($WorkDir)) { Join-Path $env:TEMP 'siptrace-win-agent' } else { $WorkDir }
if (-not (Test-Path $work)) { New-Item -ItemType Directory -Path $work -Force | Out-Null }
$etlPath = Join-Path $work 'capture.etl'
$pcapPath = Join-Path $work 'capture.pcapng'

$portFilters = @()
foreach ($p in ($SipPorts -split ',')) { $p = $p.Trim(); if ($p) { $portFilters += $p } }
# pktmon 端口范围语法：-p 10000-20000（1809+ 支持）；老版本会报错则逐个端口退化。
if ($RtpPortRange -match '^(\d+)-(\d+)$') { $portFilters += $RtpPortRange }

# 启动即上报一次状态（管理台「环境组件」页可见；capturing 或 degraded）。
$bootSnap = Get-LocalComponentSnapshot
$status = if ($captureReady) { 'capturing' } else { 'error' }
$detail = if ($captureReady) { '' } else { '降级模式：pktmon 抓包需要管理员权限（pktmon start --capture 等），当前仅组件发现+状态上报' }
$bootPayload = @{
    clientId = $resolvedClientId
    host     = "$env:COMPUTERNAME | win-agent pktmon | $status$(if ($detail) { " | $detail" })"
    callId   = "status-$resolvedClientId"
    stats    = @{
        srcIp = $bootSnap.LocalIP; srcPort = 0; dstIp = ''; dstPort = 0
        codec = 'win-agent (pktmon)'; firstTsMs = 0; lastTsMs = 0
    }
}
$bootRes = Send-SipTracePayload -TargetEndpoint $resolvedEndpoint -AuthToken $Token -Payload $bootPayload -ReportProject $Project -ReportEnv $Env
if ($bootRes.ok) {
    Write-Host (" 状态上报成功：采集点 {0}（hop={1}）已在服务端可见" -f $resolvedClientId, $hopName) -ForegroundColor Green
} else {
    Write-Warning (" 状态上报失败: {0}" -f $bootRes.error)
}

if ($captureReady) {
    try { Start-PktCapture -EtlPath $etlPath -PortFilters $portFilters; Write-Host (" 抓包已启动：SIP {0} / RTP {1}" -f $SipPorts, $RtpPortRange) -ForegroundColor Green }
    catch { Write-Warning (" 抓包启动失败: {0} → 降级模式" -f $_.Exception.Message); $captureReady = $false }
}

# 状态循环共享的缓冲
$pendingSip = New-Object System.Collections.Generic.List[object]
$rtpTables = @{}
$activeCallId = ''
$lastHeartbeat = [DateTime]::UtcNow

function Flush-Report {
    param([bool]$Force = $false)
    if ($pendingSip.Count -eq 0 -and $rtpTables.Count -eq 0 -and -not $Force) { return }
    $sipArr = @($pendingSip.ToArray()); $pendingSip.Clear()
    $streamArr = @()
    foreach ($t in $rtpTables.Values) {
        $streamArr += @{
            srcIp = $t.srcIp; srcPort = $t.srcPort; dstIp = $t.dstIp; dstPort = $t.dstPort
            ssrc = $t.ssrc; packets = $t.packets; lost = $t.lost; reordered = $t.reordered
            jitterMs = $t.maxJitterMs; firstTsMs = $t.firstTsMs; lastTsMs = $t.lastTsMs
        }
    }
    if ($sipArr.Count -eq 0 -and $streamArr.Count -eq 0) { return }
    $cid = $activeCallId
    if ([string]::IsNullOrWhiteSpace($cid) -and $sipArr.Count -gt 0) { $cid = $sipArr[0].callId }
    $payload = @{
        clientId = $resolvedClientId
        host     = "$env:COMPUTERNAME | win-agent pktmon"
        callId   = $cid
    }
    $res = Send-SipTracePayload -TargetEndpoint $resolvedEndpoint -AuthToken $Token -Payload $payload `
        -SipItems $sipArr -StreamItems $streamArr -ReportProject $Project -ReportEnv $Env
    $tag = Get-Date -Format 'HH:mm:ss'
    if ($res.ok) {
        Write-Host ("[{0}] 上报成功 sip={1} streams={2} callId={3}" -f $tag, $sipArr.Count, $streamArr.Count, $(if ($cid) { $cid } else { '-' })) -ForegroundColor Green
    } else {
        Write-Warning ("[{0}] 上报失败: {1}" -f $tag, $res.error)
    }
}

$round = 0
while ($true) {
    $round++
    if ($captureReady) {
        # 抓包窗口：stop → 转 pcapng → 解析 → 上报 → 重新 start
        try {
            Stop-PktCaptureToPcapng -EtlPath $etlPath -PcapPath $pcapPath
            $pkts = Read-PcapngUdpPayloads -PcapPath $pcapPath
            foreach ($p in $pkts) {
                $isSipPort = ($p.srcPort -in $portFilters) -or ($p.dstPort -in $portFilters)
                if ($isSipPort) {
                    foreach ($raw in (Split-SipFromPayload -Bytes $p.bytes)) {
                        if ((Get-SipField -Raw $raw -Header 'Call-ID') -ne '') {
                            $pendingSip.Add((New-SipItem -Raw $raw -TsMs $p.tsMs -SrcIp $p.srcIp -DstIp $p.dstIp))
                        }
                    }
                    # 跟踪活跃 Call-ID 与结束
                    foreach ($m in $pendingSip) {
                        if ($m.raw -match '(?m)^BYE\s+') { $activeCallId = '' } else { $activeCallId = $m.callId }
                    }
                } elseif ($p.bytes.Length -ge 12) {
                    Update-RtpTables -Tables $rtpTables -Pkt $p
                }
            }
            Flush-Report
        } catch {
            Write-Warning ("[{0}] 采集窗口异常: {1}" -f (Get-Date -Format 'HH:mm:ss'), $_.Exception.Message)
        }
        finally {
            if ($captureReady) {
                try { Start-PktCapture -EtlPath $etlPath -PortFilters $portFilters } catch { Write-Warning "重启抓包失败: $($_.Exception.Message)"; $captureReady = $false }
            }
        }
    } else {
        # 降级模式：周期上报组件发现快照（保证采集点存活可见）
        $snap = Get-LocalComponentSnapshot
        $degradedPayload = @{
            clientId = $resolvedClientId
            host     = "$env:COMPUTERNAME | win-agent 降级（需管理员 pktmon）"
            callId   = "status-$resolvedClientId"
            stats    = @{
                srcIp = $snap.LocalIP; srcPort = 0; dstIp = ''; dstPort = 0
                codec = 'win-agent degraded'; firstTsMs = 0; lastTsMs = 0
            }
        }
        $null = Send-SipTracePayload -TargetEndpoint $resolvedEndpoint -AuthToken $Token -Payload $degradedPayload -ReportProject $Project -ReportEnv $Env
    }

    if ($Once) { Flush-Report -Force $true; break }
    $sleep = if ($captureReady) { $IntervalSec } else { 15 }
    Start-Sleep -Seconds $sleep
}
