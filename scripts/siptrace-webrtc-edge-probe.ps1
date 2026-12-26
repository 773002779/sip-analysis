<#
.SYNOPSIS
  SIPTrace 浏览器 WebRTC 软电话无管理员权限自动注入探针（Edge / Chrome + CDP，PowerShell 5.1+ / 7+）

.DESCRIPTION
  无需管理员权限、无需改软电话网页源码、无需打开 F12 手动粘贴 Console：
    1. 以标准 Windows 用户权限启动一个独立的 Edge（或 Chrome）窗口（使用当前用户目录配置，不碰原浏览器数据），
       仅在本机回环地址 127.0.0.1 开启 DevTools 调试端口；
    2. 通过 PowerShell 原生 .NET ClientWebSocket 连接本机 CDP（Chrome DevTools Protocol），
       自动向打开的 WebRTC 软电话页面注入轻探针（Page.addScriptToEvaluateOnNewDocument + Runtime.evaluate）；
    3. 注入后自动旁路监听 WebSocket（提取 SIP over WSS 明文与 Call-ID）并代理 RTCPeerConnection
       （通话中每 5 秒及挂断瞬间采集 getStats() 丢包、抖动、RTT、PLC 补包、ICE 候选、麦克风静音状态），
       自动上报至 SIPTrace POST /api/ingest/webrtc，直接融入拓扑、规则知识库与 AI 诊断；
    4. 页面刷新或新开软电话标签页时自动重新注入，全程无需人工干预。

.EXAMPLE
  # 最简用法：启动独立 Edge 打开 WebRTC 软电话并自动注入探针（无需管理员权限）
  powershell -ExecutionPolicy Bypass -File .\siptrace-webrtc-edge-probe.ps1 -TargetUrl "https://softphone.example.com" -ServerUrl http://192.168.21.144:8080 -Token lab-webrtc-token-2026 -ClientId webrtc-1001

.EXAMPLE
  # 附着到已开启 --remote-debugging-port=9222 的浏览器，只向匹配 softphone 的标签页注入
  powershell -ExecutionPolicy Bypass -File .\siptrace-webrtc-edge-probe.ps1 -AttachOnly -UrlPattern "softphone" -ServerUrl http://192.168.21.144:8080 -Token lab-webrtc-token-2026

.EXAMPLE
  # 仅检测本机 Edge/Chrome 与 CDP 端口状态（不启动浏览器）
  powershell -ExecutionPolicy Bypass -File .\siptrace-webrtc-edge-probe.ps1 -TestOnly
#>
[CmdletBinding()]
param(
    [string]$TargetUrl = 'about:blank',
    [string]$UrlPattern = '',
    [string]$ServerUrl = 'http://192.168.21.144:8080',
    [string]$Endpoint = '',
    [string]$Token = '',
    [string]$ClientId = '',
    [string]$HostName = $env:COMPUTERNAME,
    [ValidateSet('auto', 'edge', 'chrome')]
    [string]$Browser = 'auto',
    [string]$BrowserPath = '',
    [int]$DebugPort = 9222,
    [string]$UserDataDir = '',
    [int]$IntervalMs = 5000,
    [int]$PollSec = 5,
    [string]$ProbeJsPath = '',
    [switch]$AttachOnly,
    [switch]$TestOnly,
    [switch]$AllowInsecureLocal
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {}

function Resolve-IngestEndpoint {
    param([string]$Url, [string]$Explicit)
    if (-not [string]::IsNullOrWhiteSpace($Explicit)) { return $Explicit.Trim() }
    $u = $Url.Trim().TrimEnd('/')
    if ($u -match '/api/ingest/webrtc$') { return $u }
    return "$u/api/ingest/webrtc"
}

function Resolve-SafeClientId {
    param([string]$Raw)
    $id = if ([string]::IsNullOrWhiteSpace($Raw)) { "webrtc-$env:USERNAME" } else { $Raw.Trim() }
    $id = $id -replace '[^A-Za-z0-9._-]', '-'
    if ($id.Length -gt 64) { $id = $id.Substring(0, 64) }
    if ([string]::IsNullOrWhiteSpace($id)) { return 'webrtc-browser' }
    return $id
}

function Test-IsAdministrator {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $p = New-Object Security.Principal.WindowsPrincipal($id)
        return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Find-ChromiumBrowser {
    param([string]$Mode, [string]$ExplicitPath)
    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        if (Test-Path -LiteralPath $ExplicitPath) { return (Resolve-Path -LiteralPath $ExplicitPath).Path }
        return ''
    }
    $edgePaths = @(
        "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
        "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
        "$env:LOCALAPPDATA\Microsoft\Edge\Application\msedge.exe"
    )
    $chromePaths = @(
        "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
        "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
        "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe"
    )
    $list = switch ($Mode) {
        'edge'   { $edgePaths }
        'chrome' { $chromePaths }
        default  { $edgePaths + $chromePaths }
    }
    foreach ($p in $list) {
        if (-not [string]::IsNullOrWhiteSpace($p) -and (Test-Path -LiteralPath $p)) {
            return $p
        }
    }
    return ''
}

function Test-DebugPortOpen {
    param([int]$Port)
    try {
        $resp = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/json/version" -TimeoutSec 2
        return @{ ok = $true; browser = $resp.Browser; version = $resp.'Protocol-Version' }
    } catch {
        return @{ ok = $false; browser = ''; version = '' }
    }
}

function Get-CdpPageTargets {
    param([int]$Port)
    try {
        $list = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/json/list" -TimeoutSec 3
        $pages = @()
        foreach ($item in $list) {
            if ($item.type -ne 'page' -or [string]::IsNullOrWhiteSpace($item.webSocketDebuggerUrl)) { continue }
            if ($item.url -match '^devtools://') { continue }
            if (-not [string]::IsNullOrWhiteSpace($UrlPattern) -and ($item.url -notmatch $UrlPattern)) { continue }
            $pages += $item
        }
        return $pages
    } catch {
        return @()
    }
}

function Invoke-CdpBatchOnTarget {
    <#
    .SYNOPSIS
      通过 .NET ClientWebSocket 向指定页面 target 执行一组 CDP 命令（零外部依赖，兼容 PS 5.1 & PS 7+）。
    #>
    param(
        [string]$WsUrl,
        [array]$Commands,
        [int]$TimeoutMs = 5000
    )
    $ws = New-Object System.Net.WebSockets.ClientWebSocket
    $cts = New-Object System.Threading.CancellationTokenSource($TimeoutMs)
    try {
        $ws.ConnectAsync([Uri]$WsUrl, $cts.Token).GetAwaiter().GetResult() | Out-Null

        # 一次性发送所有命令（每条带唯一递增 id）
        $pendingIds = @{}
        $nextId = 1
        foreach ($cmd in $Commands) {
            $cmd['id'] = $nextId
            $pendingIds[$nextId] = $cmd['method']
            $json = $cmd | ConvertTo-Json -Depth 10 -Compress
            $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
            $seg = New-Object 'System.ArraySegment[byte]' -ArgumentList (,$bytes)
            $ws.SendAsync($seg, [System.Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult() | Out-Null
            $nextId++
        }

        $results = @{}
        $buf = New-Object byte[] 65536
        $mem = New-Object System.IO.MemoryStream
        while ($pendingIds.Count -gt 0 -and $ws.State -eq [System.Net.WebSockets.WebSocketState]::Open) {
            $mem.SetLength(0)
            do {
                $rseg = New-Object 'System.ArraySegment[byte]' -ArgumentList (,$buf)
                $recv = $ws.ReceiveAsync($rseg, $cts.Token).GetAwaiter().GetResult()
                if ($recv.MessageType -eq [System.Net.WebSockets.WebSocketMessageType]::Close) {
                    break
                }
                $mem.Write($buf, 0, $recv.Count)
            } while (-not $recv.EndOfMessage)

            if ($mem.Length -eq 0) { break }
            $text = [System.Text.Encoding]::UTF8.GetString($mem.ToArray())
            $msg = $null
            try { $msg = $text | ConvertFrom-Json } catch { continue }
            if ($null -ne $msg -and $msg.PSObject.Properties['id']) {
                $id = [int]$msg.id
                if ($pendingIds.ContainsKey($id)) {
                    $results[$pendingIds[$id]] = $msg
                    $pendingIds.Remove($id)
                }
            }
        }
        return @{ ok = $true; results = $results; error = '' }
    } catch {
        return @{ ok = $false; results = @{}; error = $_.Exception.Message }
    } finally {
        try {
            if ($ws.State -eq [System.Net.WebSockets.WebSocketState]::Open) {
                $ws.CloseAsync([System.Net.WebSockets.WebSocketCloseStatus]::NormalClosure, 'done', [System.Threading.CancellationToken]::None).GetAwaiter().GetResult() | Out-Null
            }
        } catch {}
        try { $ws.Dispose() } catch {}
        try { $cts.Dispose() } catch {}
    }
}

function Build-InjectedJs {
    param(
        [string]$EndpointUrl,
        [string]$AuthToken,
        [string]$Cid,
        [string]$HostLabel,
        [int]$SampleMs,
        [string]$ExternalJsPath
    )

    $epJson = $EndpointUrl | ConvertTo-Json -Compress
    $tokJson = $AuthToken | ConvertTo-Json -Compress
    $cidJson = $Cid | ConvertTo-Json -Compress
    $hostJson = $HostLabel | ConvertTo-Json -Compress

    $bootstrap = @"
(function() {
  if (window.__siptraceAutoInstalled) return;
  window.__siptraceAutoInstalled = true;
  var opts = {
    endpoint: $epJson,
    token: $tokJson,
    clientId: $cidJson,
    host: $hostJson,
    intervalMs: $SampleMs
  };
  try {
    if (typeof window.createSIPTraceProbe === 'function') {
      var probe = window.createSIPTraceProbe(opts);
      window.__siptraceProbe = probe;
      probe.installAutoHook({ debug: false });
      if (window.ua && typeof window.ua.on === 'function') {
        probe.attachJsSIP(window.ua);
      }
    }
  } catch (e) {}
})();
"@

    if (-not [string]::IsNullOrWhiteSpace($ExternalJsPath) -and (Test-Path -LiteralPath $ExternalJsPath)) {
        $rawJs = Get-Content -LiteralPath $ExternalJsPath -Raw -Encoding UTF8
        # 兼容去掉 ESM export 关键字以便直接注入任意页面
        $rawJs = $rawJs -replace '(?m)^export\s+function\s+createSIPTraceProbe', 'function createSIPTraceProbe'
        return "$rawJs`r`n$bootstrap"
    }

    # 内置零依赖紧凑探针（单文件绿色拷贝到任意 Windows 坐席机即可直接运行，不依赖外部 .js 文件）
    return @"
(function() {
  if (window.__siptraceAutoInstalled) return;
  window.__siptraceAutoInstalled = true;
  var ENDPOINT = $epJson;
  var TOKEN = $tokJson;
  var CLIENT_ID = $cidJson;
  var HOST = $hostJson;
  var INTERVAL_MS = $SampleMs;

  function send(payload) {
    try {
      fetch(ENDPOINT, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(TOKEN ? { Authorization: 'Bearer ' + TOKEN } : {})
        },
        body: JSON.stringify(Object.assign({ clientId: CLIENT_ID, host: HOST }, payload)),
        keepalive: true
      }).catch(function() {});
    } catch (e) {}
  }

  function isMicMuted(pc) {
    try {
      var senders = pc.getSenders ? pc.getSenders() : [];
      for (var i = 0; i < senders.length; i++) {
        var tr = senders[i] && senders[i].track;
        if (tr && tr.kind === 'audio' && tr.enabled === false) return true;
      }
    } catch (e) {}
    return false;
  }

  async function sample(pc, callId, firstTsMs, prev, ending) {
    var pending = pendingFor(callId);
    var out = {
      callId: callId || '', srcIp: '', srcPort: 0, dstIp: '', dstPort: 0, ssrc: 0,
      packetsReceived: 0, packetsLost: 0, packetsSent: 0, jitterMs: 0, rttMs: 0,
      audioLevel: 0, concealedSamples: 0, iceLocalType: '', iceRemoteType: '',
      iceLocalIp: '', iceRemoteIp: '', micMuted: isMicMuted(pc), codec: '',
      firstTsMs: firstTsMs, lastTsMs: Date.now()
    };
    try {
      var report = await pc.getStats();
      var lc = new Map(), rc = new Map(), codecs = new Map(), selPair = '';
      report.forEach(function(s) {
        if (s.type === 'local-candidate') lc.set(s.id, s);
        else if (s.type === 'remote-candidate') rc.set(s.id, s);
        else if (s.type === 'codec') codecs.set(s.id, s);
        else if (s.type === 'transport' && s.selectedCandidatePairId) selPair = s.selectedCandidatePairId;
      });
      report.forEach(function(s) {
        if (s.type === 'inbound-rtp' && (s.kind === 'audio' || !s.kind)) {
          var rec = +s.packetsReceived || 0, lost = +s.packetsLost || 0, conc = +s.concealedSamples || 0;
          out.packetsReceived = Math.max(0, rec - (prev.rec || 0)); prev.rec = rec;
          out.packetsLost = Math.max(0, lost - (prev.lost || 0)); prev.lost = lost;
          out.concealedSamples = Math.max(0, conc - (prev.conc || 0)); prev.conc = conc;
          out.ssrc = +s.ssrc || 0;
          out.jitterMs = Math.round((+s.jitter || 0) * 10000) / 10;
          out.audioLevel = +s.audioLevel || 0;
          if (s.codecId && codecs.has(s.codecId)) out.codec = codecs.get(s.codecId).mimeType || '';
        } else if (s.type === 'outbound-rtp' && (s.kind === 'audio' || !s.kind)) {
          var sent = +s.packetsSent || 0;
          out.packetsSent = Math.max(0, sent - (prev.sent || 0)); prev.sent = sent;
        } else if (s.type === 'remote-inbound-rtp') {
          out.rttMs = Math.round((+s.roundTripTime || 0) * 10000) / 10;
          if (!out.jitterMs && s.jitter) out.jitterMs = Math.round(+s.jitter * 10000) / 10;
        } else if (s.type === 'candidate-pair' && (s.id === selPair || (s.nominated && s.state === 'succeeded'))) {
          var l = lc.get(s.localCandidateId), r = rc.get(s.remoteCandidateId);
          if (l) { out.iceLocalType = l.candidateType || ''; out.iceLocalIp = l.address || l.ip || ''; out.srcIp = out.iceLocalIp; out.srcPort = +l.port || 0; }
          if (r) { out.iceRemoteType = r.candidateType || ''; out.iceRemoteIp = r.address || r.ip || ''; out.dstIp = out.iceRemoteIp; out.dstPort = +r.port || 0; }
          if (!out.rttMs && s.currentRoundTripTime) out.rttMs = Math.round(s.currentRoundTripTime * 10000) / 10;
        }
      });
      send({ callId: callId || '', sip: pending, stats: out });
    } catch (e) {
      if (pending.length) send({ callId: callId || '', sip: pending });
    }
  }

  var lastCallId = '';
  var sipBuf = new Map();
  var activeCalls = new Set();
  function pendingFor(cid) {
    if (cid && sipBuf.has(cid)) {
      var arr = sipBuf.get(cid).splice(0);
      if (arr.length) return arr;
    }
    return [];
  }
  function captureSIP(text, dir) {
    if (typeof text !== 'string') return;
    var t = text.trim();
    if (!/^(SIP\/2\.0 |[A-Z]{3,16} )/.test(t) || !/^Call-ID:/im.test(t)) return;
    var m = t.match(/^Call-ID:\s*(.+)$/im);
    var cid = m ? m[1].trim() : lastCallId;
    if (!cid) return;
    lastCallId = cid;
    if (!sipBuf.has(cid)) sipBuf.set(cid, []);
    sipBuf.get(cid).push({ tsMs: Date.now(), dir: dir, raw: t });
    if (/^(SIP\/2\.0 [456]\d\d |CANCEL |BYE )/m.test(t) && !activeCalls.has(cid)) {
      var arr = pendingFor(cid);
      if (arr.length) send({ callId: cid, sip: arr });
    }
  }

  var OrigWS = window.WebSocket;
  if (typeof OrigWS === 'function') {
    function PWS() {
      var ws = new (Function.prototype.bind.apply(OrigWS, [null].concat(Array.prototype.slice.call(arguments))))();
      var origSend = ws.send;
      ws.send = function(d) { captureSIP(d, 'out'); return origSend.apply(this, arguments); };
      ws.addEventListener('message', function(ev) { captureSIP(ev.data, 'in'); });
      return ws;
    }
    PWS.prototype = OrigWS.prototype;
    ['CONNECTING','OPEN','CLOSING','CLOSED'].forEach(function(k, i) { try { PWS[k] = OrigWS[k] != null ? OrigWS[k] : i; } catch(e){} });
    window.WebSocket = PWS;
  }

  var OrigPC = window.RTCPeerConnection;
  if (typeof OrigPC === 'function') {
    function PPC() {
      var pc = new (Function.prototype.bind.apply(OrigPC, [null].concat(Array.prototype.slice.call(arguments))))();
      var prev = {}, cid = lastCallId, firstTs = Date.now(), timer = null;
      function start() {
        if (timer) return;
        cid = cid || lastCallId; firstTs = Date.now();
        if (cid) activeCalls.add(cid);
        timer = setInterval(function() { sample(pc, cid, firstTs, prev, false); }, INTERVAL_MS);
        sample(pc, cid, firstTs, prev, false);
      }
      function stop() {
        if (!timer) return;
        clearInterval(timer); timer = null;
        if (cid) activeCalls.delete(cid);
        sample(pc, cid, firstTs, prev, true);
      }
      pc.addEventListener('connectionstatechange', function() {
        if (pc.connectionState === 'connected') start();
        else if (['closed','failed','disconnected'].indexOf(pc.connectionState) >= 0) stop();
      });
      pc.addEventListener('iceconnectionstatechange', function() {
        if (pc.connectionState === 'connected' || pc.iceConnectionState === 'connected' || pc.iceConnectionState === 'completed') start();
        else if (['closed','failed','disconnected'].indexOf(pc.iceConnectionState) >= 0) stop();
      });
      return pc;
    }
    PPC.prototype = OrigPC.prototype;
    window.RTCPeerConnection = PPC;
  }
})();
"@
}

# ==================== 主流程 ====================
$resolvedEndpoint = Resolve-IngestEndpoint -Url $ServerUrl -Explicit $Endpoint
$resolvedClientId = Resolve-SafeClientId -Raw $ClientId
$isAdmin = Test-IsAdministrator
$browserExe = Find-ChromiumBrowser -Mode $Browser -ExplicitPath $BrowserPath
$profileDir = if (-not [string]::IsNullOrWhiteSpace($UserDataDir)) { $UserDataDir } else { Join-Path $env:LOCALAPPDATA 'SIPTrace\browser-profile' }

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " SIPTrace 浏览器 WebRTC 无管理员权限自动注入探针 (CDP)" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host (" 运行权限 : {0}" -f ($(if ($isAdmin) { 'Administrator' } else { '标准用户（无需管理员权限）' })))
Write-Host (" 浏览器   : {0}" -f ($(if ($browserExe) { $browserExe } else { '未自动检测到 Edge/Chrome' })))
Write-Host (" 调试端口 : 127.0.0.1:{0}  (仅本机回环监听)" -f $DebugPort)
Write-Host (" 终端标识 : {0}  (Host: {1})" -f $resolvedClientId, $HostName)
Write-Host (" 上报地址 : {0}" -f $resolvedEndpoint)
if (-not $AttachOnly) {
    Write-Host (" 目标页面 : {0}" -f $TargetUrl)
}

if ($TestOnly) {
    $portState = Test-DebugPortOpen -Port $DebugPort
    Write-Host (" 端口状态 : {0}" -f ($(if ($portState.ok) { "已就绪 ($($portState.browser))" } else { '未占用（运行时将自动启动独立浏览器实例）' })))
    Write-Host "`n[TestOnly] 本机无管理员权限浏览器自动注入自检完成。" -ForegroundColor Green
    exit 0
}

if ([string]::IsNullOrWhiteSpace($Token)) {
    Write-Error "缺少 -Token 参数（请传入服务端 webrtc.tokens 配置的 Bearer Token）。"
    exit 1
}

# 1) 启动或附着浏览器调试端口
$portState = Test-DebugPortOpen -Port $DebugPort
if (-not $portState.ok) {
    if ($AttachOnly) {
        Write-Error "未在 127.0.0.1:$DebugPort 检测到已开启远程调试的浏览器；请去掉 -AttachOnly 由脚本自动拉起，或先带 --remote-debugging-port=$DebugPort 启动浏览器。"
        exit 1
    }
    if ([string]::IsNullOrWhiteSpace($browserExe)) {
        Write-Error "未找到 Edge 或 Chrome，请通过 -BrowserPath 手动指定浏览器可执行文件路径。"
        exit 1
    }
    New-Item -ItemType Directory -Path $profileDir -Force | Out-Null
    $argList = @(
        "--remote-debugging-port=$DebugPort",
        "--remote-allow-origins=*",
        "--user-data-dir=`"$profileDir`"",
        "--no-first-run",
        "--no-default-browser-check"
    )
    if ($AllowInsecureLocal) {
        $argList += "--allow-running-insecure-content"
        $argList += "--disable-web-security"
    }
    if (-not [string]::IsNullOrWhiteSpace($TargetUrl)) {
        $argList += $TargetUrl
    }
    Write-Host (" 正在以当前用户权限启动独立浏览器实例（配置目录：{0}）..." -f $profileDir) -ForegroundColor Yellow
    Start-Process -FilePath $browserExe -ArgumentList $argList | Out-Null

    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Milliseconds 500
        $portState = Test-DebugPortOpen -Port $DebugPort
        if ($portState.ok) { break }
    }
    if (-not $portState.ok) {
        Write-Error "等待 127.0.0.1:$DebugPort 调试端口就绪超时。"
        exit 1
    }
}

Write-Host (" CDP 已就绪: {0}（开始持续自动注入，按 Ctrl+C 退出）" -f $portState.browser) -ForegroundColor Green

# 2) 构造注入脚本并轮询所有软电话标签页（刷新/新开标签页自动生效）
$injectedJs = Build-InjectedJs -EndpointUrl $resolvedEndpoint -AuthToken $Token -Cid $resolvedClientId `
    -HostLabel $HostName -SampleMs $IntervalMs -ExternalJsPath $ProbeJsPath

$lastInjectedCount = -1
while ($true) {
    $pages = Get-CdpPageTargets -Port $DebugPort
    $okCount = 0
    foreach ($pg in $pages) {
        $cmds = @(
            @{ method = 'Page.enable'; params = @{} },
            @{ method = 'Page.addScriptToEvaluateOnNewDocument'; params = @{ source = $injectedJs } },
            @{ method = 'Runtime.evaluate'; params = @{ expression = $injectedJs; silent = $true } }
        )
        $res = Invoke-CdpBatchOnTarget -WsUrl $pg.webSocketDebuggerUrl -Commands $cmds -TimeoutMs 4000
        if ($res.ok) {
            $okCount++
            $evalRes = $res.results['Runtime.evaluate']
            $wasNew = $false
            if ($null -ne $evalRes -and $evalRes.PSObject.Properties['result'] -and $evalRes.result.PSObject.Properties['result']) {
                if ($evalRes.result.result.type -eq 'undefined' -and $evalRes.result.result.PSObject.Properties['description']) {
                    $wasNew = $false
                }
            }
            # 通过检查首次注入或页面变化输出简明日志
            if ($okCount -gt $lastInjectedCount -or $wasNew) {
                Write-Host ("[{0}] 探针已注入/保持生效 -> {1}" -f (Get-Date -Format 'HH:mm:ss'), $pg.url) -ForegroundColor DarkGreen
            }
        }
    }
    if ($okCount -ne $lastInjectedCount) {
        Write-Host ("[{0}] 当前受监控标签页数量: {1}" -f (Get-Date -Format 'HH:mm:ss'), $okCount) -ForegroundColor Cyan
        $lastInjectedCount = $okCount
    }
    Start-Sleep -Seconds ([Math]::Max(1, $PollSec))
}
