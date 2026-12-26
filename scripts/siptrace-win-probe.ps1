<#
.SYNOPSIS
  SIPTrace Windows 桌面软电话与终端侧无管理员权限遥测探针（绿色单文件，PowerShell 5.1+ / 7+）

.DESCRIPTION
  无需管理员权限、无需安装 Npcap/WinPcap、不改系统配置，直接以当前 Windows 登录用户运行：
    1. 自动发现并增量监听常见 Windows 桌面软电话在用户目录下的本地日志
       （MicroSIP / Linphone / Zoiper / 3CX / Bria / X-Lite / EyeBeam / PhonerLite / tSIP 或 -LogPaths 自定义路径），
       解析明文 SIP 报文（INVITE/200 OK/BYE/4xx/5xx）并提取 Call-ID；
    2. 通话期间周期采集终端侧本机状态：
       - Windows Core Audio 默认麦克风静音状态、音量与默认麦克风/扬声器设备名；
       - 活跃网卡、Wi-Fi 信号强度/速率（netsh wlan）、VPN 适配器与默认路由变化；
       - 软电话进程与活跃 SIP/RTP 端口；
       - 本机到 SIP/媒体网关的网络 RTT 与时钟偏差；
    3. 通过 HTTPS/HTTP POST 上报至 SIPTrace 现有 POST /api/ingest/webrtc 接口，
       与服务端核心网元（Kamailio / FreeSWITCH / RTPengine）采集的信令和 RTP 自动按 Call-ID 关联。

.EXAMPLE
  # 最简用法（连接实验室，自动发现软电话日志与默认设备）
  powershell -ExecutionPolicy Bypass -File .\siptrace-win-probe.ps1 -ServerUrl http://192.168.21.144:8080 -Token lab-webrtc-token-2026 -Project default -Env prod

.EXAMPLE
  # 指定自定义软电话日志文件与 SIP 网关 IP
  powershell -ExecutionPolicy Bypass -File .\siptrace-win-probe.ps1 -ServerUrl http://192.168.21.144:8080 -Token lab-webrtc-token-2026 -Project default -Env prod -ClientId win-seat-1001 -LogPaths "$env:APPDATA\MicroSIP\MicroSIP.log" -SipServerIP 192.168.21.144

.EXAMPLE
  # 本机能力自检（不上报数据）
  powershell -ExecutionPolicy Bypass -File .\siptrace-win-probe.ps1 -TestOnly

.EXAMPLE
  # 单次采样并立即上报验证（可选附带测试 Call-ID）
  powershell -ExecutionPolicy Bypass -File .\siptrace-win-probe.ps1 -ServerUrl http://192.168.21.144:8080 -Token lab-webrtc-token-2026 -Project default -Env prod -Once -CallId "test-win-probe-1"
#>
[CmdletBinding()]
param(
    [string]$ServerUrl = 'http://192.168.21.144:8080',
    [string]$Endpoint = '',
    [string]$Token = '',
    [string]$ClientId = '',
    [string]$HostName = $env:COMPUTERNAME,
    [int]$IntervalSec = 5,
    [int]$IdleIntervalSec = 5,
    [string[]]$LogPaths = @(),
    [string]$SipServerIP = '',
    [string]$CallId = '',
    # M12：Token 未绑定固定租户时必填——服务端校验该 (project, env) 已登记，
    # 未登记一律拒绝（先在管理台「概览 → 新增环境」创建）。
    [string]$Project = '',
    [string]$Env = '',
    [switch]$Once,
    [switch]$TestOnly,
    [switch]$ReadTailOnStart
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

# 确保 PowerShell 5.1 启用 TLS 1.2
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {}

function Resolve-IngestEndpoint {
    param([string]$Url, [string]$Explicit)
    if (-not [string]::IsNullOrWhiteSpace($Explicit)) {
        return $Explicit.Trim()
    }
    $u = $Url.Trim().TrimEnd('/')
    if ($u -match '/api/ingest/webrtc$') {
        return $u
    }
    return "$u/api/ingest/webrtc"
}

function Resolve-SafeClientId {
    param([string]$Raw)
    $id = if ([string]::IsNullOrWhiteSpace($Raw)) { "win-$env:USERNAME" } else { $Raw.Trim() }
    $id = $id -replace '[^A-Za-z0-9._-]', '-'
    if ($id.Length -gt 64) { $id = $id.Substring(0, 64) }
    if ([string]::IsNullOrWhiteSpace($id)) { return 'win-client' }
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

#region Windows Core Audio (纯用户态 COM，无需管理员权限)
$script:AudioProbeReady = $false
try {
    if (-not ('SipTraceAudioProbe' -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public class AudioDeviceInfo
{
    public string CaptureDevice { get; set; }
    public string RenderDevice { get; set; }
    public bool MicMuted { get; set; }
    public int MicVolumePercent { get; set; }
    public string Error { get; set; }
}

public static class SipTraceAudioProbe
{
    [ComImport, Guid("BCDE0395-E52F-467C-8E3D-C4579291692E")]
    private class MMDeviceEnumeratorCom {}

    [StructLayout(LayoutKind.Sequential)]
    internal struct PROPERTYKEY
    {
        public Guid fmtid;
        public uint pid;
    }

    [StructLayout(LayoutKind.Explicit, Size = 24)]
    internal struct PROPVARIANT
    {
        [FieldOffset(0)] public ushort vt;
        [FieldOffset(8)] public IntPtr ptr;
    }

    [DllImport("ole32.dll")]
    private static extern int PropVariantClear(ref PROPVARIANT pvar);

    [ComImport, Guid("886d8eeb-8cf2-4446-8d02-cdba1dbdcf99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IPropertyStore
    {
        [PreserveSig] int GetCount(out uint cProps);
        [PreserveSig] int GetAt(uint iProp, out PROPERTYKEY pkey);
        [PreserveSig] int GetValue(ref PROPERTYKEY key, out PROPVARIANT pv);
    }

    [ComImport, Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IMMDevice
    {
        [PreserveSig] int Activate(ref Guid iid, int dwClsCtx, IntPtr pActivationParams, [MarshalAs(UnmanagedType.IUnknown)] out object ppInterface);
        [PreserveSig] int OpenPropertyStore(int stgmAccess, out IPropertyStore ppProperties);
        [PreserveSig] int GetId([MarshalAs(UnmanagedType.LPWStr)] out string ppstrId);
        [PreserveSig] int GetState(out int pdwState);
    }

    [ComImport, Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IMMDeviceEnumerator
    {
        [PreserveSig] int EnumAudioEndpoints(int dataFlow, int dwStateMask, out IntPtr ppDevices);
        [PreserveSig] int GetDefaultAudioEndpoint(int dataFlow, int role, out IMMDevice ppEndpoint);
    }

    [ComImport, Guid("5CDF2C82-841E-4546-9722-0CF74078229A"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IAudioEndpointVolume
    {
        [PreserveSig] int RegisterControlChangeNotify(IntPtr pNotify);
        [PreserveSig] int UnregisterControlChangeNotify(IntPtr pNotify);
        [PreserveSig] int GetChannelCount(out uint pnChannelCount);
        [PreserveSig] int SetMasterVolumeLevel(float fLevelDB, ref Guid pguidEventContext);
        [PreserveSig] int SetMasterVolumeLevelScalar(float fLevel, ref Guid pguidEventContext);
        [PreserveSig] int GetMasterVolumeLevel(out float pfLevelDB);
        [PreserveSig] int GetMasterVolumeLevelScalar(out float pfLevel);
        [PreserveSig] int SetChannelVolumeLevel(uint nChannel, float fLevelDB, ref Guid pguidEventContext);
        [PreserveSig] int SetChannelVolumeLevelScalar(uint nChannel, float fLevel, ref Guid pguidEventContext);
        [PreserveSig] int GetChannelVolumeLevel(uint nChannel, out float pfLevelDB);
        [PreserveSig] int GetChannelVolumeLevelScalar(uint nChannel, out float pfLevel);
        [PreserveSig] int SetMute([MarshalAs(UnmanagedType.Bool)] bool bMute, ref Guid pguidEventContext);
        [PreserveSig] int GetMute(out bool pbMute);
    }

    private static string GetFriendlyName(IMMDevice dev)
    {
        if (dev == null) return "";
        try
        {
            IPropertyStore store;
            if (dev.OpenPropertyStore(0, out store) != 0 || store == null) return "";
            var key = new PROPERTYKEY { fmtid = new Guid("a45c254e-df1c-4efd-8020-67d146a850e0"), pid = 14 };
            PROPVARIANT pv;
            if (store.GetValue(ref key, out pv) == 0 && pv.vt == 31 && pv.ptr != IntPtr.Zero)
            {
                string name = Marshal.PtrToStringUni(pv.ptr) ?? "";
                PropVariantClear(ref pv);
                return name;
            }
        }
        catch {}
        return "";
    }

    private static IMMDevice GetDefaultDevice(IMMDeviceEnumerator enumerator, int dataFlow)
    {
        try
        {
            IMMDevice dev;
            // 优先取 eConsole(0)，回退 eCommunications(2)
            if (enumerator.GetDefaultAudioEndpoint(dataFlow, 0, out dev) == 0 && dev != null) return dev;
            if (enumerator.GetDefaultAudioEndpoint(dataFlow, 2, out dev) == 0 && dev != null) return dev;
        }
        catch {}
        return null;
    }

    public static AudioDeviceInfo Query()
    {
        var info = new AudioDeviceInfo();
        try
        {
            var enumerator = (IMMDeviceEnumerator)(new MMDeviceEnumeratorCom());
            IMMDevice mic = GetDefaultDevice(enumerator, 1); // eCapture
            IMMDevice spk = GetDefaultDevice(enumerator, 0); // eRender
            if (mic != null)
            {
                info.CaptureDevice = GetFriendlyName(mic);
                Guid iid = typeof(IAudioEndpointVolume).GUID;
                object volObj;
                if (mic.Activate(ref iid, 23, IntPtr.Zero, out volObj) == 0 && volObj != null)
                {
                    var vol = (IAudioEndpointVolume)volObj;
                    bool muted;
                    float level;
                    if (vol.GetMute(out muted) == 0) info.MicMuted = muted;
                    if (vol.GetMasterVolumeLevelScalar(out level) == 0) info.MicVolumePercent = (int)Math.Round(level * 100.0);
                }
            }
            if (spk != null)
            {
                info.RenderDevice = GetFriendlyName(spk);
            }
        }
        catch (Exception ex)
        {
            info.Error = ex.Message;
        }
        return info;
    }
}
"@
    }
    $script:AudioProbeReady = $true
} catch {
    $script:AudioProbeReady = $false
}
#endregion

function Get-DefaultLogCandidates {
    $dirs = @(
        (Join-Path $env:APPDATA 'MicroSIP'),
        (Join-Path $env:LOCALAPPDATA 'linphone\log'),
        (Join-Path $env:APPDATA 'linphone\log'),
        (Join-Path $env:APPDATA 'Zoiper\Logs'),
        (Join-Path $env:APPDATA 'Zoiper5\Logs'),
        (Join-Path $env:APPDATA '3CXPhone for Windows\Logs'),
        (Join-Path $env:LOCALAPPDATA '3CX'),
        (Join-Path $env:LOCALAPPDATA 'CounterPath'),
        (Join-Path $env:APPDATA 'CounterPath'),
        (Join-Path $env:APPDATA 'PhonerLite'),
        (Join-Path $env:APPDATA 'tSIP')
    )
    $found = New-Object System.Collections.Generic.List[string]
    foreach ($d in $dirs) {
        if ([string]::IsNullOrWhiteSpace($d) -or -not (Test-Path -LiteralPath $d)) { continue }
        $item = Get-Item -LiteralPath $d -ErrorAction SilentlyContinue
        if ($null -eq $item) { continue }
        if (-not $item.PSIsContainer) {
            $found.Add($item.FullName)
            continue
        }
        Get-ChildItem -LiteralPath $d -Filter '*.log' -File -Recurse -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending |
            Select-Object -First 4 |
            ForEach-Object { $found.Add($_.FullName) }
    }
    return @($found | Select-Object -Unique)
}

function Get-LocalNetworkSnapshot {
    $snap = [ordered]@{
        LocalIP      = ''
        Adapters     = @()
        VpnAdapters  = @()
        DefaultRoute = ''
        WifiSummary  = ''
    }
    try {
        $up = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' })
        $snap.Adapters = @($up | ForEach-Object { "$($_.Name)($($_.InterfaceDescription))" })
        $snap.VpnAdapters = @($up | Where-Object {
            ($_.Name -match 'vpn|wg|wireguard|tun|tap|cisco|anyconnect|forti|globalprotect|zerotier|tailscale|ppp') -or
            ($_.InterfaceDescription -match 'vpn|wireguard|wintun|tap-windows|cisco|anyconnect|fortinet|pangp|zerotier|tailscale|wan miniport')
        } | ForEach-Object { $_.Name })
    } catch {}

    try {
        $routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric, InterfaceMetric)
        if ($routes.Count -gt 0) {
            $best = $routes[0]
            $ifName = (Get-NetAdapter -InterfaceIndex $best.InterfaceIndex -ErrorAction SilentlyContinue).Name
            $snap.DefaultRoute = "$ifName->$($best.NextHop)"
        }
    } catch {}

    try {
        $ip = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' -and $_.PrefixOrigin -ne 'WellKnown' } |
            Sort-Object InterfaceMetric |
            Select-Object -First 1
        if ($null -ne $ip) { $snap.LocalIP = $ip.IPAddress }
    } catch {}

    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = 'netsh.exe'
        $psi.Arguments = 'wlan show interfaces'
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.CreateNoWindow = $true
        $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
        $proc = [System.Diagnostics.Process]::Start($psi)
        $wlanOut = $proc.StandardOutput.ReadToEnd()
        $proc.WaitForExit(2000) | Out-Null
        if ($proc.ExitCode -eq 0 -and $wlanOut) {
            $ssid = ''
            $signal = ''
            $radio = ''
            $rate = ''
            foreach ($ln in ($wlanOut -split "\r?\n")) {
                if ($ln -match '^\s*(SSID)\s*:\s*(.+)$' -and $ln -notmatch 'BSSID') { $ssid = $Matches[2].Trim() }
                elseif ($ln -match '^\s*(Signal|信号)\s*:\s*(.+)$') { $signal = $Matches[2].Trim() }
                elseif ($ln -match '^\s*(Radio type|无线电类型)\s*:\s*(.+)$') { $radio = $Matches[2].Trim() }
                elseif ($ln -match '^\s*(Receive rate|接收速率)(?:\s*\([^)]+\))?\s*:\s*(.+)$') { $rate = $Matches[2].Trim() }
            }
            if ($ssid -or $signal) {
                $snap.WifiSummary = "SSID=$ssid Signal=$signal Radio=$radio Rx=${rate}Mbps"
            }
        }
    } catch {}

    return $snap
}

function Get-SoftphoneEndpoints {
    param([string]$TargetIp)
    $pattern = 'microsip|linphone|zoiper|3cx|bria|x-lite|eyebeam|phoner|tsip|baresip|sipp|sipgate|yealink|grandstream|cisco'
    $procs = @{}
    $matched = New-Object System.Collections.Generic.List[string]
    try {
        foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) {
            if ($p.ProcessName -match $pattern) {
                $procs[$p.Id] = $p.ProcessName
            }
        }
    } catch {}

    $udpPorts = New-Object System.Collections.Generic.List[int]
    try {
        foreach ($ep in (Get-NetUDPEndpoint -ErrorAction SilentlyContinue)) {
            if ($procs.ContainsKey($ep.OwningProcess)) {
                $udpPorts.Add([int]$ep.LocalPort)
                $matched.Add("$($procs[$ep.OwningProcess])(pid=$($ep.OwningProcess) udp:$($ep.LocalAddress):$($ep.LocalPort))")
            }
        }
    } catch {}

    if ([string]::IsNullOrWhiteSpace($TargetIp)) {
        # 尝试从 SIP 常见端口或软电话 TCP/WSS 连接中发现对端服务器 IP
        try {
            $conns = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object {
                $_.RemotePort -in @(5060, 5061, 8089, 8443, 7443, 4443) -or
                ($procs.ContainsKey($_.OwningProcess) -and $_.RemoteAddress -notlike '127.*' -and $_.RemoteAddress -ne '::1')
            })
            if ($conns.Count -gt 0) {
                $TargetIp = $conns[0].RemoteAddress
            }
        } catch {}
    }

    return [ordered]@{
        PeerIP   = $TargetIp
        UDPPorts = @($udpPorts | Select-Object -Unique)
        Matches  = @($matched | Select-Object -First 8)
    }
}

function Measure-GatewayRttMs {
    param([string]$Target)
    if ([string]::IsNullOrWhiteSpace($Target)) { return 0.0 }
    try {
        $ping = New-Object System.Net.NetworkInformation.Ping
        $vals = New-Object System.Collections.Generic.List[double]
        for ($i = 0; $i -lt 2; $i++) {
            $reply = $ping.Send($Target, 1000)
            if ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                $vals.Add([double]$reply.RoundtripTime)
            }
        }
        if ($vals.Count -gt 0) {
            return [Math]::Round(($vals | Measure-Object -Average).Average, 1)
        }
    } catch {}
    return 0.0
}

function Measure-ServerClockSkewSec {
    param([string]$Url)
    try {
        $u = [Uri]$Url
        $base = "$($u.Scheme)://$($u.Authority)/"
        $req = [System.Net.HttpWebRequest]::Create($base)
        $req.Method = 'HEAD'
        $req.Timeout = 3000
        $resp = $req.GetResponse()
        $dateHdr = $resp.Headers['Date']
        $resp.Close()
        if ($dateHdr) {
            $srvUtc = [DateTimeOffset]::Parse($dateHdr).UtcDateTime
            return [Math]::Round(([DateTime]::UtcNow - $srvUtc).TotalSeconds, 2)
        }
    } catch {}
    return $null
}

function Extract-SipMessagesFromText {
    param(
        [string]$Chunk,
        [string]$FallbackLocalIP,
        [string]$FallbackRemoteIP
    )
    $results = New-Object System.Collections.Generic.List[hashtable]
    if ([string]::IsNullOrWhiteSpace($Chunk)) { return $results }

    # 去除 UTF-8 BOM 与零宽字符，避免首行起始行匹配失败
    $Chunk = $Chunk.TrimStart([char]0xFEFF, [char]0x200B)
    # 兼容 MicroSIP / Linphone / Zoiper / 3CX / Bria 等带行前缀的日志：先在行内识别 SIP 起始行
    $lines = $Chunk -split "\r?\n"
    $inMsg = $false
    $dir = 'out'
    $buf = New-Object System.Collections.Generic.List[string]
    $startLine = '^.*?((?:INVITE|ACK|BYE|CANCEL|REGISTER|OPTIONS|INFO|UPDATE|PRACK|REFER|NOTIFY|SUBSCRIBE|MESSAGE)\s+sips?:\S+\s+SIP/2\.0|SIP/2\.0\s+[1-6]\d{2}\s+.*)$'

    # 注意：PowerShell scriptblock 内赋值不会写回函数作用域（动态作用域副本），
    # 因此 flush 逻辑必须内联执行，否则第二条 SIP 报文会合并进第一条。
    foreach ($ln in $lines) {
        if ($ln -match $startLine) {
            # 先捕获起始行与方向（$Matches 会被后续 -match 覆盖，必须立刻保存到局部变量）
            $firstLine = $Matches[1].TrimEnd()
            $prefix = $ln.Substring(0, $ln.Length - $Matches[1].Length)
            if ($prefix -match '(?i)(recv|received|rx|incoming|<<<|<--|from\s)') {
                $dir = 'in'
            } else {
                $dir = 'out'
            }
            # flush 当前缓冲
            if ($inMsg -and $buf.Count -gt 0) {
                $hasCallId = $false
                foreach ($l in $buf) {
                    if ($l -match '^Call-ID:\s*(.+)$') { $hasCallId = $true; break }
                }
                if ($hasCallId) {
                    $raw = ($buf -join "`r`n") + "`r`n"
                    $results.Add(@{
                        tsMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
                        dir  = $dir
                        raw  = $raw
                    })
                }
            }
            $buf.Clear()
            $inMsg = $true
            $buf.Add($firstLine)
            continue
        }
        if (-not $inMsg) { continue }

        # 空行表示当前 SIP 报文结束
        if ([string]::IsNullOrWhiteSpace($ln)) {
            if ($inMsg -and $buf.Count -gt 0) {
                $hasCallId = $false
                foreach ($l in $buf) {
                    if ($l -match '^Call-ID:\s*(.+)$') { $hasCallId = $true; break }
                }
                if ($hasCallId) {
                    $raw = ($buf -join "`r`n") + "`r`n"
                    $results.Add(@{
                        tsMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
                        dir  = $dir
                        raw  = $raw
                    })
                }
            }
            $buf.Clear()
            $inMsg = $false
            continue
        }
        # 合法 SIP 头行（Header-Name: value）或 compact header（v:/f:/t:/i:/m:/c:）
        if ($ln -match '^[A-Za-z0-9-]+:\s*.*$') {
            $buf.Add($ln.TrimEnd())
            continue
        }
        # 遇到非 SIP 头（如下一条日志时间戳行）则结束本条报文
        if ($inMsg -and $buf.Count -gt 0) {
            $hasCallId = $false
            foreach ($l in $buf) {
                if ($l -match '^Call-ID:\s*(.+)$') { $hasCallId = $true; break }
            }
            if ($hasCallId) {
                $raw = ($buf -join "`r`n") + "`r`n"
                $results.Add(@{
                    tsMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
                    dir  = $dir
                    raw  = $raw
                })
            }
        }
        $buf.Clear()
        $inMsg = $false
    }
    # flush 末尾缓冲
    if ($inMsg -and $buf.Count -gt 0) {
        $hasCallId = $false
        foreach ($l in $buf) {
            if ($l -match '^Call-ID:\s*(.+)$') { $hasCallId = $true; break }
        }
        if ($hasCallId) {
            $raw = ($buf -join "`r`n") + "`r`n"
            $results.Add(@{
                tsMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
                dir  = $dir
                raw  = $raw
            })
        }
    }
    $buf.Clear()

    # 从 SIP 头部补全本地/远端 IP（如果调用方未指定）
    foreach ($item in $results) {
        $sipCallId = ''
        $peerIp = $FallbackRemoteIP
        if ($item.raw -match '(?im)^Call-ID:\s*(.+?)\r?$') { $sipCallId = $Matches[1].Trim() }
        if ([string]::IsNullOrWhiteSpace($peerIp) -and $item.raw -match '(?im)^(?:Via|Contact):\s*.*?(\d{1,3}(?:\.\d{1,3}){3})') {
            $cand = $Matches[1]
            if ($cand -ne $FallbackLocalIP) { $peerIp = $cand }
        }
        if ($item.dir -eq 'in') {
            $item.srcIp = $peerIp
            $item.dstIp = $FallbackLocalIP
        } else {
            $item.srcIp = $FallbackLocalIP
            $item.dstIp = $peerIp
        }
        $item.callId = $sipCallId
    }
    return ,$results
}

function Send-SipTracePayload {
    param(
        [string]$TargetEndpoint,
        [string]$AuthToken,
        [hashtable]$Payload,
        [array]$SipItems = @(),
        [string]$ReportProject = '',
        [string]$ReportEnv = ''
    )
    # 手工拼装 JSON：规避 PowerShell 5.1 ConvertTo-Json 把单元素数组拆包为对象、
    # 以及字符串尾部多个右花括号被误剥的问题（sip 必须恒为 JSON 数组）。
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('{"clientId":').Append(($Payload['clientId'] | ConvertTo-Json -Compress))
    [void]$sb.Append(',"host":').Append(($Payload['host'] | ConvertTo-Json -Compress))
    [void]$sb.Append(',"callId":').Append((($Payload['callId'] | ConvertTo-Json -Compress)))
    # M12：Token 未绑定固定租户时随载荷携带 project/env（服务端校验已登记）。
    if (-not [string]::IsNullOrWhiteSpace($ReportProject)) {
        [void]$sb.Append(',"project":').Append(($ReportProject | ConvertTo-Json -Compress))
    }
    if (-not [string]::IsNullOrWhiteSpace($ReportEnv)) {
        [void]$sb.Append(',"env":').Append(($ReportEnv | ConvertTo-Json -Compress))
    }
    [void]$sb.Append(',"stats":').Append(($Payload['stats'] | ConvertTo-Json -Depth 8 -Compress))
    [void]$sb.Append(',"sip":[')
    for ($i = 0; $i -lt $SipItems.Count; $i++) {
        if ($i -gt 0) { [void]$sb.Append(',') }
        [void]$sb.Append(($SipItems[$i] | ConvertTo-Json -Depth 6 -Compress))
    }
    [void]$sb.Append(']}')
    $json = $sb.ToString()
    if ($env:SIPTRACE_DEBUG_PAYLOAD -eq '1') {
        try {
            [System.IO.File]::WriteAllText((Join-Path $env:TEMP 'siptrace-last-payload.json'), $json, (New-Object System.Text.UTF8Encoding($false)))
        } catch {}
    }
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
    $headers = @{}
    if (-not [string]::IsNullOrWhiteSpace($AuthToken)) {
        $headers['Authorization'] = "Bearer $AuthToken"
    }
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

# ==================== 主流程 ====================
$resolvedEndpoint = Resolve-IngestEndpoint -Url $ServerUrl -Explicit $Endpoint
$resolvedClientId = Resolve-SafeClientId -Raw $ClientId
$isAdmin = Test-IsAdministrator

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " SIPTrace Windows 终端与桌面软电话探针（免管理员权限版）" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host (" 运行权限 : {0}" -f ($(if ($isAdmin) { 'Administrator' } else { '标准用户（无需管理员权限）' })))
Write-Host (" 终端标识 : {0}  (Host: {1})" -f $resolvedClientId, $HostName)
Write-Host (" 上报地址 : {0}" -f $resolvedEndpoint)
Write-Host (" CoreAudio: {0}" -f ($(if ($script:AudioProbeReady) { '可用（支持默认麦克风静音/音量/设备名检测）' } else { '不可用（将跳过音频检测）' })))

# 1) 初始化日志文件监控列表
$watchFiles = New-Object System.Collections.Generic.List[string]
$inputPaths = if ($LogPaths.Count -gt 0) { $LogPaths } else { Get-DefaultLogCandidates }
foreach ($p in $inputPaths) {
    if (Test-Path -LiteralPath $p) {
        $watchFiles.Add((Resolve-Path -LiteralPath $p).Path)
    } else {
        Write-Warning "指定的日志路径不存在，已忽略: $p"
    }
}

# 记录每个文件的初始偏移（FileShare.ReadWrite|Delete 不锁软电话写入）
$offsets = @{}
$initMode = if ($ReadTailOnStart -or $Once) { 'Tail64KB' } else { 'EndOfFile' }
foreach ($f in $watchFiles) {
    try {
        $fs = New-Object System.IO.FileStream($f, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        try {
            if ($initMode -eq 'Tail64KB') {
                # 回看模式：小文件从头读，大文件只读尾部 64KB
                $offsets[$f] = [Math]::Max(0L, [long]$fs.Length - 65536L)
            } else {
                $offsets[$f] = $fs.Length
            }
        } finally {
            $fs.Close()
        }
    } catch {
        Write-Warning "无法打开日志文件（将跳过）: $f -> $($_.Exception.Message)"
    }
}

Write-Host (" 日志监控 : 已发现 {0} 个日志文件" -f $watchFiles.Count)
foreach ($f in $watchFiles) {
    Write-Host ("            - {0}" -f $f) -ForegroundColor DarkGray
}
if ($watchFiles.Count -eq 0) {
    Write-Host "            (未自动发现软电话日志；如需采集 SIP，请在软电话设置中开启日志，或通过 -LogPaths 指定路径)" -ForegroundColor Yellow
}

# 2) 采集一次终端本地状态
$netSnap = Get-LocalNetworkSnapshot
$epSnap = Get-SoftphoneEndpoints -TargetIp $SipServerIP
$peerIP = $epSnap.PeerIP
if ([string]::IsNullOrWhiteSpace($peerIP)) {
    try { $peerIP = ([Uri]$resolvedEndpoint).Host } catch {}
}
$rttMs = Measure-GatewayRttMs -Target $peerIP
$skewSec = Measure-ServerClockSkewSec -Url $resolvedEndpoint
$audio = if ($script:AudioProbeReady) { [SipTraceAudioProbe]::Query() } else { $null }

Write-Host (" 本地网络 : IP={0}  默认路由={1}  Wi-Fi={2}" -f $netSnap.LocalIP, $netSnap.DefaultRoute, $(if ($netSnap.WifiSummary) { $netSnap.WifiSummary } else { '有线/无Wi-Fi' }))
if ($netSnap.VpnAdapters.Count -gt 0) {
    Write-Host (" VPN 网卡 : {0}" -f ($netSnap.VpnAdapters -join ', ')) -ForegroundColor Yellow
}
Write-Host (" 网关探测 : 目标={0}  RTT={1}ms  时钟偏差={2}s" -f $peerIP, $rttMs, $(if ($null -ne $skewSec) { $skewSec } else { 'N/A' }))
if ($null -ne $audio) {
    Write-Host (" 音频设备 : 麦=[{0}] 静音={1} 音量={2}% | 扬声器=[{3}]" -f $audio.CaptureDevice, $audio.MicMuted, $audio.MicVolumePercent, $audio.RenderDevice)
}
if ($epSnap.Matches.Count -gt 0) {
    Write-Host (" 软电话   : {0}" -f ($epSnap.Matches -join '; '))
}

if ($TestOnly) {
    Write-Host "`n[TestOnly] 本机无管理员权限能力自检完成（未发送网络上报）。" -ForegroundColor Green
    exit 0
}

if ([string]::IsNullOrWhiteSpace($Token)) {
    Write-Error "缺少 -Token 参数（请传入服务端 webrtc.tokens 配置的 Bearer Token）。"
    exit 1
}

# 2.5) 启动即上报一次自身状态（M12）：服务端把本探针登记为 WebRTC 采集点，
#      「环境组件」页立即可见（agentId=ClientId，来源=WebRTC 遥测）。
#      Token 未绑定租户时必须携带 project/env，未登记的租户会被服务端 403 拒绝。
Write-Host "`n[启动状态上报]" -ForegroundColor Cyan
$nowStatusMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
$statusStats = [ordered]@{
    srcIp       = $netSnap.LocalIP
    srcPort     = 0
    dstIp       = $peerIP
    dstPort     = 5060
    rttMs       = $rttMs
    micMuted    = $(if ($null -ne $audio) { [bool]$audio.MicMuted } else { $false })
    audioDevice = $(if ($null -ne $audio) { "mic=$($audio.CaptureDevice) | spk=$($audio.RenderDevice)" } else { '' })
    codec       = 'win-probe status-report'
    firstTsMs   = $nowStatusMs
    lastTsMs    = $nowStatusMs
}
$statusPayload = [ordered]@{
    clientId = $resolvedClientId
    host     = $HostName
    callId   = "status-$resolvedClientId"
    stats    = $statusStats
}
$statusRes = Send-SipTracePayload -TargetEndpoint $resolvedEndpoint -AuthToken $Token -Payload $statusPayload -SipItems @() -ReportProject $Project -ReportEnv $Env
if ($statusRes.ok) {
    Write-Host (" 状态上报成功：采集点 {0} 已在服务端「环境组件」页可见（来源=WebRTC 遥测）" -f $resolvedClientId) -ForegroundColor Green
    if ($statusRes.response.project) {
        Write-Host (" 生效租户：项目={0} 环境={1}" -f $statusRes.response.project, $statusRes.response.env) -ForegroundColor Green
    }
} else {
    Write-Warning (" 状态上报失败：{0}" -f $statusRes.error)
    if ($statusRes.error -match '未在服务端登记') {
        Write-Warning " 请先在管理台「概览 → 新增环境」登记该项目与环境，再重启本探针。"
    }
}

# 3) 持续采集与上报主循环
$activeCallId = $CallId
$callStartMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
$lastAudioDev = ''
$lastRoute = $netSnap.DefaultRoute
$pendingSipAll = New-Object System.Collections.Generic.List[hashtable]

Write-Host "`n开始监听（按 Ctrl+C 退出）..." -ForegroundColor Green

do {
    $nowMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $netSnap = Get-LocalNetworkSnapshot
    $epSnap = Get-SoftphoneEndpoints -TargetIp $SipServerIP
    if (-not [string]::IsNullOrWhiteSpace($SipServerIP)) {
        $peerIP = $SipServerIP
    } elseif (-not [string]::IsNullOrWhiteSpace($epSnap.PeerIP)) {
        $peerIP = $epSnap.PeerIP
    }

    # 动态发现新产生的软电话日志文件（如软件重启或新开日志）
    if ($LogPaths.Count -eq 0) {
        foreach ($cand in (Get-DefaultLogCandidates)) {
            if (-not $offsets.ContainsKey($cand)) {
                try {
                    $fs = New-Object System.IO.FileStream($cand, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
                    $offsets[$cand] = 0
                    $fs.Close()
                    $watchFiles.Add($cand)
                    Write-Host ("[{0}] 发现新软电话日志: {1}" -f (Get-Date -Format 'HH:mm:ss'), $cand) -ForegroundColor Cyan
                } catch {}
            }
        }
    }

    # 增量读取所有监控日志文件
    $batchSip = New-Object System.Collections.Generic.List[hashtable]
    foreach ($f in @($watchFiles)) {
        if (-not (Test-Path -LiteralPath $f)) { continue }
        try {
            $fs = New-Object System.IO.FileStream($f, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
            try {
                $prevPos = if ($offsets.ContainsKey($f)) { [long]$offsets[$f] } else { 0L }
                if ($fs.Length -lt $prevPos) { $prevPos = 0L } # 日志轮转
                if ($fs.Length -gt $prevPos) {
                    $fs.Seek($prevPos, [IO.SeekOrigin]::Begin) | Out-Null
                    $len = [int][Math]::Min($fs.Length - $prevPos, 524288L)
                    $buf = New-Object byte[] $len
                    $read = $fs.Read($buf, 0, $len)
                    $offsets[$f] = $prevPos + $read
                    if ($read -gt 0) {
                        $text = [System.Text.Encoding]::UTF8.GetString($buf, 0, $read)
                        $msgs = Extract-SipMessagesFromText -Chunk $text -FallbackLocalIP $netSnap.LocalIP -FallbackRemoteIP $peerIP
                        foreach ($m in $msgs) {
                            if ($m.raw -match '(?m)^OPTIONS\s+' -and [string]::IsNullOrWhiteSpace($activeCallId)) { continue }
                            if (-not [string]::IsNullOrWhiteSpace($m.callId)) {
                                $activeCallId = $m.callId
                            }
                            $batchSip.Add($m)
                        }
                    }
                }
            } finally {
                $fs.Close()
            }
        } catch {}
    }

    foreach ($m in $batchSip) { $pendingSipAll.Add($m) }

    $audio = if ($script:AudioProbeReady) { [SipTraceAudioProbe]::Query() } else { $null }
    $rttMs = Measure-GatewayRttMs -Target $peerIP
    $audioDesc = ''
    $micMuted = $false
    if ($null -ne $audio) {
        $micMuted = [bool]$audio.MicMuted
        $parts = @()
        if ($audio.CaptureDevice) { $parts += "mic=$($audio.CaptureDevice)($($audio.MicVolumePercent)%)" }
        if ($audio.RenderDevice) { $parts += "spk=$($audio.RenderDevice)" }
        if ($netSnap.WifiSummary) { $parts += $netSnap.WifiSummary }
        if ($netSnap.VpnAdapters.Count -gt 0) { $parts += "vpn=$($netSnap.VpnAdapters -join ',')" }
        $audioDesc = $parts -join ' | '
    }

    $deviceChanged = ($audioDesc -ne '' -and $lastAudioDev -ne '' -and $audioDesc -ne $lastAudioDev)
    $routeChanged = ($netSnap.DefaultRoute -ne '' -and $lastRoute -ne '' -and $netSnap.DefaultRoute -ne $lastRoute)
    if ($audioDesc -ne '') { $lastAudioDev = $audioDesc }
    if ($netSnap.DefaultRoute -ne '') { $lastRoute = $netSnap.DefaultRoute }

    $shouldUpload = ($pendingSipAll.Count -gt 0) -or
                    (-not [string]::IsNullOrWhiteSpace($activeCallId)) -or
                    $Once -or
                    ($deviceChanged -and -not [string]::IsNullOrWhiteSpace($activeCallId)) -or
                    ($routeChanged -and -not [string]::IsNullOrWhiteSpace($activeCallId))

    if ($shouldUpload) {
        $sipArr = @($pendingSipAll.ToArray())
        $pendingSipAll.Clear()

        $statsObj = [ordered]@{
            srcIp       = $netSnap.LocalIP
            srcPort     = $(if ($epSnap.UDPPorts.Count -gt 0) { $epSnap.UDPPorts[0] } else { 0 })
            dstIp       = $peerIP
            dstPort     = 5060
            rttMs       = $rttMs
            micMuted    = $micMuted
            audioDevice = $audioDesc
            codec       = $(if ($netSnap.WifiSummary) { "win-probe | $($netSnap.WifiSummary)" } else { 'win-probe' })
            firstTsMs   = $callStartMs
            lastTsMs    = $nowMs
        }

        $payload = [ordered]@{
            clientId = $resolvedClientId
            host     = $HostName
            callId   = $activeCallId
            stats    = $statsObj
        }

        $res = Send-SipTracePayload -TargetEndpoint $resolvedEndpoint -AuthToken $Token -Payload $payload -SipItems $sipArr -ReportProject $Project -ReportEnv $Env
        $tsTag = Get-Date -Format 'HH:mm:ss'
        if ($res.ok) {
            Write-Host ("[{0}] 上报成功 callId={1} sip={2} rtt={3}ms micMuted={4} accepted={5}" -f `
                $tsTag, $(if ($activeCallId) { $activeCallId } else { '-' }), $sipArr.Count, $rttMs, $micMuted, $res.response.accepted) -ForegroundColor Green
        } else {
            Write-Warning ("[{0}] 上报失败: {1}" -f $tsTag, $res.error)
        }

        # 检测通话是否已 BYE 结束（本次发完后重置活跃 Call-ID）
        $ended = $false
        foreach ($m in $sipArr) {
            if ($m.raw -match '(?m)^(BYE|CANCEL)\s+') { $ended = $true; break }
        }
        if ($ended) {
            Write-Host ("[{0}] 通话已结束（Call-ID: {1}），等待下一通呼叫..." -f $tsTag, $activeCallId) -ForegroundColor DarkCyan
            $activeCallId = ''
            $callStartMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        }
    }

    if ($Once) { break }
    $sleepSec = if ([string]::IsNullOrWhiteSpace($activeCallId)) { $IdleIntervalSec } else { $IntervalSec }
    Start-Sleep -Seconds ([Math]::Max(1, $sleepSec))
} while ($true)
