/**
 * siptrace-webrtc-probe.js
 * 浏览器 WebRTC 软电话零安装/免管理员权限轻量遥测探针（M11）
 *
 * 原理：
 *   1. 挂钩 JsSIP / SIP.js / 原生 RTCPeerConnection 会话，捕获明文 SIP 信令；
 *   2. 通话中每 5 秒及挂断瞬间调用浏览器标准 pc.getStats()，采集上下行收发包、丢包、
 *      抖动、RTT、audioLevel（静音检测）、concealedSamples（PLC 补包卡顿）、ICE 候选类型与麦克风状态；
 *   3. 通过 fetch(..., { keepalive: true }) + 挂断 navigator.sendBeacon 兜底推送至
 *      siptrace 服务端 POST /api/ingest/webrtc，直接融入现有拓扑、规则知识库与 AI 诊断。
 *
 * 使用示例（JsSIP）：
 *   import { createSIPTraceProbe } from './siptrace-webrtc-probe.js'
 *   const probe = createSIPTraceProbe({
 *     endpoint: 'https://siptrace.example.com/api/ingest/webrtc',
 *     token: 'YOUR_WEBRTC_TOKEN',
 *     clientId: 'webrtc-1001',
 *     host: 'chrome-win10',
 *   })
 *   probe.attachJsSIP(ua)
 */
export function createSIPTraceProbe(options = {}) {
  const endpoint = String(options.endpoint || '/api/ingest/webrtc')
  const token = String(options.token || '')
  const clientId = String(options.clientId || 'webrtc-browser')
  const host = String(options.host || (typeof navigator !== 'undefined' ? navigator.platform : 'browser'))
  const intervalMs = Number(options.intervalMs || 5000)

  async function sendPayload(payload, useBeacon = false) {
    const body = JSON.stringify({
      clientId,
      host,
      ...payload,
    })
    if (useBeacon && typeof navigator !== 'undefined' && typeof navigator.sendBeacon === 'function') {
      // sendBeacon 无法带自定义 Authorization 头，优先带 token 查询参数或用 fetch keepalive
      try {
        const ok = fetch(endpoint, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(token ? { Authorization: `Bearer ${token}` } : {}),
          },
          body,
          keepalive: true,
        })
        if (ok) return
      } catch {
        // 退回 sendBeacon（需服务端或网关允许）
      }
      navigator.sendBeacon(endpoint, new Blob([body], { type: 'application/json' }))
      return
    }
    try {
      await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body,
        keepalive: true,
      })
    } catch {
      // 遥测尽力而为，绝不影响软电话正常呼叫
    }
  }

  function isMicMutedOnPC(pc) {
    if (!pc || typeof pc.getSenders !== 'function') return false
    try {
      const senders = pc.getSenders()
      for (let i = 0; i < senders.length; i++) {
        const tr = senders[i] && senders[i].track
        if (tr && tr.kind === 'audio' && tr.enabled === false) {
          return true
        }
      }
    } catch {
      // 忽略已关闭 pc
    }
    return false
  }

  async function samplePeerConnection(pc, meta = {}, prevCounters = {}) {
    if (!pc || typeof pc.getStats !== 'function') return null
    const report = await pc.getStats()
    const out = {
      callId: meta.callId || '',
      srcIp: '',
      srcPort: 0,
      dstIp: '',
      dstPort: 0,
      ssrc: 0,
      packetsReceived: 0,
      packetsLost: 0,
      packetsSent: 0,
      jitterMs: 0,
      rttMs: 0,
      audioLevel: 0,
      concealedSamples: 0,
      iceLocalType: '',
      iceRemoteType: '',
      iceLocalIp: '',
      iceRemoteIp: '',
      micMuted: !!meta.micMuted || isMicMutedOnPC(pc),
      audioDevice: meta.audioDevice || '',
      codec: '',
      firstTsMs: meta.firstTsMs || Date.now(),
      lastTsMs: Date.now(),
    }

    const localCandidates = new Map()
    const remoteCandidates = new Map()
    const codecs = new Map()
    let selectedPairId = ''

    report.forEach((s) => {
      if (s.type === 'local-candidate') {
        localCandidates.set(s.id, s)
      } else if (s.type === 'remote-candidate') {
        remoteCandidates.set(s.id, s)
      } else if (s.type === 'codec') {
        codecs.set(s.id, s)
      } else if (s.type === 'transport' && s.selectedCandidatePairId) {
        selectedPairId = s.selectedCandidatePairId
      }
    })

    report.forEach((s) => {
      if (s.type === 'inbound-rtp' && (s.kind === 'audio' || !s.kind)) {
        const rec = Number(s.packetsReceived || 0)
        const lost = Number(s.packetsLost || 0)
        out.packetsReceived = Math.max(0, rec - (prevCounters.rec || 0))
        out.packetsLost = Math.max(0, lost - (prevCounters.lost || 0))
        prevCounters.rec = rec
        prevCounters.lost = lost
        out.ssrc = Number(s.ssrc || 0)
        out.jitterMs = Math.round(Number(s.jitter || 0) * 10000) / 10
        out.audioLevel = Number(s.audioLevel || 0)
        const concealed = Number(s.concealedSamples || 0)
        out.concealedSamples = Math.max(0, concealed - (prevCounters.concealed || 0))
        prevCounters.concealed = concealed
        if (s.codecId && codecs.has(s.codecId)) {
          out.codec = codecs.get(s.codecId).mimeType || ''
        }
      } else if (s.type === 'outbound-rtp' && (s.kind === 'audio' || !s.kind)) {
        const sent = Number(s.packetsSent || 0)
        out.packetsSent = Math.max(0, sent - (prevCounters.sent || 0))
        prevCounters.sent = sent
      } else if (s.type === 'remote-inbound-rtp' && (s.kind === 'audio' || !s.kind)) {
        out.rttMs = Math.round(Number(s.roundTripTime || 0) * 10000) / 10
        if (!out.jitterMs && s.jitter) {
          out.jitterMs = Math.round(Number(s.jitter) * 10000) / 10
        }
      } else if (s.type === 'candidate-pair' && (s.id === selectedPairId || (s.nominated && s.state === 'succeeded'))) {
        const lc = localCandidates.get(s.localCandidateId)
        const rc = remoteCandidates.get(s.remoteCandidateId)
        if (lc) {
          out.iceLocalType = lc.candidateType || ''
          out.iceLocalIp = lc.address || lc.ip || ''
          out.srcIp = out.iceLocalIp
          out.srcPort = Number(lc.port || 0)
        }
        if (rc) {
          out.iceRemoteType = rc.candidateType || ''
          out.iceRemoteIp = rc.address || rc.ip || ''
          out.dstIp = out.iceRemoteIp
          out.dstPort = Number(rc.port || 0)
        }
        if (!out.rttMs && s.currentRoundTripTime) {
          out.rttMs = Math.round(Number(s.currentRoundTripTime) * 10000) / 10
        }
      }
    })

    await sendPayload({
      callId: meta.callId || '',
      sip: meta.pendingSIP ? meta.pendingSIP.splice(0) : [],
      stats: out,
    }, !!meta.ending)
    return out
  }

  /**
   * 一键挂载到 JsSIP UA 实例（自动跟踪全部通话的 SIP 收发、getStats 与麦克风静音）。
   */
  function attachJsSIP(ua) {
    if (!ua || typeof ua.on !== 'function') return () => {}
    const onNewSession = (e) => {
      const session = e.session || e
      if (!session) return
      const meta = {
        callId: session.request?.call_id || '',
        firstTsMs: Date.now(),
        pendingSIP: [],
        micMuted: false,
        ending: false,
      }
      const prevCounters = {}
      const recordSIP = (dir, req) => {
        if (!req) return
        const raw = typeof req.toString === 'function' ? req.toString() : ''
        if (!raw) return
        if (req.call_id && !meta.callId) meta.callId = req.call_id
        meta.pendingSIP.push({ tsMs: Date.now(), dir, raw })
      }

      session.on('sending', (ev) => recordSIP('out', ev.request))
      session.on('progress', (ev) => recordSIP('in', ev.response))
      session.on('accepted', (ev) => recordSIP('in', ev.response))
      session.on('failed', (ev) => {
        recordSIP('in', ev.response || ev.message)
        meta.ending = true
        clearInterval(timer)
        if (session.connection) samplePeerConnection(session.connection, meta, prevCounters)
        else sendPayload({ callId: meta.callId, sip: meta.pendingSIP.splice(0) }, true)
      })
      session.on('ended', () => {
        meta.ending = true
        clearInterval(timer)
        if (session.connection) samplePeerConnection(session.connection, meta, prevCounters)
        else sendPayload({ callId: meta.callId, sip: meta.pendingSIP.splice(0) }, true)
      })
      session.on('muted', () => { meta.micMuted = true })
      session.on('unmuted', () => { meta.micMuted = false })

      const timer = setInterval(() => {
        if (session.isInProgress?.() || session.isEstablished?.()) {
          samplePeerConnection(session.connection, meta, prevCounters)
        }
      }, intervalMs)
    }
    ua.on('newRTCSession', onNewSession)
    return () => {
      if (typeof ua.off === 'function') ua.off('newRTCSession', onNewSession)
    }
  }

  /**
   * 零侵入自动挂钩（适用于闭源/打包 WebRTC 软电话、Console 排障或 PowerShell CDP 注入）：
   *   - 旁路监听 window.WebSocket 捕获 SIP over WSS 明文与 Call-ID；
   *   - 代理 window.RTCPeerConnection 在通话建立后周期调用 getStats()，挂断自动 flush。
   */
  function installAutoHook(optionsAuto = {}) {
    const win = typeof window !== 'undefined' ? window : globalThis
    const OrigWS = win.WebSocket
    const OrigPC = win.RTCPeerConnection
    const debug = !!optionsAuto.debug
    const sipByCall = new Map()
    const activeTimers = new Set()
    const samplingCalls = new Set()
    let lastCallId = ''
    let stopped = false

    function logDebug(...args) {
      if (debug && typeof console !== 'undefined') {
        console.log('[SIPTrace]', ...args)
      }
    }

    function captureSIP(text, dir) {
      if (typeof text !== 'string' || stopped) return
      const trimmed = text.trim()
      if (!/^(SIP\/2\.0 |[A-Z]{3,16} )/.test(trimmed) || !/^Call-ID:/im.test(trimmed)) return
      const m = trimmed.match(/^Call-ID:\s*(.+)$/im)
      const cid = m ? m[1].trim() : lastCallId
      if (!cid) return
      lastCallId = cid
      if (!sipByCall.has(cid)) sipByCall.set(cid, [])
      sipByCall.get(cid).push({ tsMs: Date.now(), dir, raw: trimmed })

      // 呼叫未建通即失败/挂断时立即上报已捕获的 SIP，避免丢失失败信令
      const isFinalFail = /^(SIP\/2\.0 [456]\d\d |CANCEL |BYE )/m.test(trimmed)
      if (isFinalFail && !samplingCalls.has(cid)) {
        const pending = sipByCall.get(cid).splice(0)
        if (pending.length) {
          sendPayload({ callId: cid, sip: pending }, true)
        }
      }
    }

    if (typeof OrigWS === 'function') {
      function PatchedWebSocket(...args) {
        const ws = new OrigWS(...args)
        const origSend = ws.send
        ws.send = function (data) {
          captureSIP(data, 'out')
          return origSend.apply(this, arguments)
        }
        ws.addEventListener('message', (ev) => captureSIP(ev.data, 'in'))
        return ws
      }
      PatchedWebSocket.prototype = OrigWS.prototype
      ;['CONNECTING', 'OPEN', 'CLOSING', 'CLOSED'].forEach((k, idx) => {
        try {
          PatchedWebSocket[k] = OrigWS[k] ?? idx
        } catch {
          // 忽略只读属性
        }
      })
      win.WebSocket = PatchedWebSocket
    }

    if (typeof OrigPC === 'function') {
      function PatchedRTCPeerConnection(...args) {
        const pc = new OrigPC(...args)
        const prev = {}
        let callId = lastCallId
        let firstTsMs = Date.now()
        let timer = null

        const flushSample = async (ending = false) => {
          if (stopped && !ending) return
          if (!callId) callId = lastCallId
          const pending = callId && sipByCall.has(callId) ? sipByCall.get(callId).splice(0) : []
          try {
            await samplePeerConnection(pc, { callId, firstTsMs, pendingSIP: pending, ending }, prev)
          } catch {
            if (pending.length) {
              sendPayload({ callId, sip: pending }, ending)
            }
          }
        }

        const startSampling = () => {
          if (timer || stopped) return
          callId = callId || lastCallId
          firstTsMs = Date.now()
          timer = setInterval(() => flushSample(false), intervalMs)
          activeTimers.add(timer)
          if (callId) samplingCalls.add(callId)
          flushSample(false)
          logDebug('开始采集 WebRTC 遥测, Call-ID:', callId)
        }

        const stopSampling = () => {
          if (!timer) return
          clearInterval(timer)
          activeTimers.delete(timer)
          timer = null
          if (callId) samplingCalls.delete(callId)
          flushSample(true)
          logDebug('已停止采集 WebRTC 遥测, Call-ID:', callId)
        }

        pc.addEventListener('connectionstatechange', () => {
          if (pc.connectionState === 'connected') startSampling()
          else if (['closed', 'failed', 'disconnected'].includes(pc.connectionState)) stopSampling()
        })
        pc.addEventListener('iceconnectionstatechange', () => {
          if (pc.connectionState === 'connected' || pc.iceConnectionState === 'connected' || pc.iceConnectionState === 'completed') {
            startSampling()
          } else if (['closed', 'failed', 'disconnected'].includes(pc.iceConnectionState)) {
            stopSampling()
          }
        })
        return pc
      }
      PatchedRTCPeerConnection.prototype = OrigPC.prototype
      win.RTCPeerConnection = PatchedRTCPeerConnection
    }

    logDebug('自动挂钩已就绪 ->', endpoint, 'clientId=' + clientId)

    return () => {
      stopped = true
      activeTimers.forEach((t) => clearInterval(t))
      activeTimers.clear()
      samplingCalls.clear()
      sipByCall.forEach((left, cid) => {
        if (left && left.length) {
          sendPayload({ callId: cid, sip: left.splice(0) }, true)
        }
      })
      if (typeof OrigWS === 'function') win.WebSocket = OrigWS
      if (typeof OrigPC === 'function') win.RTCPeerConnection = OrigPC
      logDebug('自动挂钩已卸载')
    }
  }

  return { attachJsSIP, installAutoHook, samplePeerConnection, sendPayload }
}

if (typeof window !== 'undefined' && !window.createSIPTraceProbe) {
  window.createSIPTraceProbe = createSIPTraceProbe
}
