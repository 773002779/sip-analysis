// mediaTopologyModel.js：分层双向媒体拓扑图的纯数据模型（不依赖 Vue/DOM，
// 可用 Node 内置测试直接单测）。
//
// 设计目标（M9.3）：
//   1. 清晰呈现媒体路径的分层架构：B2BUA（FreeSWITCH A-leg / B-leg 端点与内部
//      bridge）、Media Relay（RTPENGINE A-leg / B-leg 媒体对与内部选路转发）、
//      NAT 映射（如 natsim MASQUERADE）与 A/B 端点；
//   2. 每个组件卡片列出实际观测到的 RTP 与 RTCP 端口（支持从 RTP 偶数端口 +1
//      推算 RTCP，同时优先使用实际抓到的 RTCP 流端口）；
//   3. 每段链路同时标出双向流量走向（A→B 方向 与 B→A 方向 各自独立端口、包数、
//      丢包、抖动、SSRC 与采集点观测），单通（缺一向）显式标注；
//   4. 完全数据驱动：完整 B2BUA+Relay 拓扑采用双翼分层架构（layered），单腿直连
//      或其它形态回落链式分层拓扑（chain），不硬编码任何实验室 IP 或组件名。

import { legOf, LEG_A, LEG_B } from './ladderModel.js'

export const DIR_FORWARD_COLOR = '#0e9f6e' // 主叫→被叫方向（A→B 音频流）
export const DIR_REVERSE_COLOR = '#7c3aed' // 被叫→主叫方向（B→A 音频流）
export const DIR_LOSS_COLOR = '#d92d20'    // 该方向存在丢包

function nodeIndex(topo) {
  const nodes = (topo && topo.nodes) || []
  const byIP = new Map()
  const byID = new Map()
  for (const n of nodes) {
    byID.set(n.id, n)
    for (const ip of n.ips || []) byIP.set(ip, n)
  }
  const resolve = (ip) => {
    if (!ip) return null
    const n = byIP.get(ip)
    if (n) return { id: n.id, role: n.role || 'unknown', ips: n.ips || [ip], problem: !!n.problem }
    return { id: ip, role: 'unknown', ips: [ip], problem: false }
  }
  return { nodes, byIP, byID, resolve }
}

function unorderedPairKey(a, b) { return a <= b ? `${a}|${b}` : `${b}|${a}` }

// shortIP 取末两段（如 172.20.0.20 → .20，172.21.0.3 → .3），与参考图紧凑风格一致；
// 完整 IP 仍保留在详情提示和 node.ips 中。
export function shortIP(ip) {
  if (!ip) return ''
  const parts = ip.split('.')
  if (parts.length === 4) return '.' + parts[3]
  return ip
}

export function shortEP(ip, port) {
  if (!ip) return ''
  return `${shortIP(ip)}:${port}`
}

// dedupStreams 按四元组去重多采集点观测（取包数最多者，同时汇总各采集点观测包数）。
function dedupStreams(streams) {
  const best = new Map()
  for (const s of streams || []) {
    if (!s || !s.SrcIP || !s.DstIP) continue
    const k = `${s.SrcIP}:${s.SrcPort}>${s.DstIP}:${s.DstPort}`
    const cur = best.get(k)
    if (!cur) {
      best.set(k, {
        ...s,
        hops: s.Hop ? [s.Hop] : [],
        hopStats: s.Hop ? [{ hop: s.Hop, packets: s.Packets || 0, lost: s.Lost || 0 }] : [],
      })
    } else {
      if (s.Hop && !cur.hops.includes(s.Hop)) {
        cur.hops.push(s.Hop)
        cur.hopStats.push({ hop: s.Hop, packets: s.Packets || 0, lost: s.Lost || 0 })
      }
      if ((s.Packets || 0) > (cur.Packets || 0)) {
        cur.Packets = s.Packets || 0
        cur.Lost = s.Lost || 0
        cur.Reordered = s.Reordered || 0
        cur.MaxJitterMs = s.MaxJitterMs || 0
        cur.AvgJitterMs = s.AvgJitterMs || 0
        cur.SSRC = s.SSRC || cur.SSRC
        cur.CallID = s.CallID || cur.CallID
        cur.Hop = s.Hop || cur.Hop
        cur.FirstTs = s.FirstTs || cur.FirstTs
        cur.LastTs = s.LastTs || cur.LastTs
      }
    }
  }
  return [...best.values()]
}

// classifyStreams 区分 RTP 与 RTCP 流：
// 同一对 IP（或一端为 NAT 组件的对应 IP）若同时存在端口全部小 1 的流，则本流为 RTCP。
function classifyStreams(list, idx) {
  const byPair = new Map()
  for (const s of list) {
    const a = idx.resolve(s.SrcIP)
    const b = idx.resolve(s.DstIP)
    if (!a || !b) continue
    const pk = unorderedPairKey(a.id, b.id)
    if (!byPair.has(pk)) byPair.set(pk, [])
    byPair.get(pk).push({ s, a, b })
  }

  const isNAT = (n) => n && n.role === 'nat'
  const rtp = []
  const rtcp = []
  const natMappedIPs = new Map() // endpointNodeID -> Set(natIP)

  // 也检查跨 NAT 的 RTCP（如 ua-b .3:5644 经 natsim .50:5645 → rtpengine .30:30037）
  const allEntries = []
  for (const entries of byPair.values()) allEntries.push(...entries)

  for (const e of allEntries) {
    const { s, a, b } = e
    let matchedRTP = null
    for (const o of allEntries) {
      if (o === e) continue
      const os = o.s
      // 同向端口全部 +1
      if (s.SrcPort === os.SrcPort + 1 && s.DstPort === os.DstPort + 1) {
        const sameSrc = a.id === o.a.id || isNAT(a) || isNAT(o.a)
        const sameDst = b.id === o.b.id || isNAT(b) || isNAT(o.b)
        if (sameSrc && sameDst) {
          matchedRTP = os
          break
        }
      }
      // 反向端口全部 +1
      if (s.SrcPort === os.DstPort + 1 && s.DstPort === os.SrcPort + 1) {
        const sameSrc = a.id === o.b.id || isNAT(a) || isNAT(o.b)
        const sameDst = b.id === o.a.id || isNAT(b) || isNAT(o.a)
        if (sameSrc && sameDst) {
          matchedRTP = os
          break
        }
      }
    }
    if (matchedRTP) {
      rtcp.push({ ...e, rtpRef: matchedRTP })
      if (isNAT(a) && !isNAT(o_node(allEntries, matchedRTP, 'src'))) {
        const target = matchedRTP.SrcIP === s.SrcIP || matchedRTP.DstIP === s.SrcIP ? null : idx.resolve(matchedRTP.SrcIP)
        if (target && !isNAT(target)) addNatMap(natMappedIPs, target.id, s.SrcIP)
      }
      if (isNAT(b) && !isNAT(idx.resolve(matchedRTP.DstIP))) {
        const target = idx.resolve(matchedRTP.DstIP)
        if (target && !isNAT(target)) addNatMap(natMappedIPs, target.id, s.DstIP)
      }
    } else {
      rtp.push(e)
    }
  }
  return { rtp, rtcp, natMappedIPs }
}

function o_node(allEntries, s, side) {
  const ip = side === 'src' ? s.SrcIP : s.DstIP
  const hit = allEntries.find((e) => e.s === s)
  return hit ? (side === 'src' ? hit.a : hit.b) : { id: ip }
}

function addNatMap(map, epID, natIP) {
  if (!map.has(epID)) map.set(epID, new Set())
  map.get(epID).add(natIP)
}

// buildChannels 把去重后的 RTP 流按「同一对节点 + 同一腿」配对为双向通道，
// 并把关联的 RTCP 观测挂载到对应通道。
function buildChannels(rtpEntries, rtcpEntries, idx, members) {
  const chMap = new Map()
  const legOfEntry = (e) => legOf(e.s.CallID, members)

  for (const e of rtpEntries) {
    const leg = legOfEntry(e)
    // 同一对组件在同一腿下形成双向通道；非组通话 leg=null 合并为一对。
    const pk = `${unorderedPairKey(e.a.id, e.b.id)}@${leg || ''}`
    let ch = chMap.get(pk)
    if (!ch) {
      ch = {
        key: pk,
        leg,
        nodeA: e.a,
        nodeB: e.b,
        rawStreams: [],
        rtcpStreams: [],
      }
      chMap.set(pk, ch)
    }
    ch.rawStreams.push(e)
  }

  // 挂载 RTCP 流到最匹配的通道（优先同腿，其次同节点对；NAT RTCP 按端口 -1 匹配）
  for (const re of rtcpEntries) {
    const rLeg = legOfEntry(re)
    let bestCh = null
    for (const ch of chMap.values()) {
      const pairMatch = unorderedPairKey(ch.nodeA.id, ch.nodeB.id) === unorderedPairKey(re.a.id, re.b.id)
      const refMatch = ch.rawStreams.some((rs) => rs.s === re.rtpRef)
      if (!pairMatch && !refMatch) continue
      if (refMatch && (!bestCh || ch.leg === rLeg)) {
        bestCh = ch
        if (ch.leg === rLeg) break
      } else if (!bestCh) {
        bestCh = ch
      }
    }
    if (bestCh) bestCh.rtcpStreams.push(re)
  }

  // 规范化每条通道的正/反方向：
  //   - 若有 members（B2BUA）：A 腿朝向 FS/B 方向为 forward（A→B），B 腿离开 FS 朝向 B 端为 forward（A→B）
  //   - 否则按 nodeA.id <= nodeB.id 定基线
  const b2buaIDs = new Set()
  for (const ch of chMap.values()) {
    if (ch.nodeA.role === 'b2bua') b2buaIDs.add(ch.nodeA.id)
    if (ch.nodeB.role === 'b2bua') b2buaIDs.add(ch.nodeB.id)
  }

  const channels = []
  for (const ch of chMap.values()) {
    let left = ch.nodeA
    let right = ch.nodeB
    const aFlows = ch.rawStreams.filter((e) => e.a.id === left.id && e.b.id === right.id)
    const bFlows = ch.rawStreams.filter((e) => e.a.id === right.id && e.b.id === left.id)

    // 决定主方向（forward = A→B 语义，绿；reverse = B→A 语义，紫）：
    // A 腿发往 FS（或远端）为 forward；B 腿由 FS 发出为 forward。
    const swapForB2BUA =
      (ch.leg === LEG_A && left.role === 'b2bua') ||
      (ch.leg === LEG_B && right.role === 'b2bua') ||
      (!ch.leg && b2buaIDs.size > 0 && left.role === 'b2bua' && right.role !== 'b2bua')

    const fwdEntry = (swapForB2BUA ? bFlows : aFlows)[0] || null
    const revEntry = (swapForB2BUA ? aFlows : bFlows)[0] || null
    if (swapForB2BUA) {
      const tmp = left; left = right; right = tmp
    }

    channels.push({
      key: ch.key,
      leg: ch.leg,
      fromNode: left,
      toNode: right,
      forward: fwdEntry ? formatDirFlow(fwdEntry.s, fwdEntry.a, fwdEntry.b, 'forward') : null,
      reverse: revEntry ? formatDirFlow(revEntry.s, revEntry.a, revEntry.b, 'reverse') : null,
      rtcps: ch.rtcpStreams.map((re) => formatRTCP(re.s, re.a, re.b)),
      hops: unique([...ch.rawStreams.flatMap((e) => e.s.hops), ...ch.rtcpStreams.flatMap((e) => e.s.hops)]),
    })
  }
  return channels
}

function formatDirFlow(s, srcNode, dstNode, dir) {
  const lost = s.Lost || 0
  const pkts = s.Packets || 0
  const color = lost > 0 ? DIR_LOSS_COLOR : (dir === 'forward' ? DIR_FORWARD_COLOR : DIR_REVERSE_COLOR)
  const label = `${shortEP(s.SrcIP, s.SrcPort)} → ${shortEP(s.DstIP, s.DstPort)} · ${pkts}包` +
    (lost > 0 ? ` · 丢${lost}` : '') +
    (s.MaxJitterMs ? ` · 抖${Math.round(s.MaxJitterMs)}ms` : '')
  return {
    dir,
    dirLabel: dir === 'forward' ? 'A→B' : 'B→A',
    color,
    lost,
    packets: pkts,
    reordered: s.Reordered || 0,
    maxJitterMs: s.MaxJitterMs || 0,
    avgJitterMs: s.AvgJitterMs || 0,
    ssrc: s.SSRC || 0,
    callId: s.CallID || '',
    srcIP: s.SrcIP, srcPort: s.SrcPort,
    dstIP: s.DstIP, dstPort: s.DstPort,
    srcNode, dstNode,
    hops: s.hops || [],
    hopStats: s.hopStats || [],
    firstTs: s.FirstTs || 0,
    lastTs: s.LastTs || 0,
    label,
  }
}

function formatRTCP(s, srcNode, dstNode) {
  const lost = s.Lost || 0
  const pkts = s.Packets || 0
  const label = `RTCP ${shortEP(s.SrcIP, s.SrcPort)} → ${shortEP(s.DstIP, s.DstPort)} · ${pkts}包` +
    (lost > 0 ? ` · 丢${lost}` : '')
  return {
    srcIP: s.SrcIP, srcPort: s.SrcPort,
    dstIP: s.DstIP, dstPort: s.DstPort,
    srcNode, dstNode,
    packets: pkts, lost,
    color: lost > 0 ? DIR_LOSS_COLOR : '#475569',
    label,
  }
}

// collectNodePorts 汇总某个节点在各腿上观测/推算的 RTP 与 RTCP 端口列表。
// 返回 { all: [{rtp, rtcp, leg, peer}], byLeg: { A: [...], B: [...], null: [...] } }
function collectNodePorts(nodeID, channels, extraSelfIPs) {
  const seen = new Map() // rtpPort -> entry
  const rtcpOnly = []
  const selfSet = new Set([nodeID, ...(extraSelfIPs || [])])

  const record = (ip, port, leg, peerID, isRTCP) => {
    if (!port) return
    if (isRTCP) {
      const base = port - 1
      const cur = seen.get(base)
      if (cur) {
        cur.rtcp = port
        cur.rtcpObserved = true
        return
      }
      rtcpOnly.push({ rtp: null, rtcp: port, rtcpObserved: true, ip, leg, peer: peerID })
      return
    }
    const cur = seen.get(port)
    if (!cur) {
      seen.set(port, {
        rtp: port,
        rtcp: port % 2 === 0 ? port + 1 : null, // RFC 3550 惯例：偶 RTP / 奇 RTCP
        rtcpObserved: false,
        ip,
        leg,
        peer: peerID,
      })
    } else if (!cur.leg && leg) {
      cur.leg = leg
    }
  }

  for (const ch of channels) {
    for (const f of [ch.forward, ch.reverse]) {
      if (!f) continue
      if (f.srcNode.id === nodeID || selfSet.has(f.srcIP)) {
        record(f.srcIP, f.srcPort, ch.leg, f.dstNode.id, false)
      }
      if (f.dstNode.id === nodeID || selfSet.has(f.dstIP)) {
        record(f.dstIP, f.dstPort, ch.leg, f.srcNode.id, false)
      }
    }
    for (const r of ch.rtcps) {
      if (r.srcNode.id === nodeID || selfSet.has(r.srcIP)) {
        record(r.srcIP, r.srcPort, ch.leg, r.dstNode.id, true)
      }
      if (r.dstNode.id === nodeID || selfSet.has(r.dstIP)) {
        record(r.dstIP, r.dstPort, ch.leg, r.srcNode.id, true)
      }
    }
  }
  const all = [...seen.values(), ...rtcpOnly].sort((a, b) => (a.rtp || a.rtcp || 0) - (b.rtp || b.rtcp || 0))
  const byLeg = { A: [], B: [], null: [] }
  for (const p of all) byLeg[p.leg || 'null'].push(p)
  return { all, byLeg }
}

function unique(arr) { return [...new Set(arr.filter(Boolean))] }

// formatPortLines 把某节点的端口列表格式化成紧凑展示行（如 "RTP  .20:28498" / "RTCP .20:28499"）。
export function formatEndpointPorts(ports, fallbackIP) {
  const rtps = ports.filter((p) => p.rtp).map((p) => shortEP(p.ip || fallbackIP, p.rtp))
  const rtcps = ports.filter((p) => p.rtcp).map((p) => shortEP(p.ip || fallbackIP, p.rtcp))
  return {
    rtpText: rtps.length ? rtps.join(' / ') : '—',
    rtcpText: rtcps.length ? rtcps.join(' / ') : '—',
  }
}

// buildMediaTopology 生成媒体拓扑视图模型。
// 返回：
//   {
//     mode: 'layered' | 'chain' | 'empty',
//     channels: [...],          // 全部双向通道（供统计/交互明细）
//     totalPackets, totalLost, totalRtcp,
//     layered: { ... } | null,  // mode==='layered' 时的完整双翼分层结构
//     chain: { tiers, links } | null, // mode==='chain' 时的通用链式结构
//   }
export function buildMediaTopology(topo, streams, opts = {}) {
  const members = (opts.group && opts.group.members) || null
  const idx = nodeIndex(topo)
  const deduped = dedupStreams(streams)
  const { rtp, rtcp, natMappedIPs } = classifyStreams(deduped, idx)
  const channels = buildChannels(rtp, rtcp, idx, members)

  if (!channels.length && !rtcp.length) {
    return { mode: 'empty', channels: [], totalPackets: 0, totalLost: 0, totalRtcp: 0, layered: null, chain: null }
  }

  let totalPackets = 0
  let totalLost = 0
  for (const ch of channels) {
    if (ch.forward) { totalPackets += ch.forward.packets; totalLost += ch.forward.lost }
    if (ch.reverse) { totalPackets += ch.reverse.packets; totalLost += ch.reverse.lost }
  }
  const totalRtcp = rtcp.length

  // 查找 B2BUA 与 Media Relay 节点
  const involvedIDs = new Set()
  for (const ch of channels) { involvedIDs.add(ch.fromNode.id); involvedIDs.add(ch.toNode.id) }

  let b2buaCh = null
  let relayCh = null
  for (const ch of channels) {
    for (const nd of [ch.fromNode, ch.toNode]) {
      if (nd.role === 'b2bua' && !b2buaCh) b2buaCh = { node: nd, ch }
      if (nd.role === 'media-relay' && !relayCh) relayCh = { node: nd, ch }
    }
  }

  // 判断是否满足双翼分层架构（B2BUA + Media Relay，且左右两翼各有至少 1 条经 Relay 的通道）
  if (b2buaCh && relayCh && b2buaCh.node.id !== relayCh.node.id) {
    const layered = tryBuildLayered(b2buaCh.node, relayCh.node, channels, idx, natMappedIPs, topo)
    if (layered) {
      return { mode: 'layered', channels, totalPackets, totalLost, totalRtcp, layered, chain: null }
    }
  }

  // 通用链式分层模式（点对点直连、单腿中继、无 B2BUA 等）
  const chain = buildChain(channels, idx, natMappedIPs, topo)
  return { mode: 'chain', channels, totalPackets, totalLost, totalRtcp, layered: null, chain }
}

// tryBuildLayered 构造与用户参考图完全对应的双翼分层拓扑：
//   顶层：B2BUA（左 A-leg 端点 ↔ bridge ↔ 右 B-leg 端点）
//   中层：Media Relay（左 A-leg 媒体对 ↔ 选路转发 ↔ 右 B-leg 媒体对）
//   底层：左 A 端点（或 NAT→A 端点）、右 NAT（可选）→ B 端点
function tryBuildLayered(b2buaNode, relayNode, channels, idx, natMappedIPs, topo) {
  const involves = (ch, id) => ch.fromNode.id === id || ch.toNode.id === id
  const otherOf = (ch, id) => (ch.fromNode.id === id ? ch.toNode : ch.fromNode)

  // 1) B2BUA ↔ Relay 之间的通道，按腿分左（A 腿）右（B 腿）
  const innerChs = channels.filter((c) => involves(c, b2buaNode.id) && involves(c, relayNode.id))
  const topLeft = innerChs.find((c) => c.leg === LEG_A) || innerChs[0] || null
  const topRight = innerChs.find((c) => c !== topLeft && c.leg === LEG_B) || innerChs.find((c) => c !== topLeft) || null
  if (!topLeft || !topRight) return null

  // 2) Relay ↔ 外侧（A 端 / B 端）之间的通道
  const outerChs = channels.filter((c) => involves(c, relayNode.id) && !involves(c, b2buaNode.id))
  const leftLegCh = topLeft.leg
  const rightLegCh = topRight.leg
  const leftOuter = outerChs.filter((c) => c.leg === leftLegCh)
  const rightOuter = outerChs.filter((c) => c.leg === rightLegCh)
  // 必须左右两翼都有至少一条外侧通道，才构成对称双翼分层图
  if (!leftOuter.length || !rightOuter.length) return null

  // 辅助：为一翼的外侧通道解析末端端点（若该端点被 NAT 映射，单独抽出 natBox）
  const buildWingEndpoint = (chs, fallbackSide) => {
    const lastCh = chs[chs.length - 1]
    const epNode = otherOf(lastCh, relayNode.id)
    const mappedNatIPs = natMappedIPs.get(epNode.id)
    let natNode = null
    if (mappedNatIPs && mappedNatIPs.size > 0) {
      const natIP = [...mappedNatIPs][0]
      natNode = idx.resolve(natIP)
    } else {
      // 检查 topo 中是否有 role=nat 节点在该侧采集过 RTP 流（如 natsim 抓到了 ua-b ↔ rtpengine）
      const hitNat = (topo && topo.nodes || []).find((n) =>
        n.role === 'nat' && chs.some((c) => c.hops.includes(n.id)))
      if (hitNat) {
        natNode = {
          id: hitNat.id, role: 'nat', ips: hitNat.ips || [], problem: !!hitNat.problem,
        }
      }
    }
    const ports = collectNodePorts(epNode.id, channels)
    const natPorts = natNode ? collectNodePorts(natNode.id, channels) : null
    // NAT 映射展示文案（如 ".3:5644 ↔ .50:5645"）
    let natMapping = ''
    if (natNode) {
      const epIP = (epNode.ips && epNode.ips[0]) || ''
      const natIP = (natNode.ips && natNode.ips[0]) || ''
      const rtpPort = ports.all.find((p) => p.rtp)
      const rtcpNat = channels.flatMap((c) => c.rtcps).find((r) => r.srcNode.id === natNode.id || r.dstNode.id === natNode.id)
      if (rtpPort && rtcpNat) {
        natMapping = `RTP ${shortIP(epIP)}:${rtpPort.rtp} ↔ ${shortIP(natIP)} · RTCP ${shortEP(rtcpNat.srcIP, rtcpNat.srcPort)}`
      } else if (rtpPort) {
        natMapping = `MASQUERADE · ${shortIP(epIP)}:${rtpPort.rtp} ↔ ${shortIP(natIP)}`
      } else {
        natMapping = 'MASQUERADE'
      }
    }
    return {
      side: fallbackSide,
      node: epNode,
      ports: ports.all,
      channels: chs,
      nat: natNode ? { node: natNode, ports: natPorts ? natPorts.all : [], mapping: natMapping } : null,
    }
  }

  // 3) 汇总 B2BUA 与 Relay 各自的 A-leg / B-leg 端口
  const leftLegKey = leftLegCh === LEG_A ? 'A' : 'B'
  const rightLegKey = rightLegCh === LEG_B ? 'B' : 'A'
  const fsPorts = collectNodePorts(b2buaNode.id, channels)
  const relayPorts = collectNodePorts(relayNode.id, channels)

  // 把左翼所有通道方向规范为：index 0 = 最靠近 Relay（顶层），最后一个 = 最靠近端点（底层）
  const leftChain = leftOuter.map((ch) => ({
    ...ch,
    // 渲染时：topNode 在上，bottomNode 在下
    topNode: ch.fromNode.id === relayNode.id ? ch.fromNode : ch.toNode,
    bottomNode: ch.fromNode.id === relayNode.id ? ch.toNode : ch.fromNode,
    downFlow: ch.fromNode.id === relayNode.id ? ch.forward : ch.reverse,
    upFlow: ch.fromNode.id === relayNode.id ? ch.reverse : ch.forward,
  }))
  const rightChain = rightOuter.map((ch) => ({
    ...ch,
    topNode: ch.fromNode.id === relayNode.id ? ch.fromNode : ch.toNode,
    bottomNode: ch.fromNode.id === relayNode.id ? ch.toNode : ch.fromNode,
    downFlow: ch.fromNode.id === relayNode.id ? ch.forward : ch.reverse,
    upFlow: ch.fromNode.id === relayNode.id ? ch.reverse : ch.forward,
  }))

  const orientInner = (ch) => ({
    ...ch,
    topNode: b2buaNode,
    bottomNode: relayNode,
    downFlow: ch.fromNode.id === b2buaNode.id ? ch.forward : ch.reverse,
    upFlow: ch.fromNode.id === b2buaNode.id ? ch.reverse : ch.forward,
  })

  const usedKeys = new Set([topLeft.key, topRight.key, ...leftOuter.map((c) => c.key), ...rightOuter.map((c) => c.key)])
  const extraChannels = channels.filter((c) => !usedKeys.has(c.key))

  return {
    topBox: {
      node: b2buaNode,
      leftTitle: `${leftLegKey}-leg 端点`,
      rightTitle: `${rightLegKey}-leg 端点`,
      leftPorts: fsPorts.byLeg[leftLegKey].length ? fsPorts.byLeg[leftLegKey] : fsPorts.all.slice(0, 1),
      rightPorts: fsPorts.byLeg[rightLegKey].length ? fsPorts.byLeg[rightLegKey] : fsPorts.all.slice(1, 2),
      bridgeText: '内部：bridge 把两个端点接通 / 转码 / 录音',
    },
    midBox: {
      node: relayNode,
      leftTitle: `${leftLegKey}-leg 媒体对`,
      rightTitle: `${rightLegKey}-leg 媒体对`,
      leftPorts: relayPorts.byLeg[leftLegKey],
      rightPorts: relayPorts.byLeg[rightLegKey],
      routeText: '内部：A-leg 端口收到 → 从 B-leg 端口发出（选路转发）',
    },
    topLeftChannel: orientInner(topLeft),
    topRightChannel: orientInner(topRight),
    leftWing: buildWingEndpoint(leftOuter, leftLegKey),
    rightWing: buildWingEndpoint(rightOuter, rightLegKey),
    leftChain,
    rightChain,
    extraChannels,
  }
}

// buildChain 通用链式分层拓扑：把参与媒体的节点按端点→中继→端点顺序分层排列，
// 相邻层之间绘制完整双向通道，确保非 B2BUA / 无 rtpengine / 单腿通话同样直观。
function buildChain(channels, idx, natMappedIPs, topo) {
  const nodeMap = new Map()
  const degree = new Map()
  for (const ch of channels) {
    nodeMap.set(ch.fromNode.id, ch.fromNode)
    nodeMap.set(ch.toNode.id, ch.toNode)
    degree.set(ch.fromNode.id, (degree.get(ch.fromNode.id) || 0) + 1)
    degree.set(ch.toNode.id, (degree.get(ch.toNode.id) || 0) + 1)
  }

  // 排序：端点（度=1）放首尾，中继/B2BUA（度>=2）居中；优先发起方（forward.fromNode）在顶。
  const firstSrc = channels[0].fromNode.id
  const endpoints = [...nodeMap.values()].filter((n) => (degree.get(n.id) || 0) <= 1)
  const middles = [...nodeMap.values()].filter((n) => (degree.get(n.id) || 0) > 1)
  const roleRank = (r) => (r === 'b2bua' ? 1 : r === 'media-relay' ? 2 : r === 'nat' ? 3 : 4)
  middles.sort((a, b) => roleRank(a.role) - roleRank(b.role))

  const ordered = []
  if (endpoints.length >= 1) {
    const startIdx = endpoints.findIndex((e) => e.id === firstSrc)
    const start = endpoints[startIdx >= 0 ? startIdx : 0]
    ordered.push(start)
    for (const e of endpoints) if (e.id !== start.id) ordered.push(e)
  }
  // 交错排布：start → middles → otherEndpoints
  const tiers = []
  if (ordered.length > 0) tiers.push(ordered[0])
  for (const m of middles) tiers.push(m)
  for (let i = 1; i < ordered.length; i++) tiers.push(ordered[i])

  const tierOrder = new Map(tiers.map((n, i) => [n.id, i]))
  const placed = new Set()
  const links = []
  const sortedChs = [...channels].sort((a, b) => {
    const da = Math.abs((tierOrder.get(a.fromNode.id) ?? 0) - (tierOrder.get(a.toNode.id) ?? 0))
    const db = Math.abs((tierOrder.get(b.fromNode.id) ?? 0) - (tierOrder.get(b.toNode.id) ?? 0))
    return da - db
  })
  for (const ch of sortedChs) {
    const iA = tierOrder.get(ch.fromNode.id) ?? 0
    const iB = tierOrder.get(ch.toNode.id) ?? 0
    const topIdx = Math.min(iA, iB)
    const botIdx = Math.max(iA, iB)
    const topNode = tiers[topIdx]
    const botNode = tiers[botIdx]
    const forwardIsDown = ch.fromNode.id === topNode.id
    links.push({
      ...ch,
      topIdx,
      botIdx,
      topNode,
      bottomNode: botNode,
      downFlow: forwardIsDown ? ch.forward : ch.reverse,
      upFlow: forwardIsDown ? ch.reverse : ch.forward,
    })
    placed.add(ch.key)
  }

  const nodes = tiers.map((n) => ({
    node: n,
    ports: collectNodePorts(n.id, channels).all,
    natIPs: [...(natMappedIPs.get(n.id) || [])],
    sigMethods: (topo && topo.signaling || []).filter((e) => e.from === n.id || e.to === n.id).length,
  }))

  return { nodes, links }
}
