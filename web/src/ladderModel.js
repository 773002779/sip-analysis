// ladderModel.js：信令梯形图（ladder）的纯数据模型。不依赖 Vue/ECharts，
// 可直接用 Node 内置测试跑（web/test/ladderModel.test.js）；LadderChart.vue
// 只负责把模型喂给 ECharts custom series。
//
// 设计对标 sngrep ladder / Homer 7 ladder：组件泳道列 + 消息自上而下按时间
// 排布（M9 时间流主视图）。
//   列（x 轴）    ：按「发起方 → 接收方」排序（首条信令的方向定基线，清单
//                  相对次序不破坏）；消息里出现过但不在清单的 IP 追加成列；
//   行（y 轴）    ：信令消息按时间逐行；媒体**不与信令互插**——单独产出
//                  mediaLanes（A腿/B腿分组泳道，CallDetail 页签区独立展示）；
//   线型语义      ：实线=信令；同列自环用弧线；
//   颜色语义      ：INVITE 蓝、2xx/BYE 绿、3xx 紫、4xx 橙红、5xx 红、1xx 黑；
//   A/B 腿        ：B2BUA 组通话时媒体按腿归属（stream.CallID → members 起始
//                  时间序），A腿/B腿 分组着色（媒体页签区）；单通话合为一组。
//
// 输入（与 GET /api/calls/{id} 的字段一致）：
//   msgs:  [{Hop, SrcIP, DstIP, DstPort, Ts, Method, Status, IsRequest}]（顺序即时间序）
//   streams: [{CallID, SrcIP, SrcPort, DstIP, DstPort, Packets, Lost, FirstTs, LastTs}]
//   topo:  {order: [组件名], nodes: [{id, ips: [...]}]}
//   opts.group: {members: [callID...]}（B2BUA 组；按起始时间序在外部排好）

// 列布局常量（px）：列卡片宽与最小间距；画布宽度按列数自适应，超出容器平移。
// COL_GAP 决定泳道间净宽：标签有底色压线也不遮对侧文字（M9.1 压线修复）。
const COL_W = 132
const COL_GAP = 168 // 相邻列中心距（原 128：给行内标签留出呼吸空间）
const PAD_X = 84 // 首尾列到画布边缘（留出自环弧空间）
const ROW_H = 34 // 信令行高
const ROW_H_COMPACT = 26 // 紧凑档（媒体移出信令图后仅作信令密度选项）
// HEADER_H 是列顶部预留高度：组件卡片（y 6..50）+ 泳道垂线起点。信令/媒体
// 的第一条内容都从这条线以下开始画（M9.2：修首行箭头穿进组件卡片的堆叠）。
export const HEADER_H = 60

// 腿语义色：A 腿绿、B 腿紫（Homer 双腿同款色感）；未知腿沿用媒体绿/红。
export const LEG_A = 'A'
export const LEG_B = 'B'
const LEG_COLORS = { [LEG_A]: '#0e9f6e', [LEG_B]: '#7c3aed' }

// legOf 判定一条流/消息的腿归属：members 按通话起始时间升序（A 腿先建立），
// 第一条腿记 A、第二条记 B，其余（>2 条腿，罕见）不标。
// 返回 null 表示无法判定（非组通话 / members 缺失 / CallID 不在组内）。
export function legOf(callID, members) {
  if (!callID || !members || members.length < 2) return null
  const i = members.indexOf(callID)
  if (i === 0) return LEG_A
  if (i === 1) return LEG_B
  return null
}

// legColor 腿标注色；无腿信息时返回 null（调用方沿用媒体色）。
export function legColor(leg) { return (leg && LEG_COLORS[leg]) || null }

// LEG_GROUPS 是媒体页签区的分组顺序与标题：A 腿（主叫侧）在前、B 腿（被叫侧）
// 在后，无腿归属的流落「其它」。单通话只有「媒体流」一组。
export const LEG_GROUPS = [
  { leg: LEG_A, title: 'A 腿（主叫侧）', color: LEG_COLORS[LEG_A] },
  { leg: LEG_B, title: 'B 腿（被叫侧）', color: LEG_COLORS[LEG_B] },
  { leg: null, title: '其它', color: '#12b76a' },
]

// methodColor / statusColor：Homer 社区事实标准色卡（getMethodColor 实测值）。
export function methodColor(label) {
  const m = (label || '').toUpperCase()
  if (m.startsWith('INVITE')) return 'hsl(227.5,82.4%,51%)' // 蓝
  if (m.startsWith('BYE') || m.startsWith('CANCEL')) return 'hsl(120,100%,25%)' // 深绿
  if (m.startsWith('ACK')) return '#d97706' // 橙（Homer 原文高亮 ACK 用橙）
  return '#111827'
}
export function statusColor(label) {
  const code = parseInt(label, 10)
  if (!code) return '#111827'
  if (code < 200) return '#111827' // 1xx 黑
  if (code < 300) return 'hsl(120,70%,50%)' // 2xx 绿
  if (code < 400) return 'hsl(280,100%,50%)' // 3xx 紫
  if (code < 500) return 'hsl(15,100%,45%)' // 4xx 橙红
  return 'hsl(0,100%,45%)' // 5xx/6xx 红
}
export function msgColor(m) { return m.IsRequest ? methodColor(m.Method) : statusColor(m.Status) }

// deriveColumns 确定 ladder 的列，顺序 = 发起方 → 接收方（M9.3）：
//   1. 只保留本图实际观测到的组件——信令图（msgs 非空）**只看 msgs**，不看
//      streams：未参与信令的组件（如纯媒体中继 rtpengine）绝不展示在信令图上；
//   2. 按消息（或流）的时间先后，每条先发送方（SrcIP）后接收方（DstIP）的首次
//      出现顺序排列——发起方自然在最左侧，途径组件按真实经过顺序展开，接收方在
//      最右侧，不受清单静态顺序或旧时间戳干扰；
//   3. 未在清单登记的 IP 直接以 IP 自成列。
// 返回 [{id, ips}]；id 即组件名或裸 IP。
export function deriveColumns(topo, msgs, streams) {
  const nodes = ((topo && topo.nodes) || [])
  const ipToNode = {}
  for (const nd of nodes) for (const ip of nd.ips || []) ipToNode[ip] = nd.id

  const usingMsgs = !!(msgs && msgs.length)
  const source = usingMsgs ? msgs : (streams || [])
  const cols = []
  const seen = new Set()
  const pushAddr = (ip) => {
    if (!ip) return
    const id = ipToNode[ip] || ip
    if (seen.has(id)) return
    seen.add(id)
    const ips = ipToNode[ip] ? ((nd(nodes, id) || {}).ips || [ip]) : [ip]
    cols.push({ id, ips })
  }
  // pushHop：在信令图中，L3 透明转发/旁路抓包的 NAT 组件（如 natsim）不会把自身 IP
  // 写进 SIP 报文的 SrcIP/DstIP，但它的采集点（m.Hop）确实捕获了该通话的 SIP 报文。
  // 将这类实际参与了信令抓包的 NAT 节点纳入列（纯媒体中继 rtpengine 无任何 SIP
  // 消息采集，仍被彻底排除）。
  const pushMsgHop = (hop) => {
    if (!usingMsgs || !hop) return
    const nd2 = nd(nodes, hop)
    if (!nd2 || nd2.role !== 'nat' || seen.has(nd2.id)) return
    seen.add(nd2.id)
    cols.push({ id: nd2.id, ips: nd2.ips || [] })
  }
  for (const item of source) {
    pushAddr(item.SrcIP)
    if (usingMsgs) pushMsgHop(item.Hop)
    pushAddr(item.DstIP)
  }
  return cols
}

function nd(nodes, id) { return (nodes || []).find((n) => n.id === id) }

// colInfoFor 汇总列卡片渲染信息（信令图与媒体图共用同一列轴/卡片）。
function colInfoFor(topo, cols, positions) {
  return cols.map((c, i) => {
    const nd2 = nd((topo && topo.nodes) || [], c.id) || {}
    return {
      id: c.id, x: positions[i],
      role: nd2.role || (c.id.includes('.') ? 'endpoint?' : ''),
      ips: nd2.ips || c.ips || [],
      problem: !!nd2.problem, findings: nd2.findings || 0,
    }
  })
}

// addrCol 把 ip[:port] 归到列 id（未知 IP 自成列）。
function addrCol(ipToCol, ip) {
  if (!ip) return null
  return ipToCol.get(ip) || ip
}

// buildLadder 产出信令主图视图模型：
// {
//   cols: [{id, x}], width, height, rowH,
//   sigEvents: [{y, x1, x2, selfLoop, color, label, dir, msg, dtMs}],  // 信令行
//   colInfo: [{id, x, role, ips, problem, findings}],                  // 列卡片渲染信息
// }
// 媒体不再混入信令图（M9.1：媒体页签区独立展示，见 buildMediaLanes）。
// 过滤发生在模型之前（msgs 已按要求筛好）；过滤后列不折叠——列轴稳定。
export function buildLadder(topo, msgs, streams, opts = {}) {
  const compact = !!opts.compact
  const members = (opts.group && opts.group.members) || null
  const rowH = compact ? ROW_H_COMPACT : ROW_H

  // 信令图严格只从 msgs 推导列：未参与信令的纯媒体组件（如 rtpengine）绝不进入
  // 信令泳道（M9.3）。
  const cols = deriveColumns(topo, msgs, [])
  const n = cols.length
  const colX = {}
  cols.forEach((c, i) => { colX[c.id] = i })
  const positions = cols.map((_, i) => PAD_X + i * COL_GAP) // 列中心：等距
  const width = n > 1 ? positions[n - 1] + PAD_X : PAD_X * 2

  const ipToCol = new Map()
  for (const nd2 of (topo && topo.nodes) || []) {
    for (const ip of nd2.ips || []) if (colX[nd2.id] !== undefined) ipToCol.set(ip, nd2.id)
  }
  for (const c of cols) if (c.ips && c.ips.length === 1 && colX[c.id] !== undefined) ipToCol.set(c.ips[0], c.id)

  // ---- 信令行（多采集点抓到的同一条 SIP 报文合并为单箭头）----
  // 首行从 HEADER_H 之下起步：组件卡片占 y 6..50，行箭头不得穿进卡片（M9.2）。
  const sigEvents = []
  const dedup = new Map()
  let lastTs = null
  const t0 = (msgs && msgs.length && msgs[0].Ts) || 0
  for (const m of msgs || []) {
    const from = ipToCol.get(m.SrcIP) || (m.SrcIP || null)
    const to = ipToCol.get(m.DstIP) || (m.DstIP || null)
    if (!from || !to) continue
    const fi = colX[from]; const ti = colX[to]
    if (fi === undefined || ti === undefined) continue
    const label = m.Method || m.Status || '—'
    const cid = m.CallID || callIdOf(m.Raw)
    const dk = msgDedupKey(m, cid, label)
    if (dk && dedup.has(dk)) {
      const prev = sigEvents[dedup.get(dk)]
      if (m.Hop && !prev.hops.includes(m.Hop)) prev.hops.push(m.Hop)
      continue
    }
    const dt = lastTs === null ? 0 : Math.max(0, (m.Ts || 0) - lastTs)
    lastTs = m.Ts
    const leg = legOf(cid, members)
    const ev = {
      y: HEADER_H + sigEvents.length * rowH + 10,
      x1: positions[fi], x2: positions[ti],
      selfLoop: fi === ti,
      color: msgColor(m),
      label,
      displayLabel: leg ? `${leg}腿 · ${label}` : label,
      leg,
      isReq: !!m.IsRequest,
      dstPort: m.DstPort || 0,
      dtMs: dt,
      relMs: (m.Ts || 0) - t0,
      raw: m.Raw || '',
      hop: m.Hop || '',
      hops: m.Hop ? [m.Hop] : [],
      src: m.SrcIP, dst: m.DstIP,
      callId: cid,
    }
    if (dk) dedup.set(dk, sigEvents.length)
    sigEvents.push(ev)
  }

  const height = Math.max(HEADER_H + Math.max(sigEvents.length * rowH, 0) + 56, 120)

  return {
    cols, positions, width, height, rowH,
    sigEvents,
    colInfo: colInfoFor(topo, cols, positions),
  }
}

// msgDedupKey 识别同一 SIP 报文被多个采集点（如发端 sidecar + 收端 HEP）重复
// 捕获的情况，保留不同 branch/CSeq 的真实重传，不误并不同消息。无 Raw 时按
// (CallID, Src, Dst, 方向, 标签, Ts) 兜底。
function msgDedupKey(m, callId, label) {
  const raw = m.Raw || ''
  const cseq = (/\r?\nCSeq:\s*([^\r\n]+)/i.exec(raw) || [])[1]
  const branch = (/\r?\nVia:[^\r\n]*?branch=([^;\r\n\s]+)/i.exec(raw) || [])[1]
  const fromTag = (/\r?\nFrom:[^\r\n]*?tag=([^;\r\n\s]+)/i.exec(raw) || [])[1]
  const toTag = (/\r?\nTo:[^\r\n]*?tag=([^;\r\n\s]+)/i.exec(raw) || [])[1]
  const dir = m.IsRequest ? 'Q' : 'R'
  if (cseq || branch) {
    return `${callId}|${m.SrcIP}>${m.DstIP}|${dir}|${label}|${(cseq || '').trim()}|${(branch || '').trim()}|${(fromTag || '').trim()}|${(toTag || '').trim()}`
  }
  if (!callId && !m.SrcIP) return ''
  return `${callId}|${m.SrcIP}>${m.DstIP}|${dir}|${label}|${m.Ts || 0}`
}

// buildMediaLanes 产出媒体页签区（M9.1 独立展示）的视图模型：
// {
//   groups: [{leg, title, color, lanes: [{y, x1, x2, color, label, stream}]}],
//   cols, positions, colInfo, width, height,   // 列轴/组件卡片与信令图一致，方便对照
// }
// 分组：B2BUA 组通话按 A腿/B腿（members 起始时间序），无归属的落「其它」；
// 单通话只有一组（无组时标题「媒体流」）。同一条流被多个采集点观测时取包数
// 最多者，不重复画。lane y 从 HEADER_H 之下起步并跨组累加（M9.2：修组间
// 坐标堆叠——此前每组都从 y=20 画，多组时叠在一起且没有组件列）。
export function buildMediaLanes(topo, streams, opts = {}) {
  const members = (opts.group && opts.group.members) || null

  const cols = deriveColumns(topo, [], streams)
  const positions = cols.map((_, i) => PAD_X + i * COL_GAP)
  const width = cols.length > 1 ? positions[positions.length - 1] + PAD_X : PAD_X * 2
  const colX = {}
  cols.forEach((c, i) => { colX[c.id] = i })
  const ipToCol = new Map()
  for (const nd2 of (topo && topo.nodes) || []) {
    for (const ip of nd2.ips || []) if (colX[nd2.id] !== undefined) ipToCol.set(ip, nd2.id)
  }
  for (const c of cols) if (c.ips && c.ips.length === 1 && colX[c.id] !== undefined) ipToCol.set(c.ips[0], c.id)

  // 去重：同四元组取包数最多的观测。
  const best = new Map()
  for (const s of streams || []) {
    const k = `${s.SrcIP}:${s.SrcPort}>${s.DstIP}:${s.DstPort}`
    const cur = best.get(k)
    if (!cur || (s.Packets || 0) > (cur.Packets || 0)) best.set(k, s)
  }

  const lanes = []
  for (const s of best.values()) {
    const from = ipToCol.get(s.SrcIP) || s.SrcIP
    const to = ipToCol.get(s.DstIP) || s.DstIP
    const fi = colX[from]; const ti = colX[to]
    if (fi === undefined || ti === undefined) continue
    const lost = s.Lost || 0
    const leg = legOf(s.CallID, members)
    const legC = legColor(leg)
    lanes.push({
      leg,
      x1: positions[fi], x2: positions[ti],
      color: lost > 0 ? '#d92d20' : (legC || '#12b76a'),
      label: `${s.SrcPort}→${s.DstPort} · ${s.Packets || 0}包` +
        (lost ? ` · 丢${lost}` : '') +
        (s.MaxJitterMs ? ` · 抖${Math.round(s.MaxJitterMs)}ms` : ''),
      stream: s,
    })
  }
  lanes.sort((a, b) => (a.stream.FirstTs || 0) - (b.stream.FirstTs || 0))

  // 分腿分组：LEG_GROUPS 顺序（A/B/其它），空组不返回；lane y 跨组累加，
  // 组标题画在该组第一条流的上方（e.first 标记，渲染层据此画标题）。
  const rowH = 46
  const groups = []
  let cursor = HEADER_H // 组件卡片之下
  for (const g of LEG_GROUPS) {
    if (members && members.length < 2 && g.leg) continue // 单通话不分腿
    if (!members && g.leg) continue
    const gl = lanes.filter((l) => (l.leg || null) === g.leg)
    if (!gl.length) continue
    const title = !members && g.leg === null ? '媒体流' : g.title
    const base = cursor + 20
    groups.push({
      leg: g.leg, title, color: g.color,
      lanes: gl.map((l, i) => ({ ...l, y: base + i * rowH, first: i === 0 })),
      height: gl.length * rowH + 40,
    })
    cursor += gl.length * rowH + 40
  }
  return {
    groups, cols, positions,
    colInfo: colInfoFor(topo, cols, positions),
    width, height: cursor + 16,
  }
}

function callIdOf(raw) {
  if (!raw) return ''
  const m = /\r?\n?Call-ID:\s*([^\r\n]+)/i.exec(raw)
  return m ? m[1].trim() : ''
}

// dtText 与 Homer 同款：Δt 与绝对相对时间并列。
export function dtText(ms) {
  if (ms === null || ms === undefined) return '+0ms'
  if (ms >= 1000) return `+${(ms / 1000).toFixed(3).replace(/\.?0+$/, '')}s`
  return `+${Math.round(ms)}ms`
}
