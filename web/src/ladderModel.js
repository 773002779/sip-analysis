// ladderModel.js：信令梯形图（ladder）的纯数据模型。不依赖 Vue/ECharts，
// 可直接用 Node 内置测试跑（web/test/ladderModel.test.js）；LadderChart.vue
// 只负责把模型喂给 ECharts custom series。
//
// 设计对标 sngrep ladder / Homer 7 ladder：组件泳道列 + 消息自上而下按时间
// 排布（M9 时间流主视图），媒体不与信令互插、聚合为「泳道带」行；
// ECharts 自绘可缩放。
//   列（x 轴）    ：topology.order 组件列，消息里出现过但不在 order 的 IP 追加成列；
//   行（y 轴）    ：信令消息按时间逐行；媒体流聚合为「泳道带」行（避免逐包冲散信令）；
//   线型语义      ：实线=信令、点线=媒体；同列自环用弧线；
//   颜色语义      ：INVITE 蓝、2xx/BYE 绿、3xx 紫、4xx 橙红、5xx 红、1xx 黑；
//   A/B 腿        ：B2BUA 组通话时媒体带按腿归属（stream.CallID → members 起始
//                  时间序），带前缀「A腿/B腿」徽标并按腿着色；单通话不标。
//
// 输入（与 GET /api/calls/{id} 的字段一致）：
//   msgs:  [{Hop, SrcIP, DstIP, DstPort, Ts, Method, Status, IsRequest}]（顺序即时间序）
//   streams: [{CallID, SrcIP, SrcPort, DstIP, DstPort, Packets, Lost, FirstTs, LastTs}]
//   topo:  {order: [组件名], nodes: [{id, ips: [...]}]}
//   opts.group: {members: [callID...]}（B2BUA 组；按起始时间序在外部排好）

// 列布局常量（px）：列卡片宽与最小间距；画布宽度按列数自适应，超出容器平移。
const COL_W = 132
const COL_GAP_MIN = 128
const PAD_X = 84 // 首尾列到画布边缘（留出自环弧空间）
const ROW_H = 34 // 信令行高
const ROW_H_COMPACT = 22 // 紧凑档
const LANDBAND_H = 18 // 媒体泳道带行高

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

// deriveColumns 确定 ladder 的列：order 优先，消息/流里出现过的未知 IP 追加在尾部。
// 返回 [{id, ips}]；id 即组件名或裸 IP。
export function deriveColumns(topo, msgs, streams) {
  const order = ((topo && topo.order) || []).slice()
  const nodes = ((topo && topo.nodes) || [])
  const ipToNode = {}
  for (const nd of nodes) for (const ip of nd.ips || []) ipToNode[ip] = nd.id

  const cols = []
  const seen = new Set()
  const push = (id, ip) => {
    if (seen.has(id)) return
    seen.add(id)
    cols.push({ id, ips: ip ? [ip] : (nd(nodes, id) || {}).ips || [] })
  }
  for (const id of order) push(id)

  const addrs = []
  for (const m of msgs || []) {
    if (m.SrcIP) addrs.push(m.SrcIP)
    if (m.DstIP) addrs.push(m.DstIP)
  }
  for (const s of streams || []) {
    if (s.SrcIP) addrs.push(s.SrcIP)
    if (s.DstIP) addrs.push(s.DstIP)
  }
  for (const ip of addrs) push(ipToNode[ip] || ip) // 未知 IP 自成一列
  return cols
}

function nd(nodes, id) { return (nodes || []).find((n) => n.id === id) }

// addrCol 把 ip[:port] 归到列 id（未知 IP 自成列）。
function addrCol(ipToCol, ip) {
  if (!ip) return null
  return ipToCol.get(ip) || ip
}

// buildLadder 产出完整视图模型：
// {
//   cols: [{id, x}], width, height,
//   sigEvents: [{y, x1, x2, selfLoop, color, label, dir, msg, dtMs}],   // 信令行
//   mediaBands: [{y, x1, x2, color, label, leg, stream}],                // 媒体泳道带行
//   colInfo: [{id, x, role, ips, problem, findings}],                    // 列卡片渲染信息
// }
// 过滤发生在模型之前（msgs/streams 已按要求筛好）；过滤后列不折叠——列轴稳定
// 便于开关过滤对比（Homer 是重建泳道；我们选择稳定轴，避免图跳动）。
export function buildLadder(topo, msgs, streams, opts = {}) {
  const compact = !!opts.compact
  const rowH = compact ? ROW_H_COMPACT : ROW_H
  const members = (opts.group && opts.group.members) || null

  const cols = deriveColumns(topo, msgs, streams)
  const n = cols.length
  const colX = {}
  cols.forEach((c, i) => { colX[c.id] = i })
  const xOf = (i) => PAD_X + i * (COL_GAP_MIN + COL_W - COL_W) // 列中心：等距
  const positions = cols.map((_, i) => xOf(i))
  const width = n > 1 ? positions[n - 1] + PAD_X : PAD_X * 2

  const ipToNode = {}
  for (const c of cols) for (const ip of c.ips || []) ipToNode[ip] = c.id
  const ipToCol = new Map()
  for (const nd2 of (topo && topo.nodes) || []) {
    for (const ip of nd2.ips || []) if (colX[nd2.id] !== undefined) ipToCol.set(ip, nd2.id)
  }
  for (const c of cols) if (c.ips && c.ips.length === 1 && colX[c.id] !== undefined) ipToCol.set(c.ips[0], c.id)

  // ---- 信令行 ----
  const sigEvents = []
  let lastTs = null
  const t0 = (msgs && msgs.length && msgs[0].Ts) || 0
  for (const m of msgs || []) {
    const from = ipToCol.get(m.SrcIP) || (m.SrcIP || null)
    const to = ipToCol.get(m.DstIP) || (m.DstIP || null)
    if (!from || !to) continue
    const fi = colX[from]; const ti = colX[to]
    if (fi === undefined || ti === undefined) continue
    const dt = lastTs === null ? 0 : Math.max(0, (m.Ts || 0) - lastTs)
    lastTs = m.Ts
    sigEvents.push({
      x1: positions[fi], x2: positions[ti],
      selfLoop: fi === ti,
      color: msgColor(m),
      label: m.Method || m.Status || '—',
      isReq: !!m.IsRequest,
      dstPort: m.DstPort || 0,
      dtMs: dt,
      relMs: (m.Ts || 0) - t0,
      raw: m.Raw || '',
      hop: m.Hop || '',
      src: m.SrcIP, dst: m.DstIP,
      callId: callIdOf(m.Raw),
    })
  }

  // ---- 媒体泳道带 ----
  // 每条流一条带：x 区间 = 首末时间映射到行宽（按行序均分而不是真实时间刻度——
  // 通话时长在 ladder 只保证「相对先后」可读；真实刻度看 QoS/证据）。带色沿用
  // 拓扑媒体边的绿/红语义；B2BUA 组通话按腿着色并前置腿徽标（M9）。
  const mediaBands = []
  const best = new Map()
  for (const s of streams || []) {
    const k = `${s.SrcIP}:${s.SrcPort}>${s.DstIP}:${s.DstPort}`
    const cur = best.get(k)
    if (!cur || (s.Packets || 0) > (cur.Packets || 0)) best.set(k, s)
  }
  for (const s of best.values()) {
    const from = ipToCol.get(s.SrcIP) || s.SrcIP
    const to = ipToCol.get(s.DstIP) || s.DstIP
    const fi = colX[from]; const ti = colX[to]
    if (fi === undefined || ti === undefined) continue
    const lost = s.Lost || 0
    const leg = legOf(s.CallID, members)
    const legC = legColor(leg)
    mediaBands.push({
      x1: positions[fi], x2: positions[ti],
      color: lost > 0 ? '#d92d20' : (legC || '#12b76a'),
      leg,
      label: (leg ? `${leg}腿 ` : '') + `${s.SrcPort}→${s.DstPort} · ${s.Packets || 0}包` +
        (lost ? ` · 丢${lost}` : '') +
        (s.MaxJitterMs ? ` · 抖${Math.round(s.MaxJitterMs)}ms` : ''),
      stream: s,
      afterRow: clampBandRow(s, sigEvents, t0), // 建议插入位置（信令行下标）
    })
  }

  // y 坐标：先排信令行，媒体带插到 afterRow 指定行后（逐带顺延）。
  // 行占位高度按类型区分：信令 rowH，媒体带 LANDBAND_H；x 坐标与类型无关。
  const rows = []
  const rowsY = (idx, rh) => {
    // rows[0..idx-1] 类型求和：sig 行占 rh，media 行占 LANDBAND_H。
    let y = 0
    for (let k = 0; k < idx; k++) y += rows[k] === 'sig' ? rh : LANDBAND_H
    return y + 10
  }
  const bandByAfter = new Map()
  for (const b of mediaBands) {
    const k = b.afterRow
    if (!bandByAfter.has(k)) bandByAfter.set(k, [])
    bandByAfter.get(k).push(b)
  }
  for (let i = 0; i < sigEvents.length; i++) {
    // 同一信令行后可能插多条媒体带；y 顺序 = 已排信令行数 + 已插带数。
    sigEvents[i].y = rowsY(rows.length, rowH)
    rows.push('sig')
    for (const b of bandByAfter.get(i) || []) {
      b.y = rowsY(rows.length, rowH)
      rows.push('media')
    }
  }
  for (const b of (bandByAfter.get(sigEvents.length) || [])) {
    b.y = rowsY(rows.length, rowH)
    rows.push('media')
  }

  const height = Math.max(rows.length * (rowH * 0.66 + LANDBAND_H * 0.33) + 46, 120)

  return {
    cols, positions, width, height, rowH,
    sigEvents, mediaBands,
    colInfo: cols.map((c, i) => {
      const nd2 = nd((topo && topo.nodes) || [], c.id) || {}
      return {
        id: c.id, x: positions[i],
        role: nd2.role || (c.id.includes('.') ? 'endpoint?' : ''),
        ips: nd2.ips || c.ips || [],
        problem: !!nd2.problem, findings: nd2.findings || 0,
      }
    }),
  }
}

// clampBandRow 把流带安排在首次媒体包时间前最近的信令行之后。
function clampBandRow(s, sigEvents, t0) {
  const first = (s.FirstTs || 0) - t0
  let idx = sigEvents.length
  for (let i = 0; i < sigEvents.length; i++) {
    if (sigEvents[i].relMs <= first) idx = i + 1
    else break
  }
  return Math.max(0, idx - 1)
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
