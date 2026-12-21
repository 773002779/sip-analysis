// topoModel.js：组件拓扑图的纯数据模型。不依赖 Vue/ECharts，可直接用
// Node 内置测试跑（web/test/topoModel.test.js）；CallTopology.vue 只负责把
// 模型喂给 ECharts。
//
// 两种模式共用同一套节点布局（拓扑顺序、奇偶交错、节点多时收窄、随容器
// 宽度自适应），上下排列的两张图节点位置完全对齐；区别只在画哪类连线：
//   signaling：只画组件对之间的信令弧（向下方拱），仅异常段带标签；
//   media：    只画有向媒体线（向上一侧分档抬起，标注端口/包数/丢包）。
// 画布高度统一 CHART_H_SINGLE，只画单侧弧线。
// 数据来源：GET /api/calls/{id} 的 topology（nodes/signaling/media/order）+ streams。

export const CHART_H_SINGLE = 300

const DEFAULT_WIDTH = 1080
const PAD_X = 70 // 首尾节点到画布边缘
const GAP_MIN = 132 // 节点中心最小水平间距：再挤就横向溢出（画布可拖拽平移）
const GAP_MAX = 200
const NODE_W = 124
const NODE_W_NARROW = 104 // 链路较长（节点多）时收窄节点，给连线/标签留间距
const NARROW_FROM = 7
const NODE_H = 50
const ROW_TOP = 96 // 偶数位节点所在行
const ROW_BOTTOM = 204 // 奇数位节点下沉一行（一高一低）

// 弯曲量按「弧顶偏移 = 弦长 × curveness / 4」换算：ECharts 连线是二次贝塞尔，
// 控制点偏离弦中点 弦长 × curveness / 2，弧顶偏移再取一半。下面写的是
// 2×弧顶偏移——信令弧顶 38px 朝下；媒体首条 12px 朝上，同方向第二条 27px，
// 之后每档再抬 13px。
const SIG_BEND = 76
const MEDIA_BEND = 24
const MEDIA_TIER_2 = 30
const MEDIA_TIER_STEP = 26

// deriveTopo 把接口数据整理成「节点 + 合并后的信令对 + 去重后的媒体线」，
// 与画法无关，两种模式共用同一份结果。
export function deriveTopo(topo, streams) {
  const t = topo || {}
  const order = t.order || []

  // ip → 组件节点 ID（未登记 IP 的节点 ID 即 IP 本身，ips 含它自己）。
  const ipToNode = {}
  for (const nd of t.nodes || []) for (const ip of nd.ips || []) ipToNode[ip] = nd.id

  // 媒体线：按方向性端点对各一条（去重多采集点对同一流的重复观测，取包数最多者）。
  const best = new Map() // "srcIP:port>dstIP:port" → stream
  for (const s of streams || []) {
    if (!s || !s.SrcIP || !s.DstIP) continue
    const k = `${s.SrcIP}:${s.SrcPort}>${s.DstIP}:${s.DstPort}`
    const cur = best.get(k)
    if (!cur || (s.Packets || 0) > (cur.Packets || 0)) best.set(k, s)
  }
  // 异常状态来自 topo.media（按方向聚合，带 problem）。
  const problemDir = new Set()
  for (const e of t.media || []) if (e.problem) problemDir.add(e.from + '>' + e.to)
  const media = []
  for (const s of best.values()) {
    const from = ipToNode[s.SrcIP] || s.SrcIP
    const to = ipToNode[s.DstIP] || s.DstIP
    if (from === to) continue
    media.push({ from, to, s, problem: problemDir.has(from + '>' + to) })
  }

  // 信令线：同组件对合并为一条（双向消息数/方法聚合，方法按首次出现顺序）。
  const sig = new Map()
  for (const e of t.signaling || []) {
    const k = e.from < e.to ? e.from + '|' + e.to : e.to + '|' + e.from
    const cut = k.indexOf('|')
    const a = sig.get(k) || { from: k.slice(0, cut), to: k.slice(cut + 1), count: 0, methods: [], problem: false }
    a.count += e.count || 0
    for (const m of e.methods || []) if (!a.methods.includes(m)) a.methods.push(m)
    a.problem = a.problem || !!e.problem
    sig.set(k, a)
  }

  return { order, nodes: t.nodes || [], media, signaling: [...sig.values()] }
}

// layoutTopo 计算某一模式下的画布尺寸与 ECharts graph 数据（nodes/links）。
export function layoutTopo(derived, mode, availWidth) {
  if (mode !== 'signaling' && mode !== 'media') throw new Error(`未知拓扑模式: ${mode}`)
  const order = derived.order || []
  const n = Math.max(order.length, 1)
  const idx = {}
  order.forEach((id, i) => { idx[id] = i })

  // 画布宽度取容器宽度：节点均分；过密时保底 GAP_MIN 间距（画布可拖拽平移）。
  const avail = availWidth > 0 ? availWidth : DEFAULT_WIDTH
  const gapX = n > 1 ? Math.min(GAP_MAX, Math.max(GAP_MIN, (avail - PAD_X * 2) / (n - 1))) : 0
  const width = Math.max(avail, PAD_X * 2 + gapX * (n - 1))
  // 节点多（完整链路 7–8 个组件）时收窄节点框：ECharts 会把整图（含标签）
  // 缩放到画布内，节点窄一点才能给相邻节点之间留出连线与标签的位置。
  const nodeW = n >= NARROW_FROM ? NODE_W_NARROW : NODE_W

  // 节点坐标：横向按拓扑顺序，纵向奇偶交错（一高一低）。
  const pos = {}
  const nodes = derived.nodes.map((nd) => {
    const i = idx[nd.id] ?? 0
    const x = PAD_X + i * gapX
    const y = i % 2 === 0 ? ROW_TOP : ROW_BOTTOM
    pos[nd.id] = { x, y }
    return {
      id: nd.id,
      x,
      y,
      symbol: 'roundRect',
      symbolSize: [nodeW, NODE_H],
      itemStyle: nd.problem
        ? { color: '#fdecea', borderColor: '#d92d20', borderWidth: 2.5, shadowBlur: 6, shadowColor: 'rgba(217,45,32,0.4)' }
        : { color: '#ffffff', borderColor: '#5b7bb4', borderWidth: 1.5 },
      label: {
        show: true,
        formatter: () => `{n|${nd.id}}\n{i|${(nd.ips || [])[0] || nd.role || ''}}`,
        rich: {
          n: { fontSize: 13, fontWeight: 600, color: nd.problem ? '#b42318' : '#1f2937', lineHeight: 18, align: 'center' },
          i: { fontSize: 10, color: '#64748b', lineHeight: 13, align: 'center' },
        },
      },
      // 节点信息挂到 data 上，tooltip formatter 里取。
      compInfo: { id: nd.id, role: nd.role, ips: (nd.ips || []).join(','), problem: nd.problem, findings: nd.findings },
    }
  })

  // 弧线长度用两端点实际距离（含竖向错位），保证弧顶高度一致。
  const span = (a, b) => Math.max(Math.hypot(pos[b].x - pos[a].x, pos[b].y - pos[a].y), GAP_MIN)
  const links = mode === 'signaling' ? signalingLinks(derived.signaling, pos, span)
    : mediaLinks(derived.media, pos, span)
  return { width, height: CHART_H_SINGLE, nodes, links }
}

// 媒体线：组件对 → 该对上的媒体线（同对多条 = A/B 腿或双方向，逐档抬升弧顶）。
function mediaLinks(list, pos, span) {
  const pairMedia = new Map()
  for (const m of list) {
    if (!pos[m.from] || !pos[m.to]) continue
    const k = m.from < m.to ? m.from + '|' + m.to : m.to + '|' + m.from
    if (!pairMedia.has(k)) pairMedia.set(k, [])
    pairMedia.get(k).push(m)
  }
  const links = []
  for (const [, group] of pairMedia) {
    // 同对内先按方向分组，再按源端口排序——同方向共用弧档，档位错开。
    group.sort((a, b) => (a.from === b.from ? a.s.SrcPort - b.s.SrcPort : pos[a.from].x - pos[b.from].x))
    let rise = 0
    let lastFrom = null
    for (const m of group) {
      if (m.from !== lastFrom) { rise = 0; lastFrom = m.from }
      else rise = rise === 0 ? MEDIA_TIER_2 : rise + MEDIA_TIER_STEP // 同方向第二条起错开一档
      const sign = pos[m.from].x <= pos[m.to].x ? 1 : -1 // 统一向画布上方拱
      links.push({
        source: m.from, target: m.to,
        lineStyle: {
          color: m.problem ? '#d92d20' : '#12b76a', width: m.problem ? 2.5 : 1.8,
          type: 'solid', curveness: sign * (2 * (MEDIA_BEND + rise)) / span(m.from, m.to),
        },
        edgeSymbol: ['none', 'arrow'], edgeSymbolSize: 7,
        label: {
          show: true, fontSize: 10,
          color: m.problem ? '#b42318' : '#12805c',
          formatter: `${m.problem ? '⚠ ' : ''}${m.s.SrcPort}→${m.s.DstPort} · ${m.s.Packets || 0}包` +
            (m.s.Lost ? ` · 丢${m.s.Lost}` : ''),
        },
        mediaInfo: {
          from: m.from, to: m.to, src: `${m.s.SrcIP}:${m.s.SrcPort}`,
          dst: `${m.s.DstIP}:${m.s.DstPort}`, packets: m.s.Packets, lost: m.s.Lost,
          jitter: m.s.MaxJitterMs, problem: m.problem,
        },
      })
    }
  }
  return links
}

// 信令线：同组件对在 deriveTopo 已合并为一条，统一向画布下方拱；仅异常段显示标签。
function signalingLinks(list, pos, span) {
  const links = []
  for (const a of list) {
    if (!pos[a.from] || !pos[a.to]) continue
    links.push({
      source: a.from, target: a.to,
      lineStyle: { color: a.problem ? '#d92d20' : '#98a2b3', width: 1.5, type: 'solid', curveness: -(2 * SIG_BEND) / span(a.from, a.to) },
      label: { show: a.problem, fontSize: 11, color: '#b42318', formatter: `⚠ 信令 ${a.count} 条` },
      sigInfo: { from: a.from, to: a.to, count: a.count, methods: a.methods.join(' / '), problem: a.problem },
    })
  }
  return links
}
