<script setup>
// CallTopology：一次通话（B2BUA 组）的组件拓扑图。
// 展示形式（参考媒体路径图）：组件为圆角框（名称+IP），RTP 为带方向的
// 箭头线并标注端点端口（媒体按端点对各一条线，A/B 腿天然分开），
// 信令按组件对合并为一条弧线（方法与条数）。异常组件/媒体段标红加 ⚠。
//
// 布局：组件按拓扑顺序横排，但**上下交错**（奇数位下沉一行）——完整链路上
// 相邻节点一高一低，直连段的斜率把平行边/标签自然拉开，不会挤在一条水平
// 线上；媒体弧向一侧抬（分档错开），信令弧向另一侧压，两类连线各占一半
// 垂直空间。弧顶高度用固定像素换算 curveness，远距离连线不会拱出画布。
// 数据：GET /api/calls/{id} 的 topology（nodes/signaling/media/order）+ streams。
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import * as echarts from 'echarts'

const props = defineProps({
  topo: { type: Object, required: true },
  streams: { type: Array, default: () => [] },
})
const el = ref(null)
let chart = null

// 两行交错布局参数：上行为偶数位、下行为奇数位；行高差 = 150px。
const ROW_TOP = 104
const ROW_BOTTOM = 254
const PAD_X = 70 // 首尾节点到画布边缘
const GAP_MIN = 132 // 节点中心最小水平间距：再挤就横向溢出
const GAP_MAX = 200
const NODE_W = 124
const NODE_W_NARROW = 104 // 链路较长（节点多）时收窄节点，给连线/标签留间距
const NODE_H = 50
const CHART_H = 430

// ip → 组件节点 ID（未登记 IP 的节点 ID 即 IP 本身，ips 含它自己）。
function ipNodeMap(topo) {
  const m = {}
  for (const n of topo.nodes || []) for (const ip of n.ips || []) m[ip] = n.id
  return m
}

function render() {
  if (!chart || !props.topo) return
  const t = props.topo
  const order = t.order || []
  const n = Math.max(order.length, 1)
  const idx = {}
  order.forEach((id, i) => { idx[id] = i })
  const ipToNode = ipNodeMap(t)

  // 画布宽度取容器宽度：节点均分；过密时保底 GAP_MIN 间距（画布可拖拽平移）。
  const avail = (el.value && el.value.clientWidth) || 1080
  const gapX = n > 1
    ? Math.min(GAP_MAX, Math.max(GAP_MIN, (avail - PAD_X * 2) / (n - 1)))
    : 0
  const width = Math.max(avail, PAD_X * 2 + gapX * (n - 1))
  // 节点多（完整链路 7–8 个组件）时收窄节点框：ECharts 会把整图（含标签）
  // 缩放到画布内，节点窄一点才能让相邻节点之间留出连线与标签的位置。
  const nodeW = n >= 7 ? NODE_W_NARROW : NODE_W

  // 节点坐标：横向按拓扑顺序，纵向奇偶交错（一高一低）。
  const pos = {} // id → {x, y}
  const nodes = (t.nodes || []).map((nd) => {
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

  // 组件对之间的弧线长度用两端点实际距离（含竖向错位），保证弧顶高度一致。
  const span = (a, b) => {
    const pa = pos[a] || { x: 0, y: 0 }
    const pb = pos[b] || { x: 0, y: 0 }
    return Math.max(Math.hypot(pb.x - pa.x, pb.y - pa.y), GAP_MIN)
  }

  // 媒体线：按方向性端点对各一条（去重多采集点对同一流的重复观测，取包数最多者）。
  const best = new Map() // "srcIP:port>dstIP:port" → stream
  for (const s of props.streams || []) {
    if (!s || !s.SrcIP || !s.DstIP) continue
    const k = `${s.SrcIP}:${s.SrcPort}>${s.DstIP}:${s.DstPort}`
    const cur = best.get(k)
    if (!cur || (s.Packets || 0) > (cur.Packets || 0)) best.set(k, s)
  }
  // 组件对 → 该对上的媒体线列表（同对多条 = A/B 腿或双方向，逐档抬升弧顶）。
  const pairMedia = new Map()
  for (const s of best.values()) {
    const from = ipToNode[s.SrcIP] || s.SrcIP
    const to = ipToNode[s.DstIP] || s.DstIP
    if (from === to || !pos[from] || !pos[to]) continue
    const k = from < to ? from + '|' + to : to + '|' + from
    if (!pairMedia.has(k)) pairMedia.set(k, [])
    pairMedia.get(k).push({ from, to, s })
  }
  // 同对媒体线的异常状态（topo.media 按方向聚合，带 Problem）。
  const problemDir = new Set()
  for (const e of t.media || []) if (e.problem) problemDir.add(e.from + '>' + e.to)

  const mediaLinks = []
  for (const [, list] of pairMedia) {
    // 同对内先按方向分组，再按源端口排序——同方向共用弧档，档位错开。
    list.sort((a, b) => (a.from === b.from ? a.s.SrcPort - b.s.SrcPort
      : ((pos[a.from]?.x ?? 0) - (pos[b.from]?.x ?? 0))))
    let rise = 0
    let lastFrom = null
    for (const m of list) {
      if (m.from !== lastFrom) { rise = 0; lastFrom = m.from }
      else rise = rise === 0 ? 30 : rise + 26 // 同方向第二条起错开一档
      const dist = span(m.from, m.to)
      const c = (2 * (24 + rise)) / dist // 抬到弧顶 24/54/80px，不与节点重叠
      const sign = (pos[m.from]?.x ?? 0) <= (pos[m.to]?.x ?? 0) ? 1 : -1 // 统一向画布上方拱
      const problem = problemDir.has(m.from + '>' + m.to)
      mediaLinks.push({
        source: m.from, target: m.to,
        lineStyle: {
          color: problem ? '#d92d20' : '#12b76a', width: problem ? 2.5 : 1.8,
          type: 'solid', curveness: sign * c,
        },
        edgeSymbol: ['none', 'arrow'], edgeSymbolSize: 7,
        label: {
          show: true, fontSize: 10,
          color: problem ? '#b42318' : '#12805c',
          formatter: `${problem ? '⚠ ' : ''}${m.s.SrcPort}→${m.s.DstPort} · ${m.s.Packets || 0}包` +
            (m.s.Lost ? ` · 丢${m.s.Lost}` : ''),
        },
        mediaInfo: {
          from: m.from, to: m.to, src: `${m.s.SrcIP}:${m.s.SrcPort}`,
          dst: `${m.s.DstIP}:${m.s.DstPort}`, packets: m.s.Packets, lost: m.s.Lost,
          jitter: m.s.MaxJitterMs, problem,
        },
      })
    }
  }

  // 信令线：同组件对合并为一条（双向消息数/方法聚合），统一向画布下方拱。
  const sig = new Map()
  for (const e of t.signaling || []) {
    const k = e.from < e.to ? e.from + '|' + e.to : e.to + '|' + e.from
    const a = sig.get(k) || { count: 0, methods: new Set(), problem: false }
    a.count += e.count || 0
    for (const m of e.methods || []) a.methods.add(m)
    a.problem = a.problem || !!e.problem
    sig.set(k, a)
  }
  const sigLinks = []
  for (const [k, a] of sig) {
    const [from, to] = k.split('|')
    if (!pos[from] || !pos[to]) continue
    const dist = span(from, to)
    const c = -(2 * 76) / dist // 弧顶固定 76px，朝下（负号），与媒体分居两侧
    sigLinks.push({
      source: from, target: to,
      lineStyle: { color: a.problem ? '#d92d20' : '#98a2b3', width: 1.5, type: 'solid', curveness: c },
      label: {
        show: a.problem, fontSize: 11, color: '#b42318',
        formatter: `⚠ 信令 ${a.count} 条`,
      },
      sigInfo: { from, to, count: a.count, methods: [...a.methods].join(' / '), problem: a.problem },
    })
  }

  chart.setOption({
    animation: false,
    tooltip: {
      trigger: 'item', confine: true,
      formatter: (p) => {
        if (p.dataType === 'edge') {
          const d = p.data
          if (d.mediaInfo) {
            const m = d.mediaInfo
            return `媒体 ${m.from} → ${m.to}<br/>${m.src} → ${m.dst}<br/>` +
              `RTP ${m.packets || 0} 包 · 丢 ${m.lost || 0} · 最大抖动 ${m.jitter ?? 0}ms` +
              (m.problem ? '<br/>⚠ 异常媒体段' : '')
          }
          if (d.sigInfo) {
            const s = d.sigInfo
            return `信令 ${s.from} ↔ ${s.to}<br/>消息 ${s.count} 条 · ${s.methods}` +
              (s.problem ? '<br/>⚠ 异常信令段' : '')
          }
          return ''
        }
        const nd = p.data.compInfo
        if (!nd) return ''
        return `${nd.id}（${nd.role}）<br/>IP：${nd.ips}` +
          (nd.problem ? '<br/>⚠ 异常组件' : '') +
          (nd.findings ? `<br/>问题结论 ${nd.findings} 条` : '')
      },
    },
    series: [{
      type: 'graph', layout: 'none',
      data: nodes,
      links: [...mediaLinks, ...sigLinks],
      roam: true,
      emphasis: { focus: 'adjacency' },
    }],
  }, true)
  // graph layout:'none' 需要显式画布尺寸支撑坐标。
  chart.resize({ width, height: CHART_H })
}

function onResize() {
  if (chart) render()
}

onMounted(() => {
  chart = echarts.init(el.value)
  render()
  window.addEventListener('resize', onResize)
})
watch(() => props.topo, render, { deep: false })
watch(() => props.streams, render, { deep: false })
onBeforeUnmount(() => {
  window.removeEventListener('resize', onResize)
  if (chart) chart.dispose()
})
</script>

<template>
  <div>
    <div ref="el" style="width: 100%" :style="{ height: CHART_H + 'px' }"></div>
    <p class="meta" style="margin: 4px 0 0">
      <span style="color: #12b76a">─▶ RTP 媒体（端口→端口，向上一侧）</span>
      <span style="margin-left: 16px; color: #98a2b3">── 信令（向下一侧）</span>
      <span style="margin-left: 16px; color: #d92d20">⚠ 红 = 异常组件/媒体段</span>
      <span style="margin-left: 16px; color: var(--text-3)">悬停查看详情，可拖拽缩放</span>
    </p>
  </div>
</template>
