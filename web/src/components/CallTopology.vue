<script setup>
// CallTopology：一次通话（B2BUA 组）的组件拓扑图。
// 展示形式（参考媒体路径图）：组件为圆角框（名称+IP），RTP 为带方向的
// 箭头线并标注端点端口（媒体按端点对各一条线，A/B 腿天然分开），
// 信令按组件对合并为一条弧线（方法与条数）。异常组件/媒体段标红加 ⚠。
// 线条分离用「弧顶高度」而非 curveness 直觉值：rise 固定像素（30/55/80），
// 同一对组件的多条媒体线各占一档，远距离连线不会拱到画布外。
// 数据：GET /api/calls/{id} 的 topology（nodes/signaling/media/order）+ streams。
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import * as echarts from 'echarts'

const props = defineProps({
  topo: { type: Object, required: true },
  streams: { type: Array, default: () => [] },
})
const el = ref(null)
let chart = null

// ip → 组件节点 ID（未登记 IP 的节点 ID 即 IP 本身，ips 含它自己）。
function ipNodeMap(topo) {
  const m = {}
  for (const n of topo.nodes || []) for (const ip of n.ips || []) m[ip] = n.id
  return m
}

function render() {
  if (!chart || !props.topo) return
  const t = props.topo
  const idx = {}
  t.order.forEach((id, i) => { idx[id] = i })
  const ipToNode = ipNodeMap(t)
  const width = Math.max(t.order.length, 1) * 170 + 80
  const NY = 170 // 节点行 y

  const nodes = (t.nodes || []).map((n) => ({
    id: n.id,
    x: 60 + (idx[n.id] ?? 0) * 170,
    y: NY,
    symbol: 'roundRect',
    symbolSize: [124, 50],
    itemStyle: n.problem
      ? { color: '#fdecea', borderColor: '#d92d20', borderWidth: 2.5, shadowBlur: 6, shadowColor: 'rgba(217,45,32,0.4)' }
      : { color: '#ffffff', borderColor: '#5b7bb4', borderWidth: 1.5 },
    label: {
      show: true,
      formatter: () => `{n|${n.id}}\n{i|${(n.ips || [])[0] || n.role || ''}}`,
      rich: {
        n: { fontSize: 13, fontWeight: 600, color: n.problem ? '#b42318' : '#1f2937', lineHeight: 18, align: 'center' },
        i: { fontSize: 10, color: '#64748b', lineHeight: 13, align: 'center' },
      },
    },
    // 节点信息挂到 data 上，tooltip formatter 里取。
    compInfo: { id: n.id, role: n.role, ips: (n.ips || []).join(','), problem: n.problem, findings: n.findings },
  }))

  const pos = {}
  for (const n of nodes) pos[n.id] = n.x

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
    if (from === to) continue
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
    list.sort((a, b) => (a.from === b.from ? a.s.SrcPort - b.s.SrcPort : (pos[a.from] - pos[b.from])))
    let rise = 0
    let lastFrom = null
    for (const m of list) {
      if (m.from !== lastFrom) { rise = 0; lastFrom = m.from }
      else rise = rise === 0 ? 32 : rise + 26 // 同方向第二条起错开一档
      const dist = Math.abs(pos[m.to] - pos[m.from]) || 170
      const c = (2 * (26 + rise)) / dist
      const sign = pos[m.from] <= pos[m.to] ? 1 : -1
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

  // 信令线：同组件对合并为一条（双向消息数/方法聚合），统一走行下方。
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
    const dist = Math.abs(pos[to] - pos[from]) || 170
    const c = -(2 * 64) / dist // 固定弧顶 64px，方向朝下（负号）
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
        const n = p.data.compInfo
        if (!n) return ''
        return `${n.id}（${n.role}）<br/>IP：${n.ips}` +
          (n.problem ? '<br/>⚠ 异常组件' : '') +
          (n.findings ? `<br/>问题结论 ${n.findings} 条` : '')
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
  chart.resize({ width, height: 340 })
}

onMounted(() => {
  chart = echarts.init(el.value)
  render()
})
watch(() => props.topo, render, { deep: false })
watch(() => props.streams, render, { deep: false })
onBeforeUnmount(() => chart && chart.dispose())
</script>

<template>
  <div>
    <div ref="el" style="width: 100%; height: 340px"></div>
    <p class="meta" style="margin: 4px 0 0">
      <span style="color: #12b76a">─▶ RTP 媒体（端口→端口）</span>
      <span style="margin-left: 16px; color: #98a2b3">── 信令</span>
      <span style="margin-left: 16px; color: #d92d20">⚠ 红 = 异常组件/媒体段</span>
      <span style="margin-left: 16px; color: var(--text-3)">悬停查看详情，可拖拽缩放</span>
    </p>
  </div>
</template>
