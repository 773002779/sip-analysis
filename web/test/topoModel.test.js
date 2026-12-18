import { test } from 'node:test'
import assert from 'node:assert/strict'
import { CHART_H_SINGLE, deriveTopo, layoutTopo } from '../src/topoModel.js'

// 实验室 A→kamailio→FreeSWITCH→natsim→B 链路：字段名与详情 API 的
// topology / streams 一致（Go 侧 json tag）。
function labTopo() {
  return {
    nodes: [
      { id: 'ua-a', role: 'endpoint', ips: ['172.20.0.101'], problem: false, findings: 0 },
      { id: 'kamailio', role: 'sip-proxy', ips: ['172.20.0.10'], problem: false, findings: 0 },
      { id: 'freeswitch', role: 'b2bua', ips: ['172.20.0.20'], problem: true, findings: 2 },
      { id: 'natsim', role: 'nat', ips: ['172.20.0.50'], problem: false, findings: 0 },
      { id: 'ua-b', role: 'endpoint', ips: ['172.21.0.3'], problem: false, findings: 0 },
    ],
    signaling: [
      { from: 'ua-a', to: 'kamailio', count: 6, methods: ['INVITE', 'ACK', 'BYE'], problem: false },
      { from: 'kamailio', to: 'ua-a', count: 5, methods: ['100', '200', 'BYE'], problem: false },
      { from: 'kamailio', to: 'freeswitch', count: 6, methods: ['INVITE', 'ACK', 'BYE'], problem: true },
      { from: 'freeswitch', to: 'natsim', count: 4, methods: ['INVITE', 'BYE'], problem: false },
      { from: 'natsim', to: 'ua-b', count: 4, methods: ['INVITE', 'BYE'], problem: false },
    ],
    media: [
      { from: 'ua-a', to: 'freeswitch', packets: 300, lost: 0, problem: false },
      { from: 'freeswitch', to: 'natsim', packets: 290, lost: 3, problem: false },
      { from: 'natsim', to: 'ua-b', packets: 0, lost: 0, problem: true },
    ],
    order: ['ua-a', 'kamailio', 'freeswitch', 'natsim', 'ua-b'],
  }
}

function labStreams() {
  return [
    { SrcIP: '172.20.0.101', SrcPort: 4000, DstIP: '172.20.0.20', DstPort: 20000, Packets: 150, Lost: 0, MaxJitterMs: 3 },
    // 同一条流的另一采集点观测（包数更少）：应被去重。
    { SrcIP: '172.20.0.101', SrcPort: 4000, DstIP: '172.20.0.20', DstPort: 20000, Packets: 140, Lost: 0, MaxJitterMs: 9 },
    { SrcIP: '172.20.0.20', SrcPort: 20000, DstIP: '172.20.0.101', DstPort: 4000, Packets: 150, Lost: 0, MaxJitterMs: 2 },
    { SrcIP: '172.20.0.50', SrcPort: 30000, DstIP: '172.21.0.3', DstPort: 5000, Packets: 10, Lost: 1, MaxJitterMs: 40 },
    // 同一组件内部的自环流：不画线。
    { SrcIP: '172.20.0.20', SrcPort: 20001, DstIP: '172.20.0.20', DstPort: 20002, Packets: 5, Lost: 0 },
  ]
}

// 8 节点宽链路：连线全部落在同一行节点之间（弦水平），便于精确断言弧顶。
function wideTopo() {
  const ids = ['n0', 'n1', 'n2', 'n3', 'n4', 'n5', 'n6', 'n7']
  const nodes = ids.map((id, i) => ({ id, role: 'endpoint', ips: [`10.0.0.${i}`], problem: false, findings: 0 }))
  return {
    nodes,
    order: ids,
    signaling: [
      { from: 'n0', to: 'n2', count: 3, methods: ['INVITE'], problem: false },
      { from: 'n2', to: 'n4', count: 2, methods: ['BYE'], problem: true },
      { from: 'n1', to: 'n3', count: 3, methods: ['INVITE'], problem: false },
      { from: 'n3', to: 'n5', count: 2, methods: ['BYE'], problem: false },
      { from: 'n5', to: 'n7', count: 1, methods: ['ACK'], problem: false },
    ],
    media: [],
  }
}
function wideStreams() {
  const s = (port) => ({ SrcIP: '10.0.0.0', SrcPort: port, DstIP: '10.0.0.2', DstPort: 5000, Packets: 100 + port, Lost: 0 })
  return [
    s(1000), s(1002), s(1001),
    { SrcIP: '10.0.0.1', SrcPort: 2000, DstIP: '10.0.0.3', DstPort: 5001, Packets: 50, Lost: 0 },
  ]
}

test('deriveTopo：同组件对的双向信令合并为一条', () => {
  const d = deriveTopo(labTopo(), labStreams())
  assert.equal(d.order.length, 5)
  assert.equal(d.signaling.length, 4, '5 条有向边合并为 4 个组件对')
  const pair = d.signaling.find((s) => s.from === 'kamailio' && s.to === 'ua-a')
  assert.ok(pair, '键取字典序：kamailio|ua-a')
  assert.equal(pair.count, 11)
  assert.deepEqual([...pair.methods].sort(), ['100', '200', 'ACK', 'BYE', 'INVITE'])
  assert.equal(pair.problem, false)
  assert.equal(d.signaling.find((s) => s.from === 'freeswitch' && s.to === 'kamailio').problem, true)

  // 同一对里只要有一个方向异常，合并后即异常（与两条边的先后顺序无关）。
  const t = labTopo()
  t.signaling = [
    { from: 'ua-a', to: 'kamailio', count: 3, methods: ['INVITE'], problem: false },
    { from: 'kamailio', to: 'ua-a', count: 3, methods: ['408'], problem: true },
    { from: 'freeswitch', to: 'natsim', count: 2, methods: ['INVITE'], problem: true },
    { from: 'natsim', to: 'freeswitch', count: 2, methods: ['200'], problem: false },
  ]
  const merged = deriveTopo(t, []).signaling
  assert.equal(merged.length, 2)
  for (const s of merged) assert.equal(s.problem, true, `${s.from}→${s.to}`)
})

test('deriveTopo：媒体线按端点对去重并取包数最多者，异常方向标红', () => {
  const d = deriveTopo(labTopo(), labStreams())
  const fwd = d.media.filter((m) => m.from === 'ua-a' && m.to === 'freeswitch')
  assert.equal(fwd.length, 1)
  assert.equal(fwd[0].s.Packets, 150)
  assert.equal(fwd[0].s.MaxJitterMs, 3, '保留包数最多那条的统计')
  assert.equal(d.media.filter((m) => m.from === 'freeswitch' && m.to === 'freeswitch').length, 0, '自环不画')
  const lost = d.media.find((m) => m.from === 'natsim')
  assert.equal(lost.problem, true)
  assert.equal(lost.s.Lost, 1)
  assert.equal(d.media.find((m) => m.from === 'freeswitch' && m.to === 'ua-a').problem, false)
})

test('signaling 模式只画信令弧：朝下、仅异常段带标签', () => {
  const model = layoutTopo(deriveTopo(labTopo(), labStreams()), 'signaling', 1080)
  assert.equal(model.height, CHART_H_SINGLE)
  assert.equal(model.links.length, 4)
  for (const l of model.links) {
    assert.ok(l.sigInfo, '只含信令连线')
    assert.equal(l.mediaInfo, undefined)
    assert.ok(l.lineStyle.curveness < 0, '信令弧向下方拱')
    assert.equal(l.lineStyle.color, l.sigInfo.problem ? '#d92d20' : '#98a2b3')
    assert.equal(l.label.show, l.sigInfo.problem, '仅异常段显示标签')
  }
  const bad = model.links.find((l) => l.sigInfo.problem)
  assert.equal(bad.label.formatter, '⚠ 信令 6 条')
})

test('media 模式只画媒体线：朝上、标注端口/包数/丢包', () => {
  const model = layoutTopo(deriveTopo(labTopo(), labStreams()), 'media', 1080)
  assert.equal(model.height, CHART_H_SINGLE)
  assert.equal(model.links.length, 3)
  const byId = Object.fromEntries(model.nodes.map((n) => [n.id, n]))
  for (const l of model.links) {
    assert.ok(l.mediaInfo, '只含媒体连线')
    assert.equal(l.sigInfo, undefined)
    // 统一向画布上方拱：从左到右的线 curveness 为正，反向为负。
    const expected = byId[l.source].x <= byId[l.target].x ? 1 : -1
    assert.equal(Math.sign(l.lineStyle.curveness), expected, `${l.source}→${l.target}`)
  }
  assert.deepEqual(model.links.map((l) => l.label.formatter).sort(), [
    '20000→4000 · 150包',
    '4000→20000 · 150包',
    '⚠ 30000→5000 · 10包 · 丢1',
  ])
  const lost = model.links.find((l) => l.mediaInfo.problem)
  assert.equal(lost.lineStyle.color, '#d92d20')
})

test('两种模式共用节点布局：横纵坐标完全一致', () => {
  const d = deriveTopo(labTopo(), labStreams())
  const sig = layoutTopo(d, 'signaling', 1080)
  const med = layoutTopo(d, 'media', 1080)
  assert.deepEqual(sig.nodes.map((n) => [n.id, n.x, n.y]), med.nodes.map((n) => [n.id, n.x, n.y]))
  assert.equal(sig.width, med.width)
  assert.deepEqual(sig.nodes.map((n) => n.y), [96, 204, 96, 204, 96], '奇偶交错')
  const gap = sig.nodes[2].x - sig.nodes[1].x
  assert.ok(gap >= 132 && gap <= 200, `节点间距 ${gap}`)
  assert.equal(sig.nodes.find((n) => n.id === 'freeswitch').itemStyle.borderColor, '#d92d20', '问题组件红框')
})

test('弧顶不出画布、不压节点', () => {
  // 弧顶偏移 = |curveness| × 弦长 / 4（见 topoModel.js 注释）；这里连线两端都在同一行，弦水平。
  const d = deriveTopo(wideTopo(), wideStreams())
  const peakOf = (model, l) => {
    const byId = Object.fromEntries(model.nodes.map((n) => [n.id, n]))
    const a = byId[l.source]
    const b = byId[l.target]
    assert.equal(a.y, b.y, '夹具连线两端应在同一行')
    const off = Math.abs(l.lineStyle.curveness) * Math.hypot(b.x - a.x, 0) / 4
    return Math.round(l.sigInfo ? a.y + off : a.y - off) // 取整消除浮点误差
  }
  const sig = layoutTopo(d, 'signaling', 1080)
  const sigPeaks = sig.links.map((l) => peakOf(sig, l)).sort((x, y) => x - y)
  // 顶行同对弧顶 96+38=134（底行节点上沿 179），底行同对弧顶 204+38=242（画布 300）。
  assert.deepEqual(sigPeaks, [134, 134, 242, 242, 242])
  const med = layoutTopo(d, 'media', 1080)
  const medPeaks = med.links.map((l) => peakOf(med, l)).sort((x, y) => x - y)
  // 同方向三条线分档：96−40、96−27、96−12；底行一条 204−12。
  assert.deepEqual(medPeaks, [56, 69, 84, 192])
})

test('容器过窄时保底间距，画布加宽可拖拽', () => {
  const d = deriveTopo(labTopo(), labStreams())
  const narrow = layoutTopo(d, 'media', 400)
  assert.equal(narrow.width, 70 * 2 + 132 * 4)
  assert.equal(narrow.nodes[1].x - narrow.nodes[0].x, 132)
  const wide = layoutTopo(d, 'media', 2000)
  assert.equal(wide.width, 2000)
  assert.equal(wide.nodes[1].x - wide.nodes[0].x, 200, '间距封顶 200')
})

test('节点数达到 7 时收窄节点框，6 个及以下不收窄', () => {
  const nodeWidthOf = (n) => {
    const t = wideTopo()
    t.order = t.order.slice(0, n)
    t.nodes = t.nodes.slice(0, n)
    return layoutTopo(deriveTopo(t, []), 'media', 1080).nodes[0].symbolSize[0]
  }
  assert.equal(nodeWidthOf(5), 124)
  assert.equal(nodeWidthOf(6), 124)
  assert.equal(nodeWidthOf(7), 104)
  assert.equal(nodeWidthOf(8), 104)
})

test('未知模式抛错；空数据得到空图', () => {
  const d = deriveTopo(labTopo(), labStreams())
  assert.throws(() => layoutTopo(d, 'audio', 1080), /未知拓扑模式/)
  const empty = layoutTopo(deriveTopo(null, null), 'media', 800)
  assert.deepEqual(empty.nodes, [])
  assert.deepEqual(empty.links, [])
  assert.equal(empty.width, 800)
  assert.equal(empty.height, CHART_H_SINGLE)
})
