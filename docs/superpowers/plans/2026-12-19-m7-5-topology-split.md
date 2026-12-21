# M7.5 拓扑分图 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把通话详情页的一张组件拓扑图拆成「信令拓扑」「媒体路径」两张可折叠卡片，各画一类连线，方便分别查看。

**Architecture:** 把连线合并/去重与布局计算从 `CallTopology.vue` 抽成纯函数模块 `web/src/topoModel.js`（`deriveTopo` + `layoutTopo`，不依赖 Vue/ECharts），用 Node 内置测试覆盖；`CallTopology.vue` 增加 `mode` 属性（`signaling` | `media`），只负责把模型喂给 ECharts；`CallDetail.vue` 放两张上下排列、共用节点布局的卡片。后端不改（详情 API 的 `topology`/`streams` 字段不变）。

**Tech Stack:** Vue 3 `<script setup>`、ECharts 6、Vite 5、Node 24 内置 `node:test`/`node:assert`（不新增 npm 依赖）。

## Global Constraints

- 不引入新 npm 依赖、不引入 UI 框架；单元测试只用 Node 内置 `node:test`。
- `web/dist` 必须与源码同步并入库：CI 在 `npm ci && npm run build` 后检查 `git status --porcelain -- web/dist` 为空；每次改动 `web/src` 都要重建并一起提交。
- Web 源码/产物一律 LF（`.gitattributes`：`web/src/**`、`web/test/**`、`web/dist/**` 等 `text eol=lf`）。
- 公开页保持匿名访问；本阶段不新增后端 API。
- 现有问题高亮、tooltip 文案、缩放拖拽（`roam`）行为与拆分前保持一致。
- 文案用中文；提交信息用中文（`feat(web): …`）。
- 只改本计划列出的文件；不要提交 `.smoke/`、`.zcode/`、`.superpowers/`。

## File Structure

| 文件 | 职责 |
|---|---|
| `web/src/topoModel.js`（新建） | 纯数据模型：`deriveTopo`（合并信令对、去重媒体线）与 `layoutTopo`（按模式算节点坐标与 ECharts links） |
| `web/test/topoModel.test.js`（新建） | `node:test` 用例：合并/去重语义、模式过滤、共用布局、弧顶不出画布、窄容器、收窄节点、空数据 |
| `web/src/components/CallTopology.vue`（修改） | `mode` 属性；图例随模式变化；画布高 300px；ECharts 胶水 |
| `web/src/views/CallDetail.vue`（修改） | 「信令拓扑」「媒体路径」两张可折叠卡片与各自空态 |
| `web/package.json`（修改） | 加 `test` 脚本 |
| `.github/workflows/ci.yml`（修改） | web 作业加 `npm test` |
| `.gitattributes`（修改） | `web/test/**` 强制 LF |
| `web/dist/**`（重建） | 构建产物 |
| `README.md`、`docs/06-siptrace-topology-rootcause-ai.md`（修改） | 文档 |

数据形状（`GET /api/calls/{id}`，Go json tag）：
`topology = { nodes: [{id, name, role, ips, hops, firstTs, problem, findings}], signaling: [{from, to, count, methods, firstTs, lastTs, problem}], media: [{from, to, packets, lost, reordered, maxJitterMs, firstTs, lastTs, problem}], order: string[] }`；
`streams = [{Hop, SrcIP, SrcPort, DstIP, DstPort, SSRC, Packets, Lost, Reordered, MaxJitterMs, AvgJitterMs, FirstTs, LastTs}]`。
后端保证 `order` 与 `nodes` 一一对应且同序。

---

### Task 1: 拓扑纯数据模型与 `CallTopology` 的 `mode` 属性

**Files:**
- Create: `web/src/topoModel.js`
- Create: `web/test/topoModel.test.js`
- Modify: `web/src/components/CallTopology.vue`（整文件替换为 Step 5 的内容）
- Modify: `web/package.json`
- Modify: `.github/workflows/ci.yml`
- Modify: `.gitattributes`
- Modify: `web/dist/**`（重建）

**Interfaces:**
- Produces:
  - `CHART_H_SINGLE = 300`（导出常量，两种模式的画布高度）
  - `deriveTopo(topo: object|undefined|null, streams: array|undefined|null) → { order: string[], nodes: object[], media: Array<{from, to, s, problem}>, signaling: Array<{from, to, count, methods: string[], problem}> }`
  - `layoutTopo(derived, mode: 'signaling'|'media', availWidth: number) → { width, height, nodes, links }`（`nodes`/`links` 是 ECharts `graph` 系列可直接使用的数据；模式非法抛 `Error('未知拓扑模式: …')`）
  - `CallTopology` 组件 props：`topo`（必填）、`streams`（默认 `[]`）、`mode`（默认 `'media'`，只允许 `'signaling'`/`'media'`）

- [ ] **Step 1: 写失败测试**

新建 `web/test/topoModel.test.js`：

```js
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

test('节点数达到 7 时收窄节点框', () => {
  assert.equal(layoutTopo(deriveTopo(labTopo(), []), 'media', 1080).nodes[0].symbolSize[0], 124)
  assert.equal(layoutTopo(deriveTopo(wideTopo(), []), 'media', 1080).nodes[0].symbolSize[0], 104)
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
```

- [ ] **Step 2: 跑测试确认失败**

Run: `cd web && node --test`（此时 `package.json` 还没有 `test` 脚本）
Expected: FAIL，报错含 `Cannot find module`…`topoModel.js`。

注意：必须用不带参数的 `node --test`（Node 24 会递归找 `test/` 下的 `*.test.js`）；`node --test test/` 会把目录当测试文件执行而失败。

- [ ] **Step 3: 实现 `web/src/topoModel.js`**

```js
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
```

- [ ] **Step 4: 跑测试确认通过**

Run: `cd web && node --test`
Expected: PASS，`pass 9`、`fail 0`。

- [ ] **Step 5: `CallTopology.vue` 增加 `mode` 属性**

把 `web/src/components/CallTopology.vue` 整个文件替换为：

```vue
<script setup>
// CallTopology：一次通话（B2BUA 组）的组件拓扑图，一次只画一类连线
// （mode=signaling 信令弧 / mode=media 媒体线）。数据推导与布局在
// topoModel.js（纯函数、可单测），本组件只负责把模型喂给 ECharts。
//
// 展示形式：组件为圆角框（名称+IP），两种模式共用同一套节点布局，所以
// 详情页上下排列的两张图节点位置完全对齐；异常组件/信令段/媒体段标红加 ⚠。
// 数据：GET /api/calls/{id} 的 topology（nodes/signaling/media/order）+ streams。
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import * as echarts from 'echarts'
import { CHART_H_SINGLE, deriveTopo, layoutTopo } from '../topoModel.js'

const props = defineProps({
  topo: { type: Object, required: true },
  streams: { type: Array, default: () => [] },
  // signaling：只画信令弧；media：只画媒体线。
  mode: { type: String, default: 'media', validator: (v) => v === 'signaling' || v === 'media' },
})
const el = ref(null)
let chart = null

function render() {
  if (!chart || !props.topo) return
  // 画布宽度取容器宽度；过密时由模型保底间距（画布可拖拽平移）。
  const model = layoutTopo(deriveTopo(props.topo, props.streams), props.mode,
    (el.value && el.value.clientWidth) || 0)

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
      data: model.nodes,
      links: model.links,
      roam: true,
      emphasis: { focus: 'adjacency' },
    }],
  }, true)
  // graph layout:'none' 需要显式画布尺寸支撑坐标。
  chart.resize({ width: model.width, height: model.height })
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
watch(() => props.mode, render)
onBeforeUnmount(() => {
  window.removeEventListener('resize', onResize)
  if (chart) chart.dispose()
})
</script>

<template>
  <div>
    <div ref="el" style="width: 100%" :style="{ height: CHART_H_SINGLE + 'px' }"></div>
    <p class="meta" style="margin: 4px 0 0">
      <span v-if="mode === 'signaling'" style="color: #98a2b3">── 信令弧（组件对合并，向下方拱；悬停看条数与方法）</span>
      <span v-else style="color: #12b76a">─▶ RTP 媒体（端口→端口，向上一侧）</span>
      <span v-if="mode === 'signaling'" style="margin-left: 16px; color: #d92d20">⚠ 红 = 异常信令段/组件</span>
      <span v-else style="margin-left: 16px; color: #d92d20">⚠ 红 = 异常媒体段/组件</span>
      <span style="margin-left: 16px; color: var(--text-3)">悬停查看详情，可拖拽缩放</span>
    </p>
  </div>
</template>
```

说明：tooltip 文案、节点样式、`roam`、`emphasis` 与拆分前逐字一致；删除的只有「两类连线混画」的分支与旧图例。

- [ ] **Step 6: 加 `test` 脚本、CI 步骤与 LF 规则**

`web/package.json` 的 `scripts` 改为：

```json
  "scripts": {
    "dev": "vite",
    "build": "vite build",
    "test": "node --test"
  },
```

`.github/workflows/ci.yml` 的 `web` 作业，把

```yaml
      - name: 安装依赖并构建
        working-directory: web
        run: npm ci && npm run build
```

改为

```yaml
      - name: 安装依赖、单元测试并构建
        working-directory: web
        run: npm ci && npm test && npm run build
```

`.gitattributes` 在 `web/src/** text eol=lf` 之后加一行：

```
web/test/** text eol=lf
```

- [ ] **Step 7: 单元测试 + 构建并重建 `web/dist`**

Run:
```bash
cd web
npm test
npm run build
cd ..
git status --porcelain -- web/dist
```
Expected: `npm test` 输出 `pass 9`、`fail 0`；`npm run build` 成功（已有的 chunk 体积警告可忽略）；`git status` 列出 `web/dist` 下资源文件的增删（哈希文件名变化）。

- [ ] **Step 8: 提交**

```bash
git add web/src/topoModel.js web/test/topoModel.test.js web/src/components/CallTopology.vue \
  web/package.json .github/workflows/ci.yml .gitattributes
git add -A web/dist
git commit -m "feat(web): 拓扑纯模型与 CallTopology 的 mode 属性"
```

提交后做一次确定性自检（不应产生新的差异）：

```bash
cd web && npm run build && cd .. && git status --porcelain -- web/dist
```
Expected: 无输出。

---

### Task 2: 详情页两张折叠卡片与文档

**Files:**
- Modify: `web/src/views/CallDetail.vue`
- Modify: `web/dist/**`（重建）
- Modify: `README.md`（「Web UI 与 API」一节的通话详情条目）
- Modify: `docs/06-siptrace-topology-rootcause-ai.md`（§4 的拓扑要点 + 文末新增 §11）

**Interfaces:**
- Consumes: Task 1 的 `CallTopology`（`topo`/`streams`/`mode`）与 `deriveTopo`。
- Produces: 详情页「信令拓扑」「媒体路径」两张卡片；无对外接口。

说明：本任务的页面逻辑只有两个展开状态和一个空态判断，没有可独立测试的纯逻辑（仓库没有组件测试设施，也不为此引入），验证方式是构建 + 控制方浏览器冒烟（见文末「控制方验证清单」）。

- [ ] **Step 1: 改 `CallDetail.vue`**

① 在 import 区末尾（`import RootCausePanel from '../components/RootCausePanel.vue'` 之后）加一行：

```js
import { deriveTopo } from '../topoModel.js'
```

② 把

```js
const topoOpen = ref(true) // 组件拓扑展开/收起（标题栏点击切换）
```

替换为

```js
const sigOpen = ref(true) // 「信令拓扑」展开/收起（标题栏点击切换）
const mediaOpen = ref(true) // 「媒体路径」展开/收起
```

③ 在 `onMounted(load)` 之后加：

```js
// 两张拓扑图（信令/媒体）共用同一份 topology/streams 数据；这里先推导一次，
// 只用于各自的空态判断（对应连线为空即无观测），画图由 CallTopology 自己完成。
const derived = computed(() => (data.value ? deriveTopo(data.value.topology, data.value.streams || []) : null))
const hasTopo = computed(() => !!derived.value && derived.value.nodes.length > 0)
```

④ 把模板里这一张卡片：

```vue
    <div class="card">
      <h3 class="card-toggle" :aria-expanded="topoOpen" @click="topoOpen = !topoOpen">
        <span>组件拓扑</span>
        <span class="toggle-hint">{{ topoOpen ? '收起 ▾' : '展开 ▸' }}</span>
      </h3>
      <div v-if="topoOpen">
        <CallTopology v-if="data.topology && data.topology.nodes && data.topology.nodes.length"
          :topo="data.topology" :streams="data.streams || []" />
        <p v-else class="empty">无拓扑观测</p>
      </div>
    </div>
```

替换为两张（上下排列，位置不变——仍在「根因与诊断」卡片之后、「信令时序」卡片之前）：

```vue
    <!-- 拓扑分图：信令与媒体各一张，共用节点布局，上下对齐 -->
    <div class="card">
      <h3 class="card-toggle" :aria-expanded="sigOpen" @click="sigOpen = !sigOpen">
        <span>信令拓扑</span>
        <span class="toggle-hint">{{ sigOpen ? '收起 ▾' : '展开 ▸' }}</span>
      </h3>
      <div v-if="sigOpen">
        <CallTopology v-if="hasTopo && derived.signaling.length" :topo="data.topology"
          :streams="data.streams || []" mode="signaling" />
        <p v-else class="empty">无信令拓扑观测</p>
      </div>
    </div>

    <div class="card">
      <h3 class="card-toggle" :aria-expanded="mediaOpen" @click="mediaOpen = !mediaOpen">
        <span>媒体路径</span>
        <span class="toggle-hint">{{ mediaOpen ? '收起 ▾' : '展开 ▸' }}</span>
      </h3>
      <div v-if="mediaOpen">
        <CallTopology v-if="hasTopo && derived.media.length" :topo="data.topology"
          :streams="data.streams || []" mode="media" />
        <p v-else class="empty">无媒体路径观测</p>
      </div>
    </div>
```

- [ ] **Step 2: 构建并重建 `web/dist`**

Run:
```bash
cd web && npm test && npm run build && cd ..
git status --porcelain -- web/dist
```
Expected: `npm test` `pass 9`；构建成功；`git status` 列出 `web/dist` 资源变化。

- [ ] **Step 3: 更新 README**

`README.md`「Web UI 与 API」一节，把

```markdown
- 通话详情：根因面板（规则分析/AI 结论/知识库命中/人工反馈表单）→ 组件拓扑
  （ECharts：信令实线/媒体虚线、问题标红）→ 信令阶梯（ECharts：X 组件列、
  Y 相对时间）→ 诊断结论表（含组件段/问题/来源/根因）→ 媒体腿表 → RTP 流表
  （含起止时间）→ 原始信令。
```

改为

```markdown
- 通话详情：根因面板（规则分析/AI 结论/知识库命中/人工反馈表单）→ 信令拓扑
  与媒体路径两张可折叠拓扑图（ECharts：共用节点布局，信令弧向下、媒体线
  向上，问题标红）→ 信令时序表（点击行看报文原文）→ 诊断结论表（含组件段/
  问题/来源/根因）→ 媒体腿表 → RTP 流表（含起止时间）→ 原始信令。
```

- [ ] **Step 4: 更新 `docs/06-siptrace-topology-rootcause-ai.md`**

① §4 中这一条要点：

```markdown
- **组件拓扑**（`CallTopology.vue`）：组件为圆角框（名称+IP），RTP 按端点对
  画带方向的箭头并标注端口（`端口→端口 · 包数`，A/B 腿天然分开），信令按
  组件对合并为一条弧线（不重复）；问题组件红框加 ⚠、异常媒体段红线。
  布局：组件按拓扑顺序横排且**一高一低交错**（行差 150px），媒体弧向画布
  上方分档抬起、信令弧向下方压，完整链路的平行边与标签不挤在一条水平线上；
  链路较长（7–8 个节点，含未登记 IP 的网关节点）时节点框自动收窄。卡片
  **标题栏可点击展开/收起**（收起即销毁图表，展开重建）。线条仍用固定
  「弧顶高度」换算 curveness，远距离连线不拱出画布。
```

改为

```markdown
- **拓扑分图**（`CallTopology.vue` + `topoModel.js`）：详情页把组件拓扑拆成
  「信令拓扑」「媒体路径」两张可折叠卡片，上下排列、共用同一份
  `topology/streams` 数据与同一套节点布局——组件为圆角框（名称+IP），按
  拓扑顺序横排且**一高一低交错**，链路较长（7–8 个节点，含未登记 IP 的
  网关节点）时节点框自动收窄，宽度随容器自适应，所以两张图的节点位置完全
  对齐。信令图只画组件对之间的信令弧（向下方拱，悬停看条数与方法聚合，
  异常段红线加「⚠ 信令 N 条」）；媒体图只画有向 RTP 箭头线（向上一侧分档
  抬起，标注 `端口→端口 · 包数 · 丢包`，A/B 腿天然分开，异常段红线）。问题
  组件红框加 ⚠；两张图的画布高度均为 300px。连线合并/去重与布局是纯函数
  （`web/src/topoModel.js`），由 `cd web && npm test`（Node 内置测试）覆盖，
  CI 的 web 作业同步执行。各卡片的**标题栏可点击展开/收起**（收起即销毁
  图表，展开重建），无对应连线时显示空态。
```

② 在文件末尾（§10 之后）追加：

```markdown

## 11. M7.5 拓扑分图（2026-12-19）

针对「信令与媒体混在一张图里不好看」的问题，把组件拓扑图拆成两张：

- **信令拓扑 / 媒体路径**两张卡片：标题栏点击收起/展开（收起销毁 ECharts
  实例）；两张图共用节点布局（拓扑顺序、奇偶交错、节点多时收窄、宽度
  自适应），节点位置上下对齐，方便对照「哪条信令段对应哪段媒体」。
- **各画一侧**：信令弧向下方拱（仅异常段带「⚠ 信令 N 条」标签，悬停看
  条数与方法聚合）；媒体线向上一侧分档抬起（端口→端口 · 包数 · 丢包）。
  画布高度从 430px 降到 300px，不再为另一类连线留空。
- **纯模型可测**：连线合并/去重与布局计算抽到 `web/src/topoModel.js`
  （`deriveTopo` / `layoutTopo`），`cd web && npm test` 跑 Node 内置测试，
  CI 的 web 作业同步执行。
- **空态**：无信令边显示「无信令拓扑观测」，无媒体线显示「无媒体路径观测」。
- 实验室复验与截图：M7.6 补充。
```

- [ ] **Step 5: 提交**

```bash
git add web/src/views/CallDetail.vue README.md docs/06-siptrace-topology-rootcause-ai.md
git add -A web/dist
git commit -m "feat(web): 详情页拆分信令拓扑与媒体路径两张卡片"
```

提交后再构建一次确认产物确定：`cd web && npm run build && cd .. && git status --porcelain -- web/dist` 应无输出。

---

## 控制方验证清单（两个任务完成后）

1. 门禁：`cd web && npm test && npm run build`；`git status --porcelain -- web/dist` 为空；`go build ./... && go test ./... -count=1` 全绿（后端未改，确认无回归）。
2. 本地冒烟（双采集点回放）：server 配 `topology.components`，两个 replay agent 分别回放 `testdata/hop_a.pcap`（agent_id 取 kamailio 视角）与 `testdata/hop_b.pcap`（FS 视角），打开任一 B2BUA 组通话详情：
   - DOM：依次有「信令拓扑」「媒体路径」两张卡片，各含一个 `<canvas>`，高度 300px；
   - 点击标题可收起/展开，展开后图表重建；
   - 信令图只有灰/红弧线，没有绿色箭头与端口标签；媒体图只有绿/红箭头与「端口→端口 · 包数」标签；
   - 窗口缩放后两图节点仍上下对齐；
   - 只有信令没有媒体（或反之）的通话，对应卡片显示空态。
3. 截图存 `docs/lab-results/m7/`（本地回放）；实验室全链路复验在 M7.6 进行。

