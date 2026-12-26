import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  buildLadder, buildMediaLanes, deriveColumns, methodColor, statusColor, msgColor, dtText,
  legOf, legColor, LEG_A, LEG_B,
} from '../src/ladderModel.js'

// 实验室 A→kamailio→FS→natsim→B 链路（与 topoModel.test.js 同一套口径）。
function labFixtures() {
  return {
    topo: {
      nodes: [
        { id: 'ua-a', role: 'endpoint', ips: ['172.20.0.101'], problem: false, findings: 0 },
        { id: 'kamailio', role: 'sip-proxy', ips: ['172.20.0.10'], problem: false, findings: 0 },
        { id: 'freeswitch', role: 'b2bua', ips: ['172.20.0.20'], problem: true, findings: 2 },
        { id: 'natsim', role: 'nat', ips: ['172.20.0.50'], problem: false, findings: 0 },
        { id: 'ua-b', role: 'endpoint', ips: ['172.21.0.3'], problem: false, findings: 0 },
      ],
      order: ['ua-a', 'kamailio', 'freeswitch', 'natsim', 'ua-b'],
    },
    msgs: [
      { Hop: 'ua-a', SrcIP: '172.20.0.101', DstIP: '172.20.0.10', DstPort: 5060, Ts: 1000, Method: 'INVITE', Status: '', IsRequest: true },
      { Hop: 'kamailio', SrcIP: '172.20.0.10', DstIP: '172.20.0.101', DstPort: 5060, Ts: 1012, Method: '', Status: '100', IsRequest: false },
      { Hop: 'kamailio', SrcIP: '172.20.0.10', DstIP: '172.20.0.20', DstPort: 5060, Ts: 1015, Method: 'INVITE', Status: '', IsRequest: true },
      { Hop: 'freeswitch', SrcIP: '172.20.0.20', DstIP: '172.20.0.50', DstPort: 5060, Ts: 1030, Method: 'INVITE', Status: '', IsRequest: true },
      { Hop: 'natsim', SrcIP: '172.20.0.50', DstIP: '172.21.0.3', DstPort: 5060, Ts: 1040, Method: 'INVITE', Status: '', IsRequest: true },
      { Hop: 'natsim', SrcIP: '172.21.0.3', DstIP: '172.20.0.50', DstPort: 5060, Ts: 1200, Method: '', Status: '487', IsRequest: false },
      { Hop: 'ua-a', SrcIP: '172.20.0.101', DstIP: '172.20.0.10', DstPort: 5060, Ts: 1300, Method: 'ACK', Status: '', IsRequest: true },
      { Hop: 'ua-a', SrcIP: '172.20.0.101', DstIP: '172.20.0.10', DstPort: 5060, Ts: 1310, Method: 'BYE', Status: '', IsRequest: true },
    ],
    streams: [
      { CallID: 'c1', Hop: 'ua-b', SrcIP: '172.20.0.20', DstIP: '172.20.0.50', SrcPort: 30000, DstPort: 40000, SSRC: 7, Packets: 290, Lost: 3, FirstTs: 1100, LastTs: 1250 },
      { CallID: 'c1', Hop: 'ua-b', SrcIP: '172.20.0.50', DstIP: '172.21.0.3', SrcPort: 40000, DstPort: 50000, SSRC: 8, Packets: 0, Lost: 0, FirstTs: 1100, LastTs: 1250 },
      // 同一流被两个采集点观测：取包数最多者，不重复画带。
      { CallID: 'c1', Hop: 'freeswitch', SrcIP: '172.20.0.20', DstIP: '172.20.0.50', SrcPort: 30000, DstPort: 40000, SSRC: 7, Packets: 280, Lost: 3, FirstTs: 1100, LastTs: 1250 },
    ],
  }
}

test('deriveColumns：按消息首现序（发起方在左）、已知 IP 归组件、未知 IP 追加', () => {
  const f = labFixtures()
  const cols = deriveColumns(f.topo, f.msgs, f.streams)
  assert.deepEqual(cols.map((c) => c.id), ['ua-a', 'kamailio', 'freeswitch', 'natsim', 'ua-b'])
})

test('deriveColumns：发起方→接收方（不受过期 topo.order 干扰，M9.3）', () => {
  const f = labFixtures()
  // topo.order 故意把 kamailio 放到最后：仍应按真实信令时间流首现序排列。
  const scrambled = { nodes: f.topo.nodes, order: ['rtpengine', 'ua-b', 'freeswitch', 'ua-a', 'kamailio'] }
  const cols = deriveColumns(scrambled, f.msgs, [])
  assert.deepEqual(cols.map((c) => c.id), ['ua-a', 'kamailio', 'freeswitch', 'natsim', 'ua-b'])
  // 首条信令本身是 ua-b→natsim 时：发起方 ua-b 应在左，未参与组件不展示。
  const respFirst = { nodes: f.topo.nodes, order: ['ua-a', 'kamailio', 'freeswitch', 'natsim', 'ua-b'] }
  const m2 = [{ ...f.msgs[5] }] // 487: ua-b→natsim
  const cols2 = deriveColumns(respFirst, m2, [])
  assert.deepEqual(cols2.map((c) => c.id), ['ua-b', 'natsim'])
})

test('deriveColumns：L3 透明 NAT 抓包节点（仅出现在 m.Hop）保留在信令列，纯媒体中继仍排除（M9.3）', () => {
  const topo = {
    nodes: [
      { id: 'ua-a', role: 'endpoint', ips: ['172.20.0.101'] },
      { id: 'kamailio', role: 'sip-proxy', ips: ['172.20.0.10'] },
      { id: 'freeswitch', role: 'b2bua', ips: ['172.20.0.20'] },
      { id: 'rtpengine', role: 'media-relay', ips: ['172.20.0.30'] },
      { id: 'natsim', role: 'nat', ips: ['172.20.0.50'] },
      { id: 'ua-b', role: 'endpoint', ips: ['172.21.0.3'] },
    ],
  }
  const msgs = [
    { Hop: 'ua-a', SrcIP: '172.20.0.101', DstIP: '172.20.0.10', Ts: 100, Method: 'INVITE', IsRequest: true },
    { Hop: 'freeswitch', SrcIP: '172.20.0.10', DstIP: '172.20.0.20', Ts: 103, Method: 'INVITE', IsRequest: true },
    // natsim 透明转发 kamailio→ua-b，不改写 SIP 头的 IP，只以 Hop=natsim 捕获
    { Hop: 'natsim', SrcIP: '172.20.0.10', DstIP: '172.21.0.3', Ts: 112, Method: 'INVITE', IsRequest: true },
  ]
  const m = buildLadder(topo, msgs, [{ Hop: 'rtpengine', SrcIP: '172.20.0.20', DstIP: '172.20.0.30', SrcPort: 31276, DstPort: 30054 }])
  assert.deepEqual(m.cols.map((c) => c.id), ['ua-a', 'kamailio', 'freeswitch', 'natsim', 'ua-b'])
})

test('buildLadder：未参与信令的 rtpengine 即使在 streams/topo.order 中也绝不显示（M9.3）', () => {
  const f = labFixtures()
  const topo = {
    nodes: [
      ...f.topo.nodes,
      { id: 'rtpengine', role: 'media-relay', ips: ['172.20.0.30'] },
    ],
    order: ['rtpengine', 'ua-a', 'kamailio', 'freeswitch', 'natsim', 'ua-b'],
  }
  const streams = [
    ...f.streams,
    { CallID: 'c1', Hop: 'rtpengine', SrcIP: '172.20.0.20', SrcPort: 31277, DstIP: '172.20.0.30', DstPort: 30055, Packets: 500 },
  ]
  const m = buildLadder(topo, f.msgs, streams)
  assert.ok(!m.cols.some((c) => c.id === 'rtpengine'), '纯媒体中继 rtpengine 不应出现在信令图列中')
  assert.ok(!m.colInfo.some((c) => c.id === 'rtpengine'), 'colInfo 不应包含 rtpengine')
})

test('buildLadder：B2BUA 合并 A+B 腿时首条为 ua-a INVITE 且带 A/B 腿标识（M9.3）', () => {
  const f = labFixtures()
  const msgs = f.msgs.map((m, i) => ({
    ...m,
    CallID: i === 3 || i === 5 ? 'call-b' : 'call-a',
  }))
  const m = buildLadder(f.topo, msgs, f.streams, { group: { groupId: 'call-a', members: ['call-a', 'call-b'] } })
  assert.equal(m.sigEvents[0].src, '172.20.0.101')
  assert.equal(m.sigEvents[0].leg, LEG_A)
  assert.equal(m.sigEvents[0].displayLabel, 'A腿 · INVITE')
  const bEv = m.sigEvents.find((e) => e.callId === 'call-b')
  assert.equal(bEv.leg, LEG_B)
  assert.ok(bEv.displayLabel.startsWith('B腿 · '))
})

test('buildLadder：多采集点捕获的同一 SIP 报文合并为单箭头，保留真实重传（M9.3）', () => {
  const f = labFixtures()
  const rawInv1 = 'INVITE sip:1002@ka SIP/2.0\r\nVia: SIP/2.0/UDP 172.20.0.101;branch=z9hG4bK-1\r\nCSeq: 1 INVITE\r\nCall-ID: cid-1\r\n\r\n'
  const rawInv2 = 'INVITE sip:1002@ka SIP/2.0\r\nVia: SIP/2.0/UDP 172.20.0.101;branch=z9hG4bK-2\r\nCSeq: 1 INVITE\r\nCall-ID: cid-1\r\n\r\n'
  const msgs = [
    { Hop: 'ua-a', SrcIP: '172.20.0.101', DstIP: '172.20.0.10', DstPort: 5060, Ts: 1000, Method: 'INVITE', Status: '', IsRequest: true, Raw: rawInv1 },
    { Hop: 'kamailio', SrcIP: '172.20.0.101', DstIP: '172.20.0.10', DstPort: 5060, Ts: 1000, Method: 'INVITE', Status: '', IsRequest: true, Raw: rawInv1 },
    // 真实重传（不同 branch）：不得被误合并
    { Hop: 'ua-a', SrcIP: '172.20.0.101', DstIP: '172.20.0.10', DstPort: 5060, Ts: 1500, Method: 'INVITE', Status: '', IsRequest: true, Raw: rawInv2 },
  ]
  const m = buildLadder(f.topo, msgs, [])
  assert.equal(m.sigEvents.length, 2)
  assert.deepEqual(m.sigEvents[0].hops, ['ua-a', 'kamailio'])
  assert.equal(m.sigEvents[1].dtMs, 500)
})

test('deriveColumns：order 为空时仍能从消息 IP 推列', () => {
  const f = labFixtures()
  const cols = deriveColumns({ nodes: f.topo.nodes }, f.msgs, [])
  assert.deepEqual(cols.map((c) => c.id), ['ua-a', 'kamailio', 'freeswitch', 'natsim', 'ua-b'])
})

test('buildLadder：信令图不含媒体，行按时间序、列定位正确、带 Δt 与端口', () => {
  const f = labFixtures()
  const m = buildLadder(f.topo, f.msgs, f.streams)
  assert.equal(m.sigEvents.length, f.msgs.length)
  assert.ok(!('mediaBands' in m), '信令图不应再有 mediaBands（媒体已拆到 buildMediaLanes）')
  const first = m.sigEvents[0]
  assert.equal(first.label, 'INVITE')
  assert.equal(first.dtMs, 0)
  assert.equal(first.dstPort, 5060)
  // INVITE ua-a(kamailio 方向)：x1 = 列0中心, x2 = 列1中心
  assert.equal(first.x1, m.positions[0])
  assert.equal(first.x2, m.positions[1])
  // 487 响应：观测对是 172.21.0.3(ua-b) → 172.20.0.50(natsim)，即 ua-b 列 → natsim 列。
  const resp487 = m.sigEvents.find((e) => e.label === '487')
  assert.equal(resp487.x1, m.positions[4])
  assert.equal(resp487.x2, m.positions[3])
  assert.equal(resp487.color, 'hsl(15,100%,45%)')
})

test('buildMediaLanes：单通话一组、多采集点去重取包多者、丢包标红', () => {
  const f = labFixtures()
  f.streams.forEach((s) => { s.CallID = 'c1' })
  const m = buildMediaLanes(f.topo, f.streams)
  assert.equal(m.groups.length, 1)
  assert.equal(m.groups[0].lanes.length, 2) // 3 条流去重成 2
  const bad = m.groups[0].lanes.find((l) => l.stream.Lost > 0)
  assert.equal(bad.color, '#d92d20')
})

test('buildMediaLanes：B2BUA 组按 A/B 腿分组，A 绿 B 紫、丢包仍红', () => {
  const f = labFixtures()
  f.streams[0].CallID = 'call-b' // 丢包流 → B 腿
  f.streams[1].CallID = 'call-a'
  f.streams[2].CallID = 'call-b'
  const m = buildMediaLanes(f.topo, f.streams,
    { group: { groupId: 'call-a', members: ['call-a', 'call-b'] } })
  assert.deepEqual(m.groups.map((g) => g.leg), [LEG_A, LEG_B])
  const aG = m.groups[0]; const bG = m.groups[1]
  assert.equal(aG.lanes.length, 1)
  assert.equal(bG.lanes.length, 1)
  assert.equal(aG.lanes[0].color, legColor(LEG_A))
  assert.equal(bG.lanes[0].color, '#d92d20') // B 腿丢包流红色优先
  assert.ok(aG.title.includes('A 腿'))
  assert.ok(bG.title.includes('B 腿'))
})

test('buildLadder：同列自环标记 selfLoop（重传/同组件两端口）', () => {
  const f = labFixtures()
  f.msgs.push({ Hop: 'ua-a', SrcIP: '172.20.0.10', DstIP: '172.20.0.10', DstPort: 5060, Ts: 1320, Method: 'OPTIONS', Status: '', IsRequest: true })
  const m = buildLadder(f.topo, f.msgs, f.streams)
  const self = m.sigEvents.find((e) => e.label === 'OPTIONS')
  assert.ok(self.selfLoop)
})

test('buildLadder/buildMediaLanes：空输入安全', () => {
  const m = buildLadder({ order: [], nodes: [] }, [], [])
  assert.equal(m.sigEvents.length, 0)
  assert.ok(m.height >= 120) // HEADER_H 之上仍有组件卡片区高度兜底
  const mm = buildMediaLanes({ order: [], nodes: [] }, [])
  assert.deepEqual(mm.groups, [])
})

test('deriveColumns：清单里未被本通话使用的组件不展示（M9.2）', () => {
  const f = labFixtures()
  // 清单多一个 idle-sbc（IP 未出现在任何消息/流）：不应出现在列里。
  const topo = {
    nodes: [...f.topo.nodes, { id: 'idle-sbc', role: 'sip-proxy', ips: ['10.9.9.9'] }],
    order: ['idle-sbc', ...f.topo.order],
  }
  const cols = deriveColumns(topo, f.msgs, f.streams)
  assert.deepEqual(cols.map((c) => c.id), ['ua-a', 'kamailio', 'freeswitch', 'natsim', 'ua-b'])
})

test('buildLadder：首行在组件卡片之下（HEADER_H，修堆叠）', () => {
  const f = labFixtures()
  const m = buildLadder(f.topo, f.msgs, f.streams)
  assert.ok(m.sigEvents[0].y >= 60, `首行 y=${m.sigEvents[0].y} 应 >= 60`)
})

test('buildMediaLanes：lane y 从 HEADER_H 下起步且跨组累加（修组堆叠）', () => {
  const f = labFixtures()
  f.streams[0].CallID = 'call-b'
  f.streams[1].CallID = 'call-a'
  f.streams[2].CallID = 'call-b'
  const m = buildMediaLanes(f.topo, f.streams,
    { group: { groupId: 'call-a', members: ['call-a', 'call-b'] } })
  // 组件列与信令图同源：返回 colInfo 供渲染层画卡片。
  assert.deepEqual(m.colInfo.map((c) => c.id), ['freeswitch', 'natsim', 'ua-b'])
  const ys = m.groups.flatMap((g) => g.lanes.map((l) => l.y))
  for (const y of ys) assert.ok(y >= 60, `lane y=${y} 应 >= 60`)
  // B 组的 y 必须在 A 组全部 lane 之后（不重叠）：A 组 1 条 → B 组 base 更大。
  const aY = m.groups[0].lanes[0].y
  const bY = m.groups[1].lanes[0].y
  assert.ok(bY >= aY + 40, `B 组 lane y=${bY} 应在 A 组 y=${aY} 之后`)
  // 组标题锚点：每组第一条流带 first 标记。
  assert.ok(m.groups.every((g) => g.lanes[0].first))
})

test('buildMediaLanes：单通话组标题为「媒体流」', () => {
  const f = labFixtures()
  f.streams.forEach((s) => { s.CallID = 'c1' })
  const m = buildMediaLanes(f.topo, f.streams)
  assert.equal(m.groups.length, 1)
  assert.equal(m.groups[0].title, '媒体流')
})

test('色卡：Homer 语义（INVITE 蓝/2xx 绿/4xx 橙红/5xx 红/1xx 黑/ACK 橙）', () => {
  assert.equal(methodColor('INVITE'), 'hsl(227.5,82.4%,51%)')
  assert.equal(methodColor('BYE'), 'hsl(120,100%,25%)')
  assert.equal(methodColor('ACK'), '#d97706')
  assert.equal(statusColor('200'), 'hsl(120,70%,50%)')
  assert.equal(statusColor('487'), 'hsl(15,100%,45%)')
  assert.equal(statusColor('503'), 'hsl(0,100%,45%)')
  assert.equal(statusColor('100'), '#111827')
  const req = { IsRequest: true, Method: 'INVITE', Status: '' }
  const res = { IsRequest: false, Method: '', Status: '487' }
  assert.equal(msgColor(req), methodColor('INVITE'))
  assert.equal(msgColor(res), statusColor('487'))
})

test('dtText：毫秒与秒格式', () => {
  assert.equal(dtText(0), '+0ms')
  assert.equal(dtText(12), '+12ms')
  assert.equal(dtText(1500), '+1.5s')
  assert.equal(dtText(null), '+0ms')
})

test('legOf：组内按起始时间序标 A/B 腿，非组通话/未知 CallID 不标', () => {
  const members = ['call-a', 'call-b'] // 已按起始时间升序
  assert.equal(legOf('call-a', members), LEG_A)
  assert.equal(legOf('call-b', members), LEG_B)
  assert.equal(legOf('call-x', members), null)
  assert.equal(legOf('call-a', null), null)       // 非组通话
  assert.equal(legOf('call-a', ['call-a']), null) // 单成员不成组
  assert.equal(legOf('', members), null)
  // 腿色：A 绿 B 紫；null 无色
  assert.ok(legColor(LEG_A) && legColor(LEG_B) && !legColor(null))
})

test('buildMediaLanes：B2BUA 组媒体流带腿徽标并按腿着色', () => {
  const f = labFixtures()
  // 两条流分属两腿：第一条（丢包）B 腿，第二条 A 腿。
  f.streams[0].CallID = 'call-b'
  f.streams[1].CallID = 'call-a'
  f.streams[2].CallID = 'call-b'
  const m = buildMediaLanes(f.topo, f.streams,
    { group: { groupId: 'call-a', members: ['call-a', 'call-b'] } })
  const all = m.groups.flatMap((g) => g.lanes)
  const byStream = (s) => all.find((l) => l.stream === s)
  const bLeg = byStream(f.streams[0])
  const aLeg = byStream(f.streams[1])
  assert.equal(bLeg.leg, LEG_B)
  assert.equal(aLeg.leg, LEG_A)
  // B 腿流丢包 → 仍红色（异常优先）；A 腿正常 → 腿紫色。
  assert.equal(bLeg.color, '#d92d20')
  assert.equal(aLeg.color, legColor(LEG_A))
})

test('buildMediaLanes：无组时媒体流不标腿（单腿流落到唯一分组）', () => {
  const f = labFixtures()
  f.streams.forEach((s) => { s.CallID = 'c1' })
  const m = buildMediaLanes(f.topo, f.streams)
  for (const g of m.groups) assert.equal(g.leg, null)
  for (const l of m.groups.flatMap((g) => g.lanes)) assert.equal(l.leg, null)
})
