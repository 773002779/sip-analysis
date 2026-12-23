import { test } from 'node:test'
import assert from 'node:assert/strict'
import { buildLadder, deriveColumns, methodColor, statusColor, msgColor, dtText } from '../src/ladderModel.js'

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

test('deriveColumns：order 优先、未知 IP 追加、已知 IP 归组件', () => {
  const f = labFixtures()
  const cols = deriveColumns(f.topo, f.msgs, f.streams)
  assert.deepEqual(cols.map((c) => c.id), ['ua-a', 'kamailio', 'freeswitch', 'natsim', 'ua-b'])
})

test('deriveColumns：order 为空时仍能从消息 IP 推列', () => {
  const f = labFixtures()
  const cols = deriveColumns({ nodes: f.topo.nodes }, f.msgs, [])
  assert.deepEqual(cols.map((c) => c.id), ['ua-a', 'kamailio', 'freeswitch', 'natsim', 'ua-b'])
})

test('buildLadder：信令行按时间序、列定位正确、带 Δt 与端口', () => {
  const f = labFixtures()
  const m = buildLadder(f.topo, f.msgs, f.streams)
  assert.equal(m.sigEvents.length, f.msgs.length)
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

test('buildLadder：媒体聚合去重（多采集点取包数最多）+ 丢包标红', () => {
  const f = labFixtures()
  const m = buildLadder(f.topo, f.msgs, f.streams)
  assert.equal(m.mediaBands.length, 2) // 3 条流去重成 2
  const bad = m.mediaBands.find((b) => b.stream.Lost > 0 || b.stream.Packets === 0)
  assert.equal(m.mediaBands.filter((b) => b.color === '#d92d20').length, 1)
  assert.ok(bad.label.includes('丢3') || bad.label.includes('0包'))
})

test('buildLadder：媒体带插入到首次媒体行之后的信令行间', () => {
  const f = labFixtures()
  const m = buildLadder(f.topo, f.msgs, f.streams)
  // 媒体 FirstTs=1100（rel=100）→ 应插在 rel<=100 的最后一条信令（Ts=1040, idx4）之后：
  // y 顺序 = sig0..sig4 行，随后 2 条媒体带（同 afterRow 顺延），再 sig5...
  const sig4 = m.sigEvents[4].y
  const sig5 = m.sigEvents[5].y
  const bandsAfter4 = m.mediaBands.filter((b) => b.afterRow === 4)
  assert.equal(bandsAfter4.length, 2)
  for (const b of bandsAfter4) {
    assert.ok(b.y > sig4 && b.y < sig5, `band y=${b.y} 应在 sig4(${sig4}) 与 sig5(${sig5}) 之间`)
  }
})

test('buildLadder：同列自环标记 selfLoop（重传/同组件两端口）', () => {
  const f = labFixtures()
  f.msgs.push({ Hop: 'ua-a', SrcIP: '172.20.0.10', DstIP: '172.20.0.10', DstPort: 5060, Ts: 1320, Method: 'OPTIONS', Status: '', IsRequest: true })
  const m = buildLadder(f.topo, f.msgs, f.streams)
  const self = m.sigEvents.find((e) => e.label === 'OPTIONS')
  assert.ok(self.selfLoop)
})

test('buildLadder：空输入安全', () => {
  const m = buildLadder({ order: [], nodes: [] }, [], [])
  assert.equal(m.sigEvents.length, 0)
  assert.equal(m.mediaBands.length, 0)
  assert.ok(m.height >= 120)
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
