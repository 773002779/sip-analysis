import { test } from 'node:test'
import assert from 'node:assert/strict'
import { buildMediaTopology, shortIP, shortEP, DIR_FORWARD_COLOR, DIR_REVERSE_COLOR, DIR_LOSS_COLOR } from '../src/mediaTopologyModel.js'

// 实验室真实 B2BUA + rtpengine + natsim 通话（7098c4b4 + e75ca8f5 合并 14 条流）
function labMediaFixture() {
  const topo = {
    nodes: [
      { id: 'ua-a', role: 'endpoint', ips: ['172.20.0.101'], problem: false },
      { id: 'kamailio', role: 'sip-proxy', ips: ['172.20.0.10'], problem: false },
      { id: 'freeswitch', role: 'b2bua', ips: ['172.20.0.20'], problem: false },
      { id: 'rtpengine', role: 'media-relay', ips: ['172.20.0.30'], problem: false },
      { id: 'natsim', role: 'nat', ips: ['172.20.0.50'], problem: false },
      { id: 'ua-b', role: 'endpoint', ips: ['172.21.0.3'], problem: true },
    ],
  }
  const group = { groupId: '7098c4b4', members: ['e75ca8f5', '7098c4b4'] }
  const streams = [
    // A 腿 RTP：ua-a ↔ rtpengine ↔ freeswitch
    { CallID: 'e75ca8f5', Hop: 'ua-a', SrcIP: '172.20.0.101', SrcPort: 29820, DstIP: '172.20.0.30', DstPort: 30020, SSRC: 2652764922, Packets: 1026, Lost: 0 },
    { CallID: 'e75ca8f5', Hop: 'ua-a', SrcIP: '172.20.0.30', SrcPort: 30020, DstIP: '172.20.0.101', DstPort: 29820, SSRC: 3610683824, Packets: 1023, Lost: 0 },
    { CallID: 'e75ca8f5', Hop: 'freeswitch', SrcIP: '172.20.0.30', SrcPort: 30000, DstIP: '172.20.0.20', DstPort: 28498, SSRC: 2652764922, Packets: 1026, Lost: 0 },
    { CallID: 'e75ca8f5', Hop: 'freeswitch', SrcIP: '172.20.0.20', SrcPort: 28498, DstIP: '172.20.0.30', DstPort: 30000, SSRC: 3610683824, Packets: 1023, Lost: 0 },
    // A 腿 RTCP（rtpengine HEP，端口 +1）
    { CallID: 'e75ca8f5', Hop: 'rtpengine', SrcIP: '172.20.0.101', SrcPort: 29821, DstIP: '172.20.0.30', DstPort: 30021, SSRC: 3610683824, Packets: 2503, Lost: 0 },
    { CallID: 'e75ca8f5', Hop: 'rtpengine', SrcIP: '172.20.0.20', SrcPort: 28499, DstIP: '172.20.0.30', DstPort: 30001, SSRC: 2652764922, Packets: 5719, Lost: 8 },
    // B 腿 RTP：freeswitch ↔ rtpengine ↔ natsim/ua-b
    { CallID: '7098c4b4', Hop: 'freeswitch', SrcIP: '172.20.0.20', SrcPort: 31276, DstIP: '172.20.0.30', DstPort: 30054, SSRC: 3341928912, Packets: 1020, Lost: 0 },
    { CallID: '7098c4b4', Hop: 'freeswitch', SrcIP: '172.20.0.30', SrcPort: 30054, DstIP: '172.20.0.20', DstPort: 31276, SSRC: 4237819951, Packets: 1025, Lost: 0 },
    { CallID: '7098c4b4', Hop: 'natsim', SrcIP: '172.20.0.30', SrcPort: 30036, DstIP: '172.21.0.3', DstPort: 5644, SSRC: 3341928912, Packets: 1020, Lost: 0 },
    { CallID: '7098c4b4', Hop: 'ua-b', SrcIP: '172.20.0.30', SrcPort: 30036, DstIP: '172.21.0.3', DstPort: 5644, SSRC: 3341928912, Packets: 862, Lost: 0 },
    { CallID: '7098c4b4', Hop: 'natsim', SrcIP: '172.21.0.3', SrcPort: 5644, DstIP: '172.20.0.30', DstPort: 30036, SSRC: 4237819951, Packets: 1025, Lost: 0 },
    { CallID: '7098c4b4', Hop: 'ua-b', SrcIP: '172.21.0.3', SrcPort: 5644, DstIP: '172.20.0.30', DstPort: 30036, SSRC: 4237819951, Packets: 868, Lost: 0 },
    // B 腿 RTCP（rtpengine HEP，端口 +1，其中 ua-b 经 natsim .50 伪装）
    { CallID: '7098c4b4', Hop: 'rtpengine', SrcIP: '172.20.0.20', SrcPort: 31277, DstIP: '172.20.0.30', DstPort: 30055, SSRC: 4237819951, Packets: 5683, Lost: 8 },
    { CallID: '7098c4b4', Hop: 'rtpengine', SrcIP: '172.20.0.50', SrcPort: 5645, DstIP: '172.20.0.30', DstPort: 30037, SSRC: 3341928912, Packets: 2501, Lost: 0 },
  ]
  return { topo, group, streams }
}

test('shortIP / shortEP：紧凑末段格式', () => {
  assert.equal(shortIP('172.20.0.20'), '.20')
  assert.equal(shortIP('172.21.0.3'), '.3')
  assert.equal(shortEP('172.20.0.101', 29820), '.101:29820')
})

test('buildMediaTopology：实验室 B2BUA+rtpengine+NAT 产出双翼分层架构与 4 条双向通道', () => {
  const f = labMediaFixture()
  const m = buildMediaTopology(f.topo, f.streams, { group: f.group })
  assert.equal(m.mode, 'layered')
  assert.equal(m.channels.length, 4, '应去重合并为 4 条 RTP 双向通道（A 内/外 + B 内/外）')
  assert.equal(m.totalRtcp, 4, '4 条 RTCP 观测流应全部精准归类')

  const L = m.layered
  assert.equal(L.topBox.node.id, 'freeswitch')
  assert.equal(L.midBox.node.id, 'rtpengine')
  assert.equal(L.leftWing.node.id, 'ua-a')
  assert.equal(L.rightWing.node.id, 'ua-b')
  assert.ok(L.rightWing.nat, '右翼应识别出 NAT 组件 natsim')
  assert.equal(L.rightWing.nat.node.id, 'natsim')
  assert.ok(L.rightWing.nat.mapping.includes('5644'))

  // 验证 4 条通道均有完整的双向流（forward + reverse），且 RTCP 丢包标红
  for (const ch of m.channels) {
    assert.ok(ch.forward, `通道 ${ch.key} 应有正向流`)
    assert.ok(ch.reverse, `通道 ${ch.key} 应有反向流`)
  }
  const aInner = L.topLeftChannel
  assert.equal(aInner.rtcps.length, 1)
  assert.equal(aInner.rtcps[0].lost, 8)
  assert.equal(aInner.rtcps[0].color, DIR_LOSS_COLOR)

  // 验证 FS A-leg/B-leg 端点与 RTPENGINE A-leg/B-leg 媒体对端口准确归腿
  assert.deepEqual(L.topBox.leftPorts.map((p) => p.rtp), [28498])
  assert.deepEqual(L.topBox.rightPorts.map((p) => p.rtp), [31276])
  assert.deepEqual(L.midBox.leftPorts.map((p) => p.rtp).sort((a, b) => a - b), [30000, 30020])
  assert.deepEqual(L.midBox.rightPorts.map((p) => p.rtp).sort((a, b) => a - b), [30036, 30054])
})

test('buildMediaTopology：单向流（单通）保留另一向为 null 且丢包标红', () => {
  const topo = {
    nodes: [
      { id: 'ua-a', role: 'endpoint', ips: ['10.0.0.1'] },
      { id: 'ua-b', role: 'endpoint', ips: ['10.0.0.2'] },
    ],
  }
  const streams = [
    { CallID: 'c1', Hop: 'ua-a', SrcIP: '10.0.0.1', SrcPort: 10000, DstIP: '10.0.0.2', DstPort: 20000, Packets: 50, Lost: 5 },
  ]
  const m = buildMediaTopology(topo, streams)
  assert.equal(m.mode, 'chain')
  assert.equal(m.chain.nodes.length, 2)
  assert.equal(m.chain.links.length, 1)
  const link = m.chain.links[0]
  assert.ok(link.downFlow)
  assert.equal(link.downFlow.color, DIR_LOSS_COLOR)
  assert.equal(link.upFlow, null)
})

test('buildMediaTopology：双翼有 RTP 丢包时该方向标红，另一方向保持原色', () => {
  const f = labMediaFixture()
  f.streams[0].Lost = 12 // ua-a -> rtpengine 正向丢包
  const m = buildMediaTopology(f.topo, f.streams, { group: f.group })
  const outerA = m.channels.find((c) => c.fromNode.id === 'ua-a' && c.toNode.id === 'rtpengine')
  assert.equal(outerA.forward.color, DIR_LOSS_COLOR)
  assert.equal(outerA.reverse.color, DIR_REVERSE_COLOR)
})

test('buildMediaTopology：空输入返回 empty', () => {
  const m = buildMediaTopology({ nodes: [] }, [])
  assert.equal(m.mode, 'empty')
  assert.equal(m.channels.length, 0)
})
