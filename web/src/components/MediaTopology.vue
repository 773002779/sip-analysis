<script setup>
import { computed, ref } from 'vue'
import {
  buildMediaTopology,
  formatEndpointPorts,
  shortIP,
  DIR_FORWARD_COLOR,
  DIR_REVERSE_COLOR,
  DIR_LOSS_COLOR,
} from '../mediaTopologyModel.js'

// MediaTopology.vue：分层双向媒体拓扑图（M9.3）。
// 对标分层架构图：
//   - layered 模式（B2BUA + Media Relay）：顶层 FreeSWITCH（A-leg/B-leg 端点 +
//     内部 bridge）、中层 RTPENGINE（A-leg/B-leg 媒体对 + 内部选路转发）、底层
//     A 端点与 NAT→B 端点；每段链路清晰标出正反两条方向流的端口/包数/丢包/抖动
//     以及 RTCP 统计；
//   - chain 模式（单腿直连/无中继/其它形态）：按端点→中继→端点分层排列，同样展示
//     节点 RTP/RTCP 端口与每段双向流量走向。
// 点击任意流向箭头或标签，下方展示完整五元组、SSRC、各采集点观测包数与 RTCP 明细。
const props = defineProps({
  topo: { type: Object, default: () => ({}) },
  streams: { type: Array, default: () => [] },
  legs: { type: Array, default: () => [] },
  group: { type: Object, default: null },
})

const model = computed(() => buildMediaTopology(props.topo, props.streams, { group: props.group }))
const selected = ref(null) // 点击选中的流向对象（forward / reverse）

function pickFlow(flow, ch) {
  if (!flow) return
  selected.value = { flow, ch }
}

// ---- layered 模式精确几何布局（宽 1340px，留足标签宽度，零重叠零溢出）----
const W = 1340
const LAYERED = computed(() => {
  const L = model.value.layered
  if (!L) return null
  const cxL = 330
  const cxR = 1010
  const gapH = 132
  const boxH = 148
  const epH = 92
  const natH = 86
  const natGap = 68

  const topY = 20
  const midY = topY + boxH + gapH
  const botStartY = midY + boxH

  // 计算左翼（可能 0/1/多跳，以及可选 NAT）
  const leftSteps = L.leftChain.map((ch, i) => ({
    ch,
    cx: cxL,
    side: 'left',
    yTop: botStartY + i * gapH,
    yBot: botStartY + (i + 1) * gapH,
  }))
  const rightSteps = L.rightChain.map((ch, i) => ({
    ch,
    cx: cxR,
    side: 'right',
    yTop: botStartY + i * gapH,
    yBot: botStartY + (i + 1) * gapH,
  }))

  const leftBaseY = botStartY + leftSteps.length * gapH
  const rightBaseY = botStartY + rightSteps.length * gapH

  const leftNat = L.leftWing.nat
    ? { ...L.leftWing.nat, x: cxL - 165, y: leftBaseY, w: 330, h: natH, cx: cxL }
    : null
  const leftEpY = leftNat ? leftBaseY + natH + natGap : leftBaseY
  const leftEp = { ...L.leftWing, x: cxL - 165, y: leftEpY, w: 330, h: epH, cx: cxL }

  const rightNat = L.rightWing.nat
    ? { ...L.rightWing.nat, x: cxR - 170, y: rightBaseY, w: 340, h: natH, cx: cxR }
    : null
  const rightEpY = rightNat ? rightBaseY + natH + natGap : rightBaseY
  const rightEp = { ...L.rightWing, x: cxR - 165, y: rightEpY, w: 330, h: epH, cx: cxR }

  const height = Math.max(leftEpY + epH, rightEpY + epH) + 24
  const maxSteps = Math.max(leftSteps.length, rightSteps.length, 1)

  return {
    W, height, cxL, cxR, gapH, boxH, natGap,
    topBox: { ...L.topBox, x: 40, y: topY, w: W - 80, h: boxH },
    midBox: { ...L.midBox, x: 40, y: midY, w: W - 80, h: boxH },
    topLeftCh: { ch: L.topLeftChannel, cx: cxL, side: 'left', yTop: topY + boxH, yBot: midY },
    topRightCh: { ch: L.topRightChannel, cx: cxR, side: 'right', yTop: topY + boxH, yBot: midY },
    leftSteps, rightSteps, leftNat, leftEp, rightNat, rightEp,
    extraChannels: L.extraChannels || [],
    maxSteps,
  }
})

// ---- chain 模式精确几何布局（通用链式分层，宽 860px）----
const CHAIN = computed(() => {
  const C = model.value.chain
  if (!C || !C.nodes.length) return null
  const cw = 860
  const cx = cw / 2
  const boxW = 420
  const boxH = 88
  const gapH = 124
  const startY = 20

  const nodes = C.nodes.map((n, i) => ({
    ...n,
    x: cx - boxW / 2,
    y: startY + i * (boxH + gapH),
    w: boxW,
    h: boxH,
    cx,
  }))
  const links = C.links.map((l) => ({
    ...l,
    cx,
    side: 'left',
    yTop: startY + l.topIdx * (boxH + gapH) + boxH,
    yBot: startY + l.botIdx * (boxH + gapH),
    isAdjacent: l.botIdx - l.topIdx === 1,
  }))
  const height = startY + nodes.length * boxH + Math.max(nodes.length - 1, 0) * gapH + 24
  return { W: cw, height, cx, nodes, links }
})

function portSummary(ports, ip) {
  return formatEndpointPorts(ports || [], (ip && ip[0]) || '')
}

function roleLabel(role) {
  const m = {
    b2bua: 'B2BUA',
    'media-relay': 'MEDIA RELAY',
    nat: 'NAT',
    endpoint: 'ENDPOINT',
    'sip-proxy': 'SIP PROXY',
  }
  return m[role] || (role || 'NODE').toUpperCase()
}

function missingFlowLabel() {
  return '⚠ 无反向流（疑似单通）'
}
</script>

<template>
  <div class="mt-wrap">
    <div v-if="model.mode === 'empty'" class="mt-empty">无媒体流观测</div>

    <template v-else>
      <!-- 顶部图例与统计 -->
      <div class="mt-legend">
        <span class="mt-leg-item">
          <i class="mt-swatch" :style="{ background: DIR_FORWARD_COLOR }" />
          正向流（A→B 方向）
        </span>
        <span class="mt-leg-item">
          <i class="mt-swatch" :style="{ background: DIR_REVERSE_COLOR }" />
          反向流（B→A 方向）
        </span>
        <span class="mt-leg-item">
          <i class="mt-swatch" :style="{ background: DIR_LOSS_COLOR }" />
          丢包告警
        </span>
        <span class="mt-leg-item">
          <i class="mt-swatch mt-swatch-dash" />
          内部桥接 / 选路转发
        </span>
        <span class="mt-stat">
          {{ model.channels.length }} 段双向通道 · RTP {{ model.totalPackets }} 包
          <template v-if="model.totalLost > 0"> · <b style="color:#d92d20">丢 {{ model.totalLost }}</b></template>
          <template v-if="model.totalRtcp > 0"> · RTCP {{ model.totalRtcp }} 条</template>
          · 点击任意流向查看明细
        </span>
      </div>

      <!-- 模式 1：B2BUA + Media Relay 双翼分层拓扑 -->
      <svg v-if="LAYERED" class="mt-svg" :viewBox="`0 0 ${LAYERED.W} ${LAYERED.height}`"
        preserveAspectRatio="xMidYMin meet">
        <defs>
          <marker id="mt-arr-fwd" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" :fill="DIR_FORWARD_COLOR" />
          </marker>
          <marker id="mt-arr-rev" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" :fill="DIR_REVERSE_COLOR" />
          </marker>
          <marker id="mt-arr-loss" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" :fill="DIR_LOSS_COLOR" />
          </marker>
          <marker id="mt-arr-gray" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#475569" />
          </marker>
        </defs>

        <!-- ====== 顶层：B2BUA（FreeSWITCH） ====== -->
        <g class="mt-box mt-box-b2bua">
          <rect :x="LAYERED.topBox.x" :y="LAYERED.topBox.y" :width="LAYERED.topBox.w" :height="LAYERED.topBox.h" rx="12"
            :class="{ 'mt-prob-rect': LAYERED.topBox.node.problem }" />
          <text :x="LAYERED.W / 2" :y="LAYERED.topBox.y + 26" text-anchor="middle" class="mt-title">
            {{ LAYERED.topBox.node.id.toUpperCase() }}（{{ shortIP(LAYERED.topBox.node.ips[0]) }}）
          </text>
          <text :x="LAYERED.W / 2" :y="LAYERED.topBox.y + 42" text-anchor="middle" class="mt-role">
            {{ roleLabel(LAYERED.topBox.node.role) }} · {{ LAYERED.topBox.node.ips[0] }}
          </text>

          <!-- 左子框：A-leg 端点 -->
          <rect :x="LAYERED.cxL - 135" :y="LAYERED.topBox.y + 52" width="270" height="78" rx="8" class="mt-subbox" />
          <text :x="LAYERED.cxL" :y="LAYERED.topBox.y + 72" text-anchor="middle" class="mt-subtitle">
            {{ LAYERED.topBox.leftTitle }}
          </text>
          <text :x="LAYERED.cxL" :y="LAYERED.topBox.y + 96" text-anchor="middle" class="mt-mono">
            RTP   {{ portSummary(LAYERED.topBox.leftPorts, LAYERED.topBox.node.ips).rtpText }}
          </text>
          <text :x="LAYERED.cxL" :y="LAYERED.topBox.y + 116" text-anchor="middle" class="mt-mono-muted">
            RTCP  {{ portSummary(LAYERED.topBox.leftPorts, LAYERED.topBox.node.ips).rtcpText }}
          </text>

          <!-- 中间内部 bridge 虚线双向箭头 -->
          <line :x1="LAYERED.cxL + 143" :y1="LAYERED.topBox.y + 92"
            :x2="LAYERED.cxR - 143" :y2="LAYERED.topBox.y + 92"
            stroke="#475569" stroke-width="1.6" stroke-dasharray="6,4"
            marker-start="url(#mt-arr-gray)" marker-end="url(#mt-arr-gray)" />
          <rect :x="LAYERED.W / 2 - 74" :y="LAYERED.topBox.y + 79" width="148" height="24" rx="12" class="mt-bridge-pill" />
          <text :x="LAYERED.W / 2" :y="LAYERED.topBox.y + 95" text-anchor="middle" class="mt-bridge-text">
            ← 内部 bridge →
          </text>
          <text :x="LAYERED.W / 2" :y="LAYERED.topBox.y + 120" text-anchor="middle" class="mt-hint">
            {{ LAYERED.topBox.bridgeText }}
          </text>

          <!-- 右子框：B-leg 端点 -->
          <rect :x="LAYERED.cxR - 135" :y="LAYERED.topBox.y + 52" width="270" height="78" rx="8" class="mt-subbox" />
          <text :x="LAYERED.cxR" :y="LAYERED.topBox.y + 72" text-anchor="middle" class="mt-subtitle">
            {{ LAYERED.topBox.rightTitle }}
          </text>
          <text :x="LAYERED.cxR" :y="LAYERED.topBox.y + 96" text-anchor="middle" class="mt-mono">
            RTP   {{ portSummary(LAYERED.topBox.rightPorts, LAYERED.topBox.node.ips).rtpText }}
          </text>
          <text :x="LAYERED.cxR" :y="LAYERED.topBox.y + 116" text-anchor="middle" class="mt-mono-muted">
            RTCP  {{ portSummary(LAYERED.topBox.rightPorts, LAYERED.topBox.node.ips).rtcpText }}
          </text>
        </g>

        <!-- ====== 通道区 1：B2BUA ↔ Media Relay（左右双向通道） ====== -->
        <g v-for="item in [LAYERED.topLeftCh, LAYERED.topRightCh]" :key="'inner-' + item.ch.key" class="mt-ch">
          <!-- 下行流（top → bottom）：左侧垂直箭头 -->
          <template v-if="item.ch.downFlow">
            <line :x1="item.cx - 7" :y1="item.yTop + 4" :x2="item.cx - 7" :y2="item.yBot - 10"
              :stroke="item.ch.downFlow.color" stroke-width="2.2"
              :marker-end="item.ch.downFlow.lost > 0 ? 'url(#mt-arr-loss)' : (item.ch.downFlow.dir === 'forward' ? 'url(#mt-arr-fwd)' : 'url(#mt-arr-rev)')" />
            <g class="mt-clickable" @click="pickFlow(item.ch.downFlow, item.ch)">
              <rect v-if="item.side === 'left'"
                :x="item.cx - 322" :y="item.yTop + 44" width="312" height="24" rx="5"
                class="mt-tag-bg" :style="{ stroke: item.ch.downFlow.color }" />
              <rect v-else
                :x="item.cx - 322" :y="item.yTop + 24" width="312" height="24" rx="5"
                class="mt-tag-bg" :style="{ stroke: item.ch.downFlow.color }" />
              <text v-if="item.side === 'left'"
                :x="item.cx - 15" :y="item.yTop + 60" text-anchor="end" class="mt-tag-txt"
                :style="{ fill: item.ch.downFlow.color }">
                ↓ {{ item.ch.downFlow.label }}
              </text>
              <text v-else
                :x="item.cx - 15" :y="item.yTop + 40" text-anchor="end" class="mt-tag-txt"
                :style="{ fill: item.ch.downFlow.color }">
                ↓ {{ item.ch.downFlow.label }}
              </text>
            </g>
          </template>

          <!-- 上行流（bottom → top）：右侧垂直箭头 -->
          <template v-if="item.ch.upFlow">
            <line :x1="item.cx + 7" :y1="item.yBot - 4" :x2="item.cx + 7" :y2="item.yTop + 10"
              :stroke="item.ch.upFlow.color" stroke-width="2.2"
              :marker-end="item.ch.upFlow.lost > 0 ? 'url(#mt-arr-loss)' : (item.ch.upFlow.dir === 'forward' ? 'url(#mt-arr-fwd)' : 'url(#mt-arr-rev)')" />
            <g class="mt-clickable" @click="pickFlow(item.ch.upFlow, item.ch)">
              <rect v-if="item.side === 'left'"
                :x="item.cx + 10" :y="item.yTop + 58" width="312" height="24" rx="5"
                class="mt-tag-bg" :style="{ stroke: item.ch.upFlow.color }" />
              <rect v-else
                :x="item.cx + 10" :y="item.yTop + 46" width="312" height="24" rx="5"
                class="mt-tag-bg" :style="{ stroke: item.ch.upFlow.color }" />
              <text v-if="item.side === 'left'"
                :x="item.cx + 15" :y="item.yTop + 74" text-anchor="start" class="mt-tag-txt"
                :style="{ fill: item.ch.upFlow.color }">
                ↑ {{ item.ch.upFlow.label }}
              </text>
              <text v-else
                :x="item.cx + 15" :y="item.yTop + 62" text-anchor="start" class="mt-tag-txt"
                :style="{ fill: item.ch.upFlow.color }">
                ↑ {{ item.ch.upFlow.label }}
              </text>
            </g>
          </template>

          <!-- 关联 RTCP 统计胶囊（居中贴近底端，与上下两行 RTP 标签错开） -->
          <g v-for="(r, ri) in item.ch.rtcps" :key="'rtcp-' + ri">
            <rect :x="item.cx - 172" :y="item.yBot - 26" width="344" height="20" rx="10"
              class="mt-rtcp-bg" :style="{ stroke: r.color }" />
            <text :x="item.cx" :y="item.yBot - 12" text-anchor="middle" class="mt-rtcp-txt"
              :style="{ fill: r.color }">
              {{ r.label }}
            </text>
          </g>
        </g>

        <!-- ====== 中层：Media Relay（RTPENGINE） ====== -->
        <g class="mt-box mt-box-relay">
          <rect :x="LAYERED.midBox.x" :y="LAYERED.midBox.y" :width="LAYERED.midBox.w" :height="LAYERED.midBox.h" rx="12"
            :class="{ 'mt-prob-rect': LAYERED.midBox.node.problem }" />
          <text :x="LAYERED.W / 2" :y="LAYERED.midBox.y + 26" text-anchor="middle" class="mt-title">
            {{ LAYERED.midBox.node.id.toUpperCase() }}（{{ shortIP(LAYERED.midBox.node.ips[0]) }}）
          </text>
          <text :x="LAYERED.W / 2" :y="LAYERED.midBox.y + 42" text-anchor="middle" class="mt-role">
            {{ roleLabel(LAYERED.midBox.node.role) }} · {{ LAYERED.midBox.node.ips[0] }}
          </text>

          <!-- 左子框：A-leg 媒体对 -->
          <rect :x="LAYERED.cxL - 135" :y="LAYERED.midBox.y + 52" width="270" height="78" rx="8" class="mt-subbox" />
          <text :x="LAYERED.cxL" :y="LAYERED.midBox.y + 72" text-anchor="middle" class="mt-subtitle">
            {{ LAYERED.midBox.leftTitle }}
          </text>
          <text :x="LAYERED.cxL" :y="LAYERED.midBox.y + 96" text-anchor="middle" class="mt-mono">
            RTP   {{ portSummary(LAYERED.midBox.leftPorts, LAYERED.midBox.node.ips).rtpText }}
          </text>
          <text :x="LAYERED.cxL" :y="LAYERED.midBox.y + 116" text-anchor="middle" class="mt-mono-muted">
            RTCP  {{ portSummary(LAYERED.midBox.leftPorts, LAYERED.midBox.node.ips).rtcpText }}
          </text>

          <!-- 中间内部选路转发虚线双向箭头 -->
          <line :x1="LAYERED.cxL + 143" :y1="LAYERED.midBox.y + 92"
            :x2="LAYERED.cxR - 143" :y2="LAYERED.midBox.y + 92"
            stroke="#475569" stroke-width="1.6" stroke-dasharray="6,4"
            marker-start="url(#mt-arr-gray)" marker-end="url(#mt-arr-gray)" />
          <rect :x="LAYERED.W / 2 - 78" :y="LAYERED.midBox.y + 79" width="156" height="24" rx="12" class="mt-bridge-pill" />
          <text :x="LAYERED.W / 2" :y="LAYERED.midBox.y + 95" text-anchor="middle" class="mt-bridge-text">
            ← 内部选路转发 →
          </text>
          <text :x="LAYERED.W / 2" :y="LAYERED.midBox.y + 120" text-anchor="middle" class="mt-hint">
            {{ LAYERED.midBox.routeText }}
          </text>

          <!-- 右子框：B-leg 媒体对 -->
          <rect :x="LAYERED.cxR - 135" :y="LAYERED.midBox.y + 52" width="270" height="78" rx="8" class="mt-subbox" />
          <text :x="LAYERED.cxR" :y="LAYERED.midBox.y + 72" text-anchor="middle" class="mt-subtitle">
            {{ LAYERED.midBox.rightTitle }}
          </text>
          <text :x="LAYERED.cxR" :y="LAYERED.midBox.y + 96" text-anchor="middle" class="mt-mono">
            RTP   {{ portSummary(LAYERED.midBox.rightPorts, LAYERED.midBox.node.ips).rtpText }}
          </text>
          <text :x="LAYERED.cxR" :y="LAYERED.midBox.y + 116" text-anchor="middle" class="mt-mono-muted">
            RTCP  {{ portSummary(LAYERED.midBox.rightPorts, LAYERED.midBox.node.ips).rtcpText }}
          </text>
        </g>

        <!-- ====== 通道区 2：Media Relay ↔ 底层端点/NAT（左右双翼） ====== -->
        <g v-for="item in [...LAYERED.leftSteps, ...LAYERED.rightSteps]" :key="'outer-' + item.ch.key" class="mt-ch">
          <template v-if="item.ch.downFlow">
            <line :x1="item.cx - 7" :y1="item.yTop + 4" :x2="item.cx - 7" :y2="item.yBot - 10"
              :stroke="item.ch.downFlow.color" stroke-width="2.2"
              :marker-end="item.ch.downFlow.lost > 0 ? 'url(#mt-arr-loss)' : (item.ch.downFlow.dir === 'forward' ? 'url(#mt-arr-fwd)' : 'url(#mt-arr-rev)')" />
            <g class="mt-clickable" @click="pickFlow(item.ch.downFlow, item.ch)">
              <rect v-if="item.side === 'left'"
                :x="item.cx - 322" :y="item.yTop + 44" width="312" height="24" rx="5"
                class="mt-tag-bg" :style="{ stroke: item.ch.downFlow.color }" />
              <rect v-else
                :x="item.cx - 322" :y="item.yTop + 24" width="312" height="24" rx="5"
                class="mt-tag-bg" :style="{ stroke: item.ch.downFlow.color }" />
              <text v-if="item.side === 'left'"
                :x="item.cx - 15" :y="item.yTop + 60" text-anchor="end" class="mt-tag-txt"
                :style="{ fill: item.ch.downFlow.color }">
                ↓ {{ item.ch.downFlow.label }}
              </text>
              <text v-else
                :x="item.cx - 15" :y="item.yTop + 40" text-anchor="end" class="mt-tag-txt"
                :style="{ fill: item.ch.downFlow.color }">
                ↓ {{ item.ch.downFlow.label }}
              </text>
            </g>
          </template>

          <template v-if="item.ch.upFlow">
            <line :x1="item.cx + 7" :y1="item.yBot - 4" :x2="item.cx + 7" :y2="item.yTop + 10"
              :stroke="item.ch.upFlow.color" stroke-width="2.2"
              :marker-end="item.ch.upFlow.lost > 0 ? 'url(#mt-arr-loss)' : (item.ch.upFlow.dir === 'forward' ? 'url(#mt-arr-fwd)' : 'url(#mt-arr-rev)')" />
            <g class="mt-clickable" @click="pickFlow(item.ch.upFlow, item.ch)">
              <rect v-if="item.side === 'left'"
                :x="item.cx + 10" :y="item.yTop + 58" width="312" height="24" rx="5"
                class="mt-tag-bg" :style="{ stroke: item.ch.upFlow.color }" />
              <rect v-else
                :x="item.cx + 10" :y="item.yTop + 46" width="312" height="24" rx="5"
                class="mt-tag-bg" :style="{ stroke: item.ch.upFlow.color }" />
              <text v-if="item.side === 'left'"
                :x="item.cx + 15" :y="item.yTop + 74" text-anchor="start" class="mt-tag-txt"
                :style="{ fill: item.ch.upFlow.color }">
                ↑ {{ item.ch.upFlow.label }}
              </text>
              <text v-else
                :x="item.cx + 15" :y="item.yTop + 62" text-anchor="start" class="mt-tag-txt"
                :style="{ fill: item.ch.upFlow.color }">
                ↑ {{ item.ch.upFlow.label }}
              </text>
            </g>
          </template>

          <g v-for="(r, ri) in item.ch.rtcps" :key="'ortcp-' + ri">
            <rect :x="item.cx - 172" :y="item.yBot - 26" width="344" height="20" rx="10"
              class="mt-rtcp-bg" :style="{ stroke: r.color }" />
            <text :x="item.cx" :y="item.yBot - 12" text-anchor="middle" class="mt-rtcp-txt"
              :style="{ fill: r.color }">
              {{ r.label }}
            </text>
          </g>
        </g>

        <!-- ====== 底层：左翼 NAT（可选） + A 端点 ====== -->
        <g v-if="LAYERED.leftNat" class="mt-box mt-box-nat">
          <rect :x="LAYERED.leftNat.x" :y="LAYERED.leftNat.y" :width="LAYERED.leftNat.w" :height="LAYERED.leftNat.h" rx="10" />
          <text :x="LAYERED.leftNat.cx" :y="LAYERED.leftNat.y + 24" text-anchor="middle" class="mt-title">
            NAT · {{ LAYERED.leftNat.node.id }}（{{ shortIP(LAYERED.leftNat.node.ips[0]) }}）
          </text>
          <text :x="LAYERED.leftNat.cx" :y="LAYERED.leftNat.y + 48" text-anchor="middle" class="mt-mono">
            {{ LAYERED.leftNat.mapping }}
          </text>
          <text :x="LAYERED.leftNat.cx" :y="LAYERED.leftNat.y + 68" text-anchor="middle" class="mt-hint">
            {{ LAYERED.leftNat.node.ips[0] }}
          </text>
          <line :x1="LAYERED.leftNat.cx - 7" :y1="LAYERED.leftNat.y + LAYERED.leftNat.h + 4"
            :x2="LAYERED.leftNat.cx - 7" :y2="LAYERED.leftEp.y - 10"
            :stroke="DIR_FORWARD_COLOR" stroke-width="2" marker-end="url(#mt-arr-fwd)" />
          <line :x1="LAYERED.leftNat.cx + 7" :y1="LAYERED.leftEp.y - 4"
            :x2="LAYERED.leftNat.cx + 7" :y2="LAYERED.leftNat.y + LAYERED.leftNat.h + 10"
            :stroke="DIR_REVERSE_COLOR" stroke-width="2" marker-end="url(#mt-arr-rev)" />
          <rect :x="LAYERED.leftNat.cx - 84" :y="LAYERED.leftNat.y + LAYERED.leftNat.h + 20" width="168" height="22" rx="11" class="mt-bridge-pill" />
          <text :x="LAYERED.leftNat.cx" :y="LAYERED.leftNat.y + LAYERED.leftNat.h + 35" text-anchor="middle" class="mt-bridge-text">
            ↕ NAT 映射转发
          </text>
        </g>

        <g class="mt-box mt-box-ep">
          <rect :x="LAYERED.leftEp.x" :y="LAYERED.leftEp.y" :width="LAYERED.leftEp.w" :height="LAYERED.leftEp.h" rx="10"
            :class="{ 'mt-prob-rect': LAYERED.leftEp.node.problem }" />
          <text :x="LAYERED.leftEp.cx" :y="LAYERED.leftEp.y + 26" text-anchor="middle" class="mt-title">
            {{ LAYERED.leftEp.side === 'A' ? 'A 端点' : '端点' }} · {{ LAYERED.leftEp.node.id }}（{{ shortIP(LAYERED.leftEp.node.ips[0]) }}）
          </text>
          <text :x="LAYERED.leftEp.cx" :y="LAYERED.leftEp.y + 52" text-anchor="middle" class="mt-mono">
            RTP   {{ portSummary(LAYERED.leftEp.ports, LAYERED.leftEp.node.ips).rtpText }}
          </text>
          <text :x="LAYERED.leftEp.cx" :y="LAYERED.leftEp.y + 74" text-anchor="middle" class="mt-mono-muted">
            RTCP  {{ portSummary(LAYERED.leftEp.ports, LAYERED.leftEp.node.ips).rtcpText }}
          </text>
        </g>

        <!-- ====== 底层：右翼 NAT（如 natsim） + B 端点 ====== -->
        <g v-if="LAYERED.rightNat" class="mt-box mt-box-nat">
          <rect :x="LAYERED.rightNat.x" :y="LAYERED.rightNat.y" :width="LAYERED.rightNat.w" :height="LAYERED.rightNat.h" rx="10" />
          <text :x="LAYERED.rightNat.cx" :y="LAYERED.rightNat.y + 24" text-anchor="middle" class="mt-title">
            NAT · {{ LAYERED.rightNat.node.id }}（{{ shortIP(LAYERED.rightNat.node.ips[0]) }}）
          </text>
          <text :x="LAYERED.rightNat.cx" :y="LAYERED.rightNat.y + 48" text-anchor="middle" class="mt-mono">
            {{ LAYERED.rightNat.mapping }}
          </text>
          <text :x="LAYERED.rightNat.cx" :y="LAYERED.rightNat.y + 68" text-anchor="middle" class="mt-hint">
            MASQUERADE · {{ LAYERED.rightNat.node.ips[0] }}
          </text>
          <!-- NAT ↔ B 端点双向箭头 -->
          <line :x1="LAYERED.rightNat.cx - 7" :y1="LAYERED.rightNat.y + LAYERED.rightNat.h + 4"
            :x2="LAYERED.rightNat.cx - 7" :y2="LAYERED.rightEp.y - 10"
            :stroke="DIR_FORWARD_COLOR" stroke-width="2" marker-end="url(#mt-arr-fwd)" />
          <line :x1="LAYERED.rightNat.cx + 7" :y1="LAYERED.rightEp.y - 4"
            :x2="LAYERED.rightNat.cx + 7" :y2="LAYERED.rightNat.y + LAYERED.rightNat.h + 10"
            :stroke="DIR_REVERSE_COLOR" stroke-width="2" marker-end="url(#mt-arr-rev)" />
          <rect :x="LAYERED.rightNat.cx - 84" :y="LAYERED.rightNat.y + LAYERED.rightNat.h + 20" width="168" height="22" rx="11" class="mt-bridge-pill" />
          <text :x="LAYERED.rightNat.cx" :y="LAYERED.rightNat.y + LAYERED.rightNat.h + 35" text-anchor="middle" class="mt-bridge-text">
            ↕ NAT 映射转发
          </text>
        </g>

        <g class="mt-box mt-box-ep">
          <rect :x="LAYERED.rightEp.x" :y="LAYERED.rightEp.y" :width="LAYERED.rightEp.w" :height="LAYERED.rightEp.h" rx="10"
            :class="{ 'mt-prob-rect': LAYERED.rightEp.node.problem }" />
          <text :x="LAYERED.rightEp.cx" :y="LAYERED.rightEp.y + 26" text-anchor="middle" class="mt-title">
            {{ LAYERED.rightEp.side === 'B' ? 'B 端点' : '端点' }} · {{ LAYERED.rightEp.node.id }}（{{ shortIP(LAYERED.rightEp.node.ips[0]) }}）
          </text>
          <text :x="LAYERED.rightEp.cx" :y="LAYERED.rightEp.y + 52" text-anchor="middle" class="mt-mono">
            RTP   {{ portSummary(LAYERED.rightEp.ports, LAYERED.rightEp.node.ips).rtpText }}
          </text>
          <text :x="LAYERED.rightEp.cx" :y="LAYERED.rightEp.y + 74" text-anchor="middle" class="mt-mono-muted">
            RTCP  {{ portSummary(LAYERED.rightEp.ports, LAYERED.rightEp.node.ips).rtcpText }}
          </text>
        </g>
      </svg>

      <!-- 模式 2：通用链式分层双向拓扑（无 B2BUA / 单腿直连等） -->
      <svg v-else-if="CHAIN" class="mt-svg" :viewBox="`0 0 ${CHAIN.W} ${CHAIN.height}`"
        preserveAspectRatio="xMidYMin meet">
        <defs>
          <marker id="mt-c-fwd" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" :fill="DIR_FORWARD_COLOR" />
          </marker>
          <marker id="mt-c-rev" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" :fill="DIR_REVERSE_COLOR" />
          </marker>
          <marker id="mt-c-loss" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" :fill="DIR_LOSS_COLOR" />
          </marker>
        </defs>

        <!-- 相邻双向通道 -->
        <g v-for="l in CHAIN.links.filter((x) => x.isAdjacent)" :key="'cl-' + l.key" class="mt-ch">
          <template v-if="l.downFlow">
            <line :x1="l.cx - 8" :y1="l.yTop + 4" :x2="l.cx - 8" :y2="l.yBot - 10"
              :stroke="l.downFlow.color" stroke-width="2.2"
              :marker-end="l.downFlow.lost > 0 ? 'url(#mt-c-loss)' : (l.downFlow.dir === 'forward' ? 'url(#mt-c-fwd)' : 'url(#mt-c-rev)')" />
            <g class="mt-clickable" @click="pickFlow(l.downFlow, l)">
              <rect :x="l.cx - 220" :y="l.yTop + 26" width="202" height="24" rx="5"
                class="mt-tag-bg" :style="{ stroke: l.downFlow.color }" />
              <text :x="l.cx - 24" :y="l.yTop + 42" text-anchor="end" class="mt-tag-txt"
                :style="{ fill: l.downFlow.color }">
                ↓ {{ l.downFlow.label }}
              </text>
            </g>
          </template>
          <template v-else>
            <text :x="l.cx - 24" :y="l.yTop + 42" text-anchor="end" class="mt-tag-warn">
              ↓ {{ missingFlowLabel() }}
            </text>
          </template>

          <template v-if="l.upFlow">
            <line :x1="l.cx + 8" :y1="l.yBot - 4" :x2="l.cx + 8" :y2="l.yTop + 10"
              :stroke="l.upFlow.color" stroke-width="2.2"
              :marker-end="l.upFlow.lost > 0 ? 'url(#mt-c-loss)' : (l.upFlow.dir === 'forward' ? 'url(#mt-c-fwd)' : 'url(#mt-c-rev)')" />
            <g class="mt-clickable" @click="pickFlow(l.upFlow, l)">
              <rect :x="l.cx + 18" :y="l.yTop + 54" width="202" height="24" rx="5"
                class="mt-tag-bg" :style="{ stroke: l.upFlow.color }" />
              <text :x="l.cx + 24" :y="l.yTop + 70" text-anchor="start" class="mt-tag-txt"
                :style="{ fill: l.upFlow.color }">
                ↑ {{ l.upFlow.label }}
              </text>
            </g>
          </template>
          <template v-else>
            <text :x="l.cx + 24" :y="l.yTop + 70" text-anchor="start" class="mt-tag-warn">
              ↑ {{ missingFlowLabel() }}
            </text>
          </template>

          <g v-for="(r, ri) in l.rtcps" :key="'crtcp-' + ri">
            <rect :x="l.cx - 148" :y="l.yBot - 26" width="296" height="20" rx="10"
              class="mt-rtcp-bg" :style="{ stroke: r.color }" />
            <text :x="l.cx" :y="l.yBot - 12" text-anchor="middle" class="mt-rtcp-txt"
              :style="{ fill: r.color }">
              {{ r.label }}
            </text>
          </g>
        </g>

        <!-- 节点卡片 -->
        <g v-for="n in CHAIN.nodes" :key="'cn-' + n.node.id" class="mt-box">
          <rect :x="n.x" :y="n.y" :width="n.w" :height="n.h" rx="10" :class="{ 'mt-prob-rect': n.node.problem }" />
          <text :x="n.cx" :y="n.y + 24" text-anchor="middle" class="mt-title">
            {{ n.node.id }}（{{ shortIP(n.node.ips[0]) }}）
          </text>
          <text :x="n.cx" :y="n.y + 42" text-anchor="middle" class="mt-role">
            {{ roleLabel(n.node.role) }} · {{ n.node.ips.join(', ') }}
          </text>
          <text :x="n.cx" :y="n.y + 64" text-anchor="middle" class="mt-mono">
            RTP {{ portSummary(n.ports, n.node.ips).rtpText }}  ·  RTCP {{ portSummary(n.ports, n.node.ips).rtcpText }}
          </text>
        </g>
      </svg>

      <!-- 点击流向后的明细条 -->
      <div v-if="selected" class="mt-detail">
        <div class="mt-detail-head">
          <span class="mt-detail-badge" :style="{ background: selected.flow.color }">
            {{ selected.flow.dir === 'forward' ? 'A→B 正向流' : 'B→A 反向流' }}
          </span>
          <strong class="mono">
            {{ selected.flow.srcNode.id }} ({{ selected.flow.srcIP }}:{{ selected.flow.srcPort }})
            →
            {{ selected.flow.dstNode.id }} ({{ selected.flow.dstIP }}:{{ selected.flow.dstPort }})
          </strong>
          <button type="button" class="mt-close" @click="selected = null">关闭</button>
        </div>
        <div class="mt-detail-grid">
          <span>SSRC：<b class="mono">{{ selected.flow.ssrc }}</b></span>
          <span>包数：<b>{{ selected.flow.packets }}</b></span>
          <span>丢包：<b :style="{ color: selected.flow.lost > 0 ? '#d92d20' : '' }">{{ selected.flow.lost }}</b></span>
          <span>乱序：<b>{{ selected.flow.reordered }}</b></span>
          <span>抖动：<b>{{ Math.round(selected.flow.maxJitterMs * 10) / 10 }} ms</b>（均 {{ Math.round(selected.flow.avgJitterMs * 10) / 10 }} ms）</span>
          <span>采集点：<b>{{ selected.flow.hopStats.map((h) => `${h.hop}(${h.packets}包)`).join(' / ') || '—' }}</b></span>
        </div>
        <div v-if="selected.ch && selected.ch.rtcps && selected.ch.rtcps.length" class="mt-detail-rtcp">
          关联 RTCP：
          <span v-for="(r, i) in selected.ch.rtcps" :key="'dr-' + i" class="mono" :style="{ color: r.color }">
            {{ r.srcIP }}:{{ r.srcPort }} → {{ r.dstIP }}:{{ r.dstPort }} · {{ r.packets }}包{{ r.lost ? ` · 丢${r.lost}` : '' }}
          </span>
        </div>
      </div>
    </template>
  </div>
</template>

<style scoped>
.mt-wrap { width: 100%; }
.mt-empty { padding: 24px; text-align: center; color: var(--text-2, #64748b); font-size: 13px; }
.mt-legend {
  display: flex; flex-wrap: wrap; align-items: center; gap: 14px;
  padding: 8px 12px; margin-bottom: 8px;
  background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px;
  font-size: 12px; color: #334155;
}
.mt-leg-item { display: inline-flex; align-items: center; gap: 6px; }
.mt-swatch { display: inline-block; width: 16px; height: 3px; border-radius: 2px; }
.mt-swatch-dash { background: repeating-linear-gradient(90deg, #475569 0 5px, transparent 5px 8px); }
.mt-stat { margin-left: auto; color: #64748b; font-size: 12px; }
.mt-svg { width: 100%; height: auto; display: block; background: #fcfdff; border: 1px solid #e2e8f0; border-radius: 10px; }

.mt-box rect { fill: #ffffff; stroke: #94a3b8; stroke-width: 1.5; }
.mt-box-b2bua rect:first-child { fill: #f8fbff; stroke: #5b7bb4; }
.mt-box-relay rect:first-child { fill: #f9fafb; stroke: #0d9488; }
.mt-box-nat rect:first-child { fill: #fffbeb; stroke: #d97706; }
.mt-box-ep rect:first-child { fill: #ffffff; stroke: #475569; }
.mt-prob-rect { stroke: #d92d20 !important; stroke-width: 2.4 !important; fill: #fef2f2 !important; }
.mt-subbox { fill: #ffffff !important; stroke: #cbd5e1 !important; stroke-width: 1.2 !important; }

.mt-title { font: 700 13.5px system-ui, -apple-system, sans-serif; fill: #0f172a; letter-spacing: 0.4px; }
.mt-role { font: 600 10.5px ui-monospace, monospace; fill: #64748b; }
.mt-subtitle { font: 600 12px system-ui, -apple-system, sans-serif; fill: #334155; }
.mt-mono { font: 600 11.5px ui-monospace, SFMono-Regular, Menlo, monospace; fill: #1e293b; white-space: pre; }
.mt-mono-muted { font: 500 11px ui-monospace, SFMono-Regular, Menlo, monospace; fill: #64748b; white-space: pre; }
.mt-hint { font: 500 10.5px system-ui, -apple-system, sans-serif; fill: #64748b; }
.mt-bridge-pill { fill: #f1f5f9; stroke: #cbd5e1; stroke-width: 1; }
.mt-bridge-text { font: 600 11px system-ui, -apple-system, sans-serif; fill: #334155; }
.mt-tag-bg { fill: #ffffff; stroke-width: 1.3; }
.mt-tag-txt { font: 600 10.5px ui-monospace, SFMono-Regular, Menlo, monospace; }
.mt-tag-warn { font: 600 10.5px system-ui, sans-serif; fill: #d97706; }
.mt-rtcp-bg { fill: #f8fafc; stroke-width: 1; }
.mt-rtcp-txt { font: 500 10px ui-monospace, SFMono-Regular, Menlo, monospace; }
.mt-clickable { cursor: pointer; }
.mt-clickable:hover .mt-tag-bg { fill: #f1f5f9; stroke-width: 2; }

.mt-detail {
  margin-top: 10px; padding: 10px 14px;
  background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px;
  font-size: 12.5px; color: #1e293b;
}
.mt-detail-head { display: flex; align-items: center; gap: 10px; margin-bottom: 6px; }
.mt-detail-badge { color: #fff; padding: 2px 8px; border-radius: 4px; font-size: 11.5px; font-weight: 600; }
.mt-close {
  margin-left: auto; border: 1px solid #cbd5e1; background: #fff; color: #475569;
  border-radius: 4px; padding: 2px 8px; font-size: 11.5px; cursor: pointer;
}
.mt-detail-grid { display: flex; flex-wrap: wrap; gap: 6px 18px; color: #475569; }
.mt-detail-rtcp { margin-top: 6px; padding-top: 6px; border-top: 1px dashed #cbd5e1; color: #475569; display: flex; gap: 10px; flex-wrap: wrap; }
</style>
