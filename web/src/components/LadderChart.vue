<script setup>
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import * as echarts from 'echarts'
import { buildLadder } from '../ladderModel.js'

// LadderChart.vue：信令梯形图渲染（sngrep/Homer 风格，ECharts custom series 自绘）。
// 列 = 组件泳道（topology.order），行 = 时间序信令行 + 媒体泳道带；
// 实线箭头=信令、点线带=媒体；方法/状态按 Homer 色卡着色；Δt 逐行标注；
// B2BUA 组通话媒体带带 A腿/B腿 徽标并按腿着色（M9）。
// 数据口径见 ladderModel.js 头注释；点击信令行/媒体带向上 emit('pick')。
//
// 实现注意（M9 修复）：echarts 6 的 custom series 在 coordinateSystem:'none'
// 下 api.coord 不是函数（调用即抛错，整图空白——be337e9 上线后的空梯形图根因）。
// 本组件的 renderItem 全部直接用像素坐标，不经 api.coord。
const props = defineProps({
  topo: { type: Object, default: () => ({}) },
  msgs: { type: Array, default: () => [] },
  streams: { type: Array, default: () => [] },
  compact: { type: Boolean, default: false },
  // B2BUA 组：{groupId, members:[callID...]}（members 按起始时间升序）；null=单通话。
  group: { type: Object, default: null },
})
const emit = defineEmits(['pick'])

const el = ref(null)
let chart = null
let ro = null
let model = null // 最近一次视图模型（容器高度由它决定）

function render() {
  if (!chart || !el.value) return
  const m = buildLadder(props.topo, props.msgs, props.streams,
    { compact: props.compact, group: props.group })
  const avail = el.value.clientWidth || 1080
  model = m
  // 画布高度不能依赖容器（容器高度由本组件决定，初始为 0）：
  // 外层 div 用 :style 显式给高，ECharts init 前后都成立。
  el.value.style.height = m.height + 'px'

  // ---- custom series 用一个 dataset：renderItem 按 value[0] kind 分支画 ----
  const data = []
  m.sigEvents.forEach((e, i) => data.push([0, i, e]))
  m.mediaBands.forEach((b, i) => data.push([1, i, b]))
  m.colInfo.forEach((c, i) => data.push([2, i, c]))

  const arrowLen = Math.max(28, Math.min(90, (avail - 168) / Math.max(m.cols.length - 1, 1) * 0.42))

  const option = {
    width: Math.max(m.width, avail),
    height: m.height,
    animation: false,
    series: [{
      type: 'custom',
      coordinateSystem: 'none',
      // 像素直绘（不用 api.coord，见头注释）；坐标即 ladderModel 产出的画布坐标。
      renderItem: (params) => {
        const [kind, i, e] = data[params.dataIndex]
        if (kind === 2) {
          // ---- 列卡片：名 + IP，problem 红框；底部角色小字 ----
          const x = e.x, y = 0
          const w = 128, h = 44
          const children = [{
            type: 'rect', shape: { x: x - w / 2, y: 6, width: w, height: h, r: 8 },
            style: {
              fill: e.problem ? '#fdecea' : '#ffffff',
              stroke: e.problem ? '#d92d20' : '#5b7bb4', lineWidth: e.problem ? 2.5 : 1.5,
              shadowBlur: e.problem ? 6 : 0, shadowColor: 'rgba(217,45,32,0.4)',
            },
          }, {
            type: 'text', style: {
              text: e.id, x, y: 6 + 15, textAlign: 'center', fill: e.problem ? '#b42318' : '#1f2937',
              font: '600 13px sans-serif',
            },
          }, {
            type: 'text', style: {
              text: (e.ips && e.ips[0]) || e.role || '', x, y: 6 + 32, textAlign: 'center',
              fill: '#64748b', font: '10px sans-serif',
            },
          }]
          // 泳道垂线：从卡片底到画布底，虚线（Homer dotted 网格线语义）
          children.push({
            type: 'rect', shape: { x: x - 0.5, y: 6 + h + 6, width: 1, height: m.height - h - 20 },
            style: { fill: 'rgba(148,163,184,0.35)' },
          })
          return { type: 'group', children }
        }
        if (kind === 0) {
          // ---- 信令行：箭头 + 方法/状态（色卡） + Δt ----
          const x1 = e.x1, x2 = e.x2, y = e.y
          const L = Math.min(arrowLen, Math.abs(x2 - x1) || 1)
          const sgn = x2 >= x1 ? 1 : -1
          const ax1 = x1, ax2 = x1 + sgn * L
          const children = []
          if (e.selfLoop) {
            // 同列自环：右侧小弧（Homer radial-arrow 语义）
            children.push({
              type: 'bezierCurve', shape: {
                x1: ax1, y1: y, x2: ax1 + 34, y2: y,
                cpx1: ax1 + 26, cpy1: y - 16, cpx2: ax1 + 26, cpy2: y - 16,
              },
              style: { fill: null, stroke: e.color, lineWidth: 1.6 },
            })
            children.push({
              type: 'polygon', shape: { points: [[ax1 + 34, y], [ax1 + 28, y - 3.5], [ax1 + 28, y + 3.5]] },
              style: { fill: e.color },
            })
          } else {
            children.push({
              type: 'line', shape: { x1: ax1, y1: y, x2: ax2, y2: y },
              style: { fill: null, stroke: e.color, lineWidth: 2 },
            })
            children.push({
              type: 'polygon',
              shape: { points: [[ax2, y], [ax2 - sgn * 7, y - 4], [ax2 - sgn * 7, y + 4]] },
              style: { fill: e.color },
            })
          }
          const midX = (ax1 + ax2) / 2
          children.push({
            type: 'text', style: {
              text: e.label, x: midX, y: y - 8, textAlign: 'center',
              fill: e.color, font: '600 11.5px ui-monospace,monospace',
            },
          })
          if (!props.compact && e.dtMs > 0) {
            children.push({
              type: 'text', style: {
                text: `+${e.dtMs}ms`, x: ax1, y: y + 10, textAlign: 'left',
                fill: '#94a3b8', font: '9.5px sans-serif',
              },
            })
          }
          return {
            type: 'group', children,
            onclick: () => emit('pick', { kind: 'sig', e }),
          }
        }
        // ---- 媒体泳道带：虚线 + 箭头 + 标签（点线=媒体语义；腿徽标前置） ----
        const bx1 = e.x1, bx2 = e.x2, y = e.y
        const sgn = bx2 >= bx1 ? 1 : -1
        const len = Math.min(Math.abs(bx2 - bx1) * 0.5, 64)
        const label = e.leg ? `[${e.leg}腿] ${e.label}` : e.label
        const children = [{
          type: 'line', shape: { x1: bx1, y1: y, x2: bx1 + sgn * len, y2: y },
          style: { fill: null, stroke: e.color, lineWidth: 1.6, lineDash: [4, 3] },
        }, {
          type: 'polygon',
          shape: { points: [[bx1 + sgn * len, y], [bx1 + sgn * (len - 6), y - 3.5], [bx1 + sgn * (len - 6), y + 3.5]] },
          style: { fill: e.color },
        }, {
          type: 'text', style: {
            text: label, x: bx1 + sgn * (len + 6), y, textAlign: sgn > 0 ? 'left' : 'right',
            textBaseline: 'middle', fill: e.color,
            font: e.leg ? '600 10px sans-serif' : '10px sans-serif',
          },
        }]
        return {
          type: 'group', children,
          onclick: () => emit('pick', { kind: 'media', e }),
        }
      },
      data,
    }],
  }
  chart.setOption(option, true)
}

onMounted(() => {
  // 初始化前先给定高度：容器 0 高时 ECharts 会按 0 画布初始化（zrender 布局塌陷）。
  const m0 = buildLadder(props.topo, props.msgs, props.streams,
    { compact: props.compact, group: props.group })
  el.value.style.height = m0.height + 'px'
  chart = echarts.init(el.value)
  render()
  ro = new ResizeObserver(() => render())
  ro.observe(el.value)
})
onBeforeUnmount(() => { ro && ro.disconnect(); chart && chart.dispose() })
watch(() => [props.msgs, props.streams, props.topo, props.compact, props.group], render, { deep: true })
</script>

<template>
  <div ref="el" class="ladder" style="min-height: 120px" />
</template>

<style scoped>
.ladder { width: 100%; overflow-x: auto; }
</style>
