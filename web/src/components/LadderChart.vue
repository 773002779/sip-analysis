<script setup>
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import * as echarts from 'echarts'
import { buildLadder, buildMediaLanes } from '../ladderModel.js'

// LadderChart.vue：梯形图渲染（sngrep/Homer 风格，ECharts custom series 自绘）。
// mode='sig'（默认）：信令主图——列 = 组件泳道（发起方→接收方序），行 = 时间序
//   信令行；实线箭头 + 方法/状态色卡 + Δt。
// mode='media'：媒体页签区——A腿/B腿 分组泳道，每条流一条双向箭头 + 统计标签；
//   分组标题（A 腿绿/B 腿紫）画在区块左上。媒体不与信令互插（M9.1）。
// 点击信令行/媒体流向上 emit('pick')。
//
// 实现注意：
//   - echarts 6 的 custom series 在 coordinateSystem:'none' 下 api.coord 不是
//     函数（调用即抛错，整图空白——be337e9 空梯形图根因）：renderItem 全部
//     直接用像素坐标，不经 api.coord；
//   - 行标签一律带白底（backgroundColor）再画在线上：先线后字 + 底色，
//     字不再与线/对侧字互相穿透（M9.1「字压线」修复）。
const props = defineProps({
  topo: { type: Object, default: () => ({}) },
  msgs: { type: Array, default: () => [] },
  streams: { type: Array, default: () => [] },
  mode: { type: String, default: 'sig' }, // 'sig' | 'media'
  compact: { type: Boolean, default: false },
  // B2BUA 组：{groupId, members:[callID...]}（members 按起始时间升序）；null=单通话。
  group: { type: Object, default: null },
})
const emit = defineEmits(['pick'])

const el = ref(null)
let chart = null
let ro = null

// tagOpts 生成线上标签的文字样式：白底圆角胶囊 + 1px 浅描边，压线不透。
function tagStyle(text, x, y, fill, opts = {}) {
  return {
    text, x, y,
    textAlign: opts.align || 'center', textBaseline: opts.baseline || 'middle',
    fill, font: opts.font || '600 11.5px ui-monospace,monospace',
    backgroundColor: '#ffffff', padding: [2, 5, 2, 5], borderRadius: 4,
    borderColor: 'rgba(148,163,184,0.35)', borderWidth: 1,
  }
}

function render() {
  if (!chart || !el.value) return
  const isMedia = props.mode === 'media'
  const m = isMedia
    ? buildMediaLanes(props.topo, props.streams, { group: props.group })
    : buildLadder(props.topo, props.msgs, props.streams, { compact: props.compact, group: props.group })
  const avail = el.value.clientWidth || 1080
  // 画布高度不能依赖容器（容器高度由本组件决定，初始为 0）：
  // 外层 div 用 :style 显式给高，ECharts init 前后都成立。
  el.value.style.height = m.height + 'px'

  // ---- custom series 用一个 dataset：renderItem 按 value[0] kind 分支画 ----
  const data = []
  if (isMedia) {
    m.groups.forEach((g, gi) => {
      g.lanes.forEach((l, li) => data.push([1, `${gi}-${li}`, { ...l, group: g }]))
    })
    m.colInfo.forEach((c, i) => data.push([2, i, c]))
  } else {
    m.sigEvents.forEach((e, i) => data.push([0, i, e]))
    m.colInfo.forEach((c, i) => data.push([2, i, c]))
  }

  const option = {
    width: Math.max(m.width, avail),
    height: m.height,
    animation: false,
    series: [{
      type: 'custom',
      coordinateSystem: 'none',
      // 像素直绘（不用 api.coord，见头注释）；坐标即 ladderModel 产出的画布坐标。
      renderItem: (params) => {
        const [kind, , e] = data[params.dataIndex]
        if (kind === 2) {
          // ---- 列卡片（信令/媒体共用）：名 + IP，problem 红框 ----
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
        if (isMedia) {
          // ---- 媒体流（页签区）：腿分组标题 + 双向虚线箭头 + 带底色标签 ----
          // 列卡片（kind 2）已在上方统一处理：媒体图与信令图共用组件泳道。
          const g = e.group
          const items = []
          if (e.first) { // 组内第一条流时画组标题
            items.push({
              type: 'text', style: {
                text: g.title, x: 8, y: e.y - 14, textAlign: 'left', textBaseline: 'middle',
                fill: g.color, font: '600 12px sans-serif',
              },
            })
          }
          const y = e.y
          const sgn = e.x2 >= e.x1 ? 1 : -1
          const L = Math.min(Math.abs(e.x2 - e.x1) || 1, Math.max(Math.abs(e.x2 - e.x1) - 24, 24))
          const midX = (e.x1 + e.x2) / 2
          items.push({
            type: 'line', shape: { x1: e.x1, y1: y, x2: e.x2, y2: y },
            style: { fill: null, stroke: e.color, lineWidth: 1.8, lineDash: [5, 3] },
          }, {
            type: 'polygon', shape: { points: [[e.x2, y], [e.x2 - sgn * 7, y - 4], [e.x2 - sgn * 7, y + 4]] },
            style: { fill: e.color },
          }, {
            type: 'polygon', shape: { points: [[e.x1, y], [e.x1 + sgn * 7, y - 4], [e.x1 + sgn * 7, y + 4]] },
            style: { fill: 'rgba(0,0,0,0)', stroke: e.color, lineWidth: 1.2 },
          })
          // 标签带白底居中放线上（压线修复）。
          items.push({
            type: 'text', style: tagStyle(e.label, midX, y, e.color,
              { font: (e.leg ? '600 ' : '') + '10.5px sans-serif' }),
            onclick: () => emit('pick', { kind: 'media', e }),
          })
          return { type: 'group', children: items }
        }
        // ---- 信令行：整段箭头（发起泳道 → 目标泳道）+ 方法/状态（白底胶囊） + Δt ----
        const x1 = e.x1, x2 = e.x2, y = e.y
        const sgn = x2 >= x1 ? 1 : -1
        const pad = Math.min(8, Math.abs(x2 - x1) / 4)
        const ax1 = x1 + sgn * pad
        const ax2 = x2 - sgn * pad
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
        const tagText = e.displayLabel || e.label
        const tagFill = e.leg === 'A' ? '#0e9f6e' : (e.leg === 'B' ? '#7c3aed' : e.color)
        // 标签画在线的中点上（白底胶囊）：先线后字，字压线但线不透字。
        children.push({
          type: 'text', style: tagStyle(tagText, midX, y, tagFill),
        })
        if (!props.compact && e.dtMs > 0) {
          const leftX = Math.min(ax1, ax2)
          children.push({
            type: 'text', style: {
              text: `+${e.dtMs}ms`, x: leftX + 8, y: y + 13, textAlign: 'left',
              fill: '#64748b', font: '9.5px ui-monospace,monospace',
              backgroundColor: '#ffffff', padding: [1, 3, 1, 3], borderRadius: 3,
            },
          })
        }
        return {
          type: 'group', children,
          onclick: () => emit('pick', { kind: 'sig', e }),
        }
      },
      data,
    }],
  }
  chart.setOption(option, true)
}

onMounted(() => {
  // 初始化前先给定高度：容器 0 高时 ECharts 会按 0 画布初始化（zrender 布局塌陷）。
  const m0 = props.mode === 'media'
    ? buildMediaLanes(props.topo, props.streams, { group: props.group })
    : buildLadder(props.topo, props.msgs, props.streams, { compact: props.compact, group: props.group })
  el.value.style.height = Math.max(m0.height, 80) + 'px'
  chart = echarts.init(el.value)
  render()
  ro = new ResizeObserver(() => render())
  ro.observe(el.value)
})
onBeforeUnmount(() => { ro && ro.disconnect(); chart && chart.dispose() })
watch(() => [props.msgs, props.streams, props.topo, props.mode, props.compact, props.group], render, { deep: true })
</script>

<template>
  <div ref="el" class="ladder" style="min-height: 80px" />
</template>

<style scoped>
.ladder { width: 100%; overflow-x: auto; }
</style>
