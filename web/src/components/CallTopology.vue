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
