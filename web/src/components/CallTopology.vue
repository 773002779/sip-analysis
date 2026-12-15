<script setup>
// CallTopology：一次通话（B2BUA 组）的组件拓扑图——节点按 Order 横排，
// 信令实线、媒体虚线，问题节点/边标红。数据来自 GET /api/calls/{id} 的
// topology 字段（nodes/signaling/media/order）。
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import * as echarts from 'echarts'

const props = defineProps({ topo: { type: Object, required: true } })
const el = ref(null)
let chart = null

function render() {
  if (!chart || !props.topo) return
  const t = props.topo
  const idx = {}
  t.order.forEach((id, i) => { idx[id] = i })
  const width = Math.max(t.order.length, 1) * 170 + 80

  // 节点按 Order 定位（从左到右链路）；有问题的描红。
  const nodes = t.nodes.map((n) => ({
    id: n.id,
    name: n.id + (n.role && n.role !== 'unknown' ? `\n(${n.role})` : ''),
    x: 60 + (idx[n.id] ?? 0) * 170,
    y: n.problem ? 150 : 200,
    symbolSize: 52,
    itemStyle: n.problem ? { color: '#ffe2e2', borderColor: '#d33', borderWidth: 3 } : {},
    label: { show: true, fontSize: 12, color: n.problem ? '#b00' : '#333' },
    tooltip: {
      trigger: 'item',
      formatter: () => `${n.id} 角色=${n.role} IP=${(n.ips || []).join(',')}` +
        `${n.problem ? ' ⚠问题组件' : ''}`,
    },
  }))

  const edges = []
  for (const e of t.signaling || []) {
    edges.push({
      source: e.from, target: e.to,
      lineStyle: { color: e.problem ? '#d33' : '#5470c6', width: 2, type: 'solid', curveness: 0.08 },
      label: {
        show: true, formatter: (e.methods || []).slice(0, 4).join('/') + ` ×${e.count}`,
        fontSize: 10, color: e.problem ? '#b00' : '#5470c6',
      },
    })
  }
  for (const e of t.media || []) {
    const loss = e.packets > 0 ? ` 丢${Math.round((e.lost / e.packets) * 100)}%` : ''
    edges.push({
      source: e.from, target: e.to,
      lineStyle: { color: e.problem ? '#d33' : '#3ba272', width: 2, type: 'dashed', curveness: 0.18 },
      label: {
        show: true, formatter: `RTP ${e.packets}包${loss}`,
        fontSize: 10, color: e.problem ? '#b00' : '#3ba272',
      },
    })
  }

  chart.setOption({
    animation: false,
    grid: { left: 20, right: 20 },
    series: [{
      type: 'graph', layout: 'none',
      data: nodes, links: edges, roam: true,
      edgeSymbol: ['none', 'arrow'], edgeSymbolSize: 8,
      emphasis: { focus: 'adjacency' },
      lineStyle: { width: 2 },
    }],
  }, true)
  // graph layout:'none' 需要显式画布尺寸支撑坐标。
  chart.resize({ width, height: 320 })
}

onMounted(() => {
  chart = echarts.init(el.value)
  render()
})
watch(() => props.topo, render, { deep: false })
onBeforeUnmount(() => chart && chart.dispose())
</script>

<template>
  <div ref="el" style="width: 100%; height: 320px"></div>
</template>
