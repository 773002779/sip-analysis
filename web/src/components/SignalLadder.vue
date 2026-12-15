<script setup>
// SignalLadder：信令时序图——X 轴为组件列、Y 轴为相对时间（向下为晚），
// 每条跨组件观测一支箭头（标签为 Method/Status）。数据来自详情 API 的
// sequence 字段（columns/events/durationMs），事件天然去重（发送方自己的
// 采集点不产出事件）。
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import * as echarts from 'echarts'

const props = defineProps({ seq: { type: Object, required: true } })
const el = ref(null)
let chart = null

function render() {
  if (!chart || !props.seq) return
  const s = props.seq
  const cols = s.columns || []
  const events = s.events || []
  const colIndex = {}
  cols.forEach((c, i) => { colIndex[c] = i })

  chart.setOption({
    animation: false,
    tooltip: {
      trigger: 'item',
      formatter: (p) => {
        const e = events[p.dataIndex]
        if (!e) return ''
        return `${e.label} ${e.from} → ${e.to}<br/>+${e.relMs}ms hop=${e.hop}` +
          (e.problem ? '<br/>⚠ 问题链路' : '')
      },
    },
    grid: { left: 70, right: 30, top: 20, bottom: 30 },
    xAxis: { type: 'category', data: cols, boundaryGap: true },
    yAxis: { type: 'value', inverse: true, name: 'ms', min: 0,
      max: Math.max(s.durationMs || 0, 1) },
    series: [{
      type: 'custom',
      coordinateSystem: 'cartesian2d',
      data: events.map((e) => [colIndex[e.from] ?? 0, e.relMs]),
      renderItem: (params, api) => {
        const e = events[params.dataIndex]
        const [x1, y1] = api.coord([colIndex[e.from] ?? 0, e.relMs])
        const [x2] = api.coord([colIndex[e.to] ?? 0, e.relMs])
        const color = e.problem ? '#d33' : (e.request ? '#5470c6' : '#91cc75')
        const mid = (x1 + x2) / 2
        const dir = x2 >= x1 ? 1 : -1
        return {
          type: 'group',
          children: [
            { type: 'line', shape: { x1, y1, x2, y2: y1 },
              style: { stroke: color, lineWidth: 2 } },
            { type: 'polygon',
              shape: {
                points: dir > 0
                  ? [[x2 - 8, y1 - 4], [x2, y1], [x2 - 8, y1 + 4]]
                  : [[x2 + 8, y1 - 4], [x2, y1], [x2 + 8, y1 + 4]],
              },
              style: { fill: color } },
            { type: 'text',
              style: { text: e.label, x: mid, y: y1 - 7, fill: color, fontSize: 10,
                align: 'center' } },
          ],
        }
      },
    }],
  }, true)
}

onMounted(() => {
  chart = echarts.init(el.value)
  render()
})
watch(() => props.seq, render)
onBeforeUnmount(() => chart && chart.dispose())
</script>

<template>
  <div ref="el" style="width: 100%; height: 360px"></div>
</template>
