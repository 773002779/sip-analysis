<script setup>
import { onMounted, ref } from 'vue'
import { callDetail } from '../api'
const props = defineProps({ id: String })
const emit = defineEmits(['back'])
const data = ref(null)
onMounted(async () => { data.value = await callDetail(props.id) })

// evidenceText 把 EvidenceJSON 渲染为 "type:ref, ..." 证据引用；
// 空/无效/缺省一律显示 —，单行坏数据不影响整表渲染。
function evidenceText(f) {
  if (!f || !f.EvidenceJSON) return '—'
  try {
    const ev = JSON.parse(f.EvidenceJSON)
    if (!Array.isArray(ev) || ev.length === 0) return '—'
    const text = ev
      .filter(e => e && e.type && e.ref)
      .map(e => `${e.type}:${e.ref}`)
      .join(', ')
    return text || '—'
  } catch {
    return '—'
  }
}
</script>

<template>
  <div v-if="data">
    <button @click="emit('back')">← 返回</button>
    <h2>{{ data.call.CallID }}（{{ data.call.From }} → {{ data.call.To }}）</h2>
    <p v-if="data.hops && data.hops.length">hop 链：{{ data.hops.join(' → ') }}</p>
    <h3>诊断结论</h3>
    <table v-if="data.findings && data.findings.length">
      <tr><th>规则</th><th>类别</th><th>严重度</th><th>置信度</th><th>结论</th><th>证据</th></tr>
      <tr v-for="(f, i) in data.findings" :key="'f' + i">
        <td>{{ f.RuleID }}</td><td>{{ f.Category }}</td>
        <td>{{ f.Severity }}</td><td>{{ f.Confidence }}</td><td>{{ f.Text }}</td>
        <td>{{ evidenceText(f) }}</td>
      </tr>
    </table>
    <p v-else>无诊断结论</p>
    <h3>媒体腿</h3>
    <table v-if="data.legs && data.legs.length">
      <tr><th>hop</th><th>本端</th><th>对端</th><th>编解码</th><th>方向</th></tr>
      <tr v-for="(l, i) in data.legs" :key="'l' + i">
        <td>{{ l.Hop }}</td><td>{{ l.LocalEP }}</td><td>{{ l.RemoteEP }}</td><td>{{ l.Codec }}</td><td>{{ l.Direction }}</td>
      </tr>
    </table>
    <p v-else>无媒体腿</p>
    <h3>RTP 流统计</h3>
    <table v-if="data.streams && data.streams.length">
      <tr><th>hop</th><th>源</th><th>目的</th><th>SSRC</th><th>包数</th><th>丢包</th><th>乱序</th><th>最大抖动</th><th>平均抖动</th></tr>
      <tr v-for="(s, i) in data.streams" :key="'s' + i">
        <td>{{ s.Hop }}</td>
        <td>{{ s.SrcIP }}:{{ s.SrcPort }}</td>
        <td>{{ s.DstIP }}:{{ s.DstPort }}</td>
        <td>{{ s.SSRC }}</td><td>{{ s.Packets }}</td><td>{{ s.Lost }}</td><td>{{ s.Reordered }}</td>
        <td>{{ s.MaxJitterMs }} ms</td><td>{{ s.AvgJitterMs }} ms</td>
      </tr>
    </table>
    <p v-else>无 RTP 流</p>
    <h3>信令时序</h3>
    <table>
      <tr><th>hop</th><th>方向</th><th>Method/Status</th><th>时间</th></tr>
      <tr v-for="(m, i) in data.msgs" :key="i">
        <td>{{ m.Hop }}</td>
        <td>{{ m.IsRequest ? '→ 请求' : '← 响应' }}</td>
        <td>{{ m.Method || m.Status }}</td>
        <td>{{ new Date(m.Ts).toLocaleTimeString() }}</td>
      </tr>
    </table>
    <details v-for="(m, i) in data.msgs" :key="'r' + i">
      <summary>原文 #{{ i + 1 }}</summary>
      <pre>{{ m.Raw }}</pre>
    </details>
  </div>
</template>

<style scoped>
table { width: 100%; border-collapse: collapse; margin-bottom: 12px; }
td, th { border: 1px solid #ccc; padding: 4px 8px; font-size: 13px; }
p { color: #888; }
pre { background: #f6f6f6; padding: 8px; overflow-x: auto; font-size: 12px; }
</style>
