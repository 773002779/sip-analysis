<script setup>
import { onMounted, ref } from 'vue'
import { analyzeCall, callDetail, feedbackCall } from '../api'
import CallTopology from '../components/CallTopology.vue'
import SignalLadder from '../components/SignalLadder.vue'
import RootCausePanel from '../components/RootCausePanel.vue'

const props = defineProps({ id: String })
const emit = defineEmits(['back'])
const data = ref(null)
const msg = ref('') // 顶部操作提示（AI 入队/反馈结果）

async function load() { data.value = await callDetail(props.id) }
onMounted(load)

async function runAnalyze() {
  try {
    await analyzeCall(props.id)
    msg.value = 'AI 分析已入队，稍后刷新查看结果（约 2–5 秒）。'
    setTimeout(load, 3000)
    setTimeout(load, 8000)
  } catch (e) {
    msg.value = 'AI 分析触发失败：' + e.message
  }
}

async function runFeedback(payload) {
  try {
    const out = await feedbackCall(props.id, payload)
    payload.done(out.ruleId
      ? `已写入知识库（案例 #${out.kbId}）并生成自定义规则 ${out.ruleId}，下次同症状通话将直接命中。`
      : `已写入知识库（案例 #${out.kbId}）。`)
  } catch (e) {
    msg.value = '反馈失败：' + e.message
  }
}

// evidenceText 把 EvidenceJSON 渲染为 "type:ref, ..." 证据引用；
// 空/无效/缺省一律显示 —，单行坏数据不影响整表渲染。
function evidenceText(f) {
  if (!f || !f.EvidenceJSON) return '—'
  try {
    const ev = JSON.parse(f.EvidenceJSON)
    if (Array.isArray(ev)) {
      const text = ev
        .filter(e => e && e.type && e.ref)
        .map(e => `${e.type}:${e.ref}`)
        .join(', ')
      if (text) return text
    }
    // AI 结论的证据是 chain/evidence/next_steps 对象。
    if (ev && typeof ev === 'object' && !Array.isArray(ev)) {
      const parts = []
      if (Array.isArray(ev.evidence) && ev.evidence.length) parts.push(ev.evidence.join('；'))
      return parts[0] || '—'
    }
    return '—'
  } catch {
    return '—'
  }
}

function tsText(ms) { return ms ? new Date(ms).toLocaleTimeString() : '—' }
</script>

<template>
  <div v-if="data">
    <button @click="emit('back')">← 返回</button>
    <h2>
      {{ data.call.CallID }}（{{ data.call.From }} → {{ data.call.To }}）
      <span v-if="data.call.HasProblem" class="prob">⚠ 问题通话</span>
    </h2>
    <p v-if="data.hops && data.hops.length">hop 链：{{ data.hops.join(' → ') }}</p>
    <p v-if="msg" class="banner">{{ msg }}</p>

    <template v-if="data.group && data.group.members && data.group.members.length > 1">
      <p class="meta">B2BUA 组 {{ data.group.groupId }}（{{ data.group.members.length }} 条腿，拓扑/时序为合并视图）</p>
    </template>

    <!-- 根因面板：规则分析 + AI + 知识库 + 人工反馈 -->
    <h3>根因与诊断</h3>
    <RootCausePanel :analysis="data.analysis" :ai="data.ai" :ai-enabled="data.aiEnabled"
      :knowledge="data.knowledge" @analyze="runAnalyze" @feedback="runFeedback" />
    <p v-if="data.diagSummary" class="meta">摘要：{{ data.diagSummary }} · 根因：{{ data.call.RootCause || '—' }}</p>

    <h3>组件拓扑</h3>
    <CallTopology v-if="data.topology && data.topology.nodes && data.topology.nodes.length"
      :topo="data.topology" />
    <p v-else>无拓扑观测</p>

    <h3>信令时序（组件阶梯）</h3>
    <SignalLadder v-if="data.sequence && data.sequence.events && data.sequence.events.length"
      :seq="data.sequence" />
    <p v-else>无信令观测</p>

    <h3>诊断结论</h3>
    <table v-if="data.findings && data.findings.length">
      <tr>
        <th>规则</th><th>来源</th><th>组件段</th><th>严重度</th><th>置信度</th>
        <th>问题</th><th>结论</th><th>根因</th><th>证据</th>
      </tr>
      <tr v-for="(f, i) in data.findings" :key="'f' + i" :class="{ rowprob: f.Problem }">
        <td>{{ f.RuleID }}</td>
        <td>{{ f.Source }}</td>
        <td>{{ f.Segment || '—' }}</td>
        <td>{{ f.Severity }}</td>
        <td>{{ f.Confidence }}</td>
        <td>{{ f.Problem ? '⚠' : '' }}</td>
        <td>{{ f.Text }}</td>
        <td>{{ f.Cause || '—' }}</td>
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
      <tr>
        <th>hop</th><th>源</th><th>目的</th><th>SSRC</th><th>包数</th>
        <th>丢包</th><th>乱序</th><th>最大抖动</th><th>平均抖动</th><th>起止</th>
      </tr>
      <tr v-for="(s, i) in data.streams" :key="'s' + i">
        <td>{{ s.Hop }}</td>
        <td>{{ s.SrcIP }}:{{ s.SrcPort }}</td>
        <td>{{ s.DstIP }}:{{ s.DstPort }}</td>
        <td>{{ s.SSRC }}</td><td>{{ s.Packets }}</td><td>{{ s.Lost }}</td><td>{{ s.Reordered }}</td>
        <td>{{ s.MaxJitterMs }} ms</td><td>{{ s.AvgJitterMs }} ms</td>
        <td>{{ tsText(s.FirstTs) }} → {{ tsText(s.LastTs) }}</td>
      </tr>
    </table>
    <p v-else>无 RTP 流</p>

    <h3>信令时序（原始事件）</h3>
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
td:nth-child(3) { color: #5470c6; }
p { color: #888; }
.meta { color: #999; font-size: 12px; }
.banner { color: #5470c6; background: #f0f7ff; padding: 6px 10px; }
.prob { color: #b00; font-size: 14px; }
.rowprob td { background: #fff2f2; }
pre { background: #f6f6f6; padding: 8px; overflow-x: auto; font-size: 12px; }
</style>
