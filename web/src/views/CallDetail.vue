<script setup>
import { computed, onMounted, ref } from 'vue'
import { analyzeCall, callDetail } from '../api'
import CallTopology from '../components/CallTopology.vue'
import LadderChart from '../components/LadderChart.vue'
import RawModal from '../components/RawModal.vue'
import RootCausePanel from '../components/RootCausePanel.vue'
import { deriveTopo } from '../topoModel.js'

const props = defineProps({ id: String })
const emit = defineEmits(['back'])
const data = ref(null)
const msg = ref('') // 顶部操作提示（AI 入队/反馈结果）
const sigOpen = ref(false) // 「信令拓扑（组件图）」折叠项：ladder 已是主视图，默认收起
const mediaOpen = ref(false) // 「媒体路径（组件图）」同理
const ladderOpen = ref(true) // 「信令梯形图」主视图默认展开
const ladderDensity = ref('full') // ladder 行密度：full（带 Δt）/ compact
const modalRow = ref(null) // 时序表弹框中的报文行；null 表示关闭

// ladder 点击消息 → 复用时序表的 RawModal 展示原文。
function pickLadder({ kind, e }) {
  if (kind !== 'sig') return
  const row = seq.value.find((m) => m.raw && m.raw === e.raw && m.rel === e.relMs)
  if (row) modalRow.value = row
}

async function load() { data.value = await callDetail(props.id) }
onMounted(load)

// 两张拓扑图（信令/媒体）共用同一份 topology/streams 数据；这里先推导一次，
// 只用于各自的空态判断（对应连线为空即无观测），画图由 CallTopology 自己完成。
const derived = computed(() => (data.value ? deriveTopo(data.value.topology, data.value.streams || []) : null))
const hasTopo = computed(() => !!derived.value && derived.value.nodes.length > 0)

async function runAnalyze(symptom = '') {
  try {
    await analyzeCall(props.id, symptom)
    msg.value = symptom
      ? '已结合故障现象发起 AI 诊断，稍后刷新查看结果（约 2–5 秒）。'
      : 'AI 分析已入队，稍后刷新查看结果（约 2–5 秒）。'
    setTimeout(load, 3000)
    setTimeout(load, 8000)
  } catch (e) {
    msg.value = 'AI 分析触发失败：' + e.message
  }
}

// 时序表展示：首条消息为相对零点，逐条带 hop/方向/源→目的/方法；
// 点击行弹框展示该报文原文（带复制）。
// dst 取 agent 抓到的目的 IP:端口（M5 之前的旧数据为空，显示 —）。
const seq = computed(() => {
  const ms = data.value?.msgs || []
  if (!ms.length) return []
  const t0 = ms[0].Ts || 0
  return ms.map((m, i) => ({
    i, ts: m.Ts, rel: t0 ? m.Ts - t0 : 0,
    hop: m.Hop || '—', src: m.SrcIP || '',
    dst: m.DstIP ? `${m.DstIP}${m.DstPort ? ':' + m.DstPort : ''}` : '',
    dir: m.IsRequest ? '→ 请求' : '← 响应',
    label: m.Method || m.Status || '—', raw: m.Raw || '',
  }))
})
function openMsg(m) { modalRow.value = m }
const modalMeta = computed(() => {
  const m = modalRow.value
  if (!m) return []
  return [
    `#${m.i + 1}`,
    `采集点 ${m.hop}`,
    `${m.label}`,
    `${m.src || '—'} → ${m.dst || '—'}`,
    tsText(m.ts),
    `相对 ${m.rel} ms`,
  ]
})

// 采集覆盖面：部分采集时显式声明「结论仅覆盖已采集段」。
const coverage = computed(() => data.value?.coverage || null)
const partialCoverage = computed(() =>
  coverage.value && coverage.value.missing && coverage.value.missing.length > 0)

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

function tsText(ms) { return ms ? new Date(ms).toLocaleTimeString('zh-CN', { hour12: false }) : '—' }
</script>

<template>
  <div v-if="data">
    <p style="margin: 0 0 12px">
      <button class="btn btn-ghost" @click="emit('back')">← 返回列表</button>
    </p>

    <div class="card">
      <h3>
        {{ data.call.CallID }}
        <span v-if="data.call.HasProblem" class="pill pill-problem">⚠ 问题通话</span>
        <span v-else class="pill pill-ok">正常</span>
        <span v-if="data.call.AIStatus" class="pill pill-info" style="margin-left:8px">AI: {{ data.call.AIStatus }}</span>
      </h3>
      <p class="meta" style="font-size: 13px">
        {{ data.call.From }} → {{ data.call.To }} · 状态 {{ data.call.State }} ·
        开始 {{ tsText(data.call.StartedAt) }}
      </p>
      <p v-if="data.hops && data.hops.length" class="meta">采集点：{{ data.hops.join(' → ') }}</p>
      <p v-if="data.group && data.group.members && data.group.members.length > 1" class="meta">
        B2BUA 组 {{ data.group.groupId }}（{{ data.group.members.length }} 条腿，拓扑/结论为合并视图）
      </p>
      <p v-if="coverage && coverage.text" class="meta">采集覆盖：{{ coverage.text }}</p>
      <p v-if="partialCoverage" class="note">
        本通话未采集全链路（未采集：{{ coverage.missing.join('、') }}）——结论仅覆盖已采集段，未采集段不在判定范围。
      </p>
      <p v-if="msg" class="banner">{{ msg }}</p>
    </div>

    <!-- 根因面板：规则分析 + AI 深度诊断（匿名可用；反馈收敛到管理台） -->
    <div class="card">
      <h3>根因与诊断</h3>
      <RootCausePanel :analysis="data.analysis" :ai="data.ai" :ai-enabled="data.aiEnabled"
        :knowledge="data.knowledge" @analyze="runAnalyze" />
      <p v-if="data.diagSummary" class="meta">摘要：{{ data.diagSummary }} · 根因：{{ data.call.RootCause || '—' }}</p>
    </div>

    <!-- 信令梯形图（Homer 风格重做，M8）：组件泳道 + 时间行，信令实线/媒体点线；
         点击消息弹原文，△t 逐行标注。旧的两张拓扑图降级为折叠项（默认收起）。 -->
    <div class="card">
      <h3 class="card-toggle" :aria-expanded="ladderOpen" @click="ladderOpen = !ladderOpen">
        <span>信令梯形图</span>
        <span class="toggle-hint">{{ ladderOpen ? '收起 ▾' : '展开 ▸' }}</span>
      </h3>
      <div v-if="ladderOpen">
        <div v-if="seq.length" class="ladder-toolbar">
          <label><input type="radio" value="full" v-model="ladderDensity" /> 完整</label>
          <label><input type="radio" value="compact" v-model="ladderDensity" /> 紧凑</label>
          <span class="meta">实线=信令 · 虚线=媒体 · 点击消息看原文</span>
        </div>
        <LadderChart v-if="seq.length" :topo="data.topology" :msgs="data.msgs || []"
          :streams="data.streams || []" :compact="ladderDensity === 'compact'" @pick="pickLadder" />
        <p v-else class="empty">无信令观测</p>
      </div>
    </div>

    <!-- 拓扑分图（旧视图，降级保留）：信令与媒体各一张，共用节点布局 -->
    <div class="card">
      <h3 class="card-toggle" :aria-expanded="sigOpen" @click="sigOpen = !sigOpen">
        <span>信令拓扑（组件图）</span>
        <span class="toggle-hint">{{ sigOpen ? '收起 ▾' : '展开 ▸' }}</span>
      </h3>
      <div v-if="sigOpen">
        <CallTopology v-if="hasTopo && derived.signaling.length" :topo="data.topology"
          :streams="data.streams || []" mode="signaling" />
        <p v-else class="empty">无信令拓扑观测</p>
      </div>
    </div>

    <div class="card">
      <h3 class="card-toggle" :aria-expanded="mediaOpen" @click="mediaOpen = !mediaOpen">
        <span>媒体路径（组件图）</span>
        <span class="toggle-hint">{{ mediaOpen ? '收起 ▾' : '展开 ▸' }}</span>
      </h3>
      <div v-if="mediaOpen">
        <CallTopology v-if="hasTopo && derived.media.length" :topo="data.topology"
          :streams="data.streams || []" mode="media" />
        <p v-else class="empty">无媒体路径观测</p>
      </div>
    </div>

    <div class="card">
      <h3>信令时序<span class="meta" style="margin-left:12px">点击行弹框查看报文原文（可复制）</span></h3>
      <table class="tb" v-if="seq.length">
        <thead>
          <tr>
            <th>#</th><th>时间</th><th>相对</th><th>采集点</th>
            <th>源地址</th><th>目的地址</th><th>方向</th><th>Method/Status</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="m in seq" :key="m.i" class="clickable" @click="openMsg(m)">
            <td class="mono">{{ m.i + 1 }}</td>
            <td class="mono">{{ tsText(m.ts) }}</td>
            <td class="mono">{{ m.rel }} ms</td>
            <td>{{ m.hop }}</td>
            <td class="mono">{{ m.src || '—' }}</td>
            <td class="mono">{{ m.dst || '—' }}</td>
            <td :style="{ color: m.dir.includes('请求') ? '#2f6fed' : '#12805c' }">{{ m.dir }}</td>
            <td class="mono">{{ m.label }}</td>
          </tr>
        </tbody>
      </table>
      <p v-else class="empty">无信令观测</p>
      <RawModal v-if="modalRow" :title="`报文原文 #${modalRow.i + 1} · ${modalRow.label}`"
        :meta="modalMeta" :text="modalRow.raw" @close="modalRow = null" />
    </div>

    <div class="card">
      <h3>诊断结论</h3>
      <table class="tb" v-if="data.findings && data.findings.length">
        <thead>
          <tr>
            <th>规则</th><th>来源</th><th>组件段</th><th>严重度</th><th>置信度</th>
            <th>问题</th><th>结论</th><th>根因</th><th>证据</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(f, i) in data.findings" :key="'f' + i" :class="{ rowprob: f.Problem }">
            <td class="mono">{{ f.RuleID }}</td>
            <td>{{ f.Source }}</td>
            <td>{{ f.Segment || '—' }}</td>
            <td>{{ f.Severity }}</td>
            <td>{{ f.Confidence }}</td>
            <td><span v-if="f.Problem" class="pill pill-problem">⚠</span></td>
            <td>{{ f.Text }}</td>
            <td>{{ f.Cause || '—' }}</td>
            <td class="mono">{{ evidenceText(f) }}</td>
          </tr>
        </tbody>
      </table>
      <p v-else class="empty">无诊断结论</p>
    </div>

    <div class="card">
      <h3>媒体腿</h3>
      <table class="tb" v-if="data.legs && data.legs.length">
        <thead><tr><th>采集点</th><th>本端</th><th>对端</th><th>编解码</th><th>方向</th></tr></thead>
        <tbody>
          <tr v-for="(l, i) in data.legs" :key="'l' + i">
            <td>{{ l.Hop }}</td><td class="mono">{{ l.LocalEP }}</td><td class="mono">{{ l.RemoteEP }}</td>
            <td>{{ l.Codec }}</td><td>{{ l.Direction }}</td>
          </tr>
        </tbody>
      </table>
      <p v-else class="empty">无媒体腿</p>
    </div>

    <div class="card">
      <h3>RTP 流统计</h3>
      <table class="tb" v-if="data.streams && data.streams.length">
        <thead>
          <tr>
            <th>采集点</th><th>源</th><th>目的</th><th>SSRC</th><th>包数</th>
            <th>丢包</th><th>乱序</th><th>最大抖动</th><th>平均抖动</th><th>起止</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(s, i) in data.streams" :key="'s' + i">
            <td>{{ s.Hop }}</td>
            <td class="mono">{{ s.SrcIP }}:{{ s.SrcPort }}</td>
            <td class="mono">{{ s.DstIP }}:{{ s.DstPort }}</td>
            <td class="mono">{{ s.SSRC }}</td><td>{{ s.Packets }}</td><td>{{ s.Lost }}</td><td>{{ s.Reordered }}</td>
            <td>{{ s.MaxJitterMs }} ms</td><td>{{ s.AvgJitterMs }} ms</td>
            <td class="mono">{{ tsText(s.FirstTs) }} → {{ tsText(s.LastTs) }}</td>
          </tr>
        </tbody>
      </table>
      <p v-else class="empty">无 RTP 流</p>
    </div>
  </div>
</template>
