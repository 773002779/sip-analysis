<script setup>
import { computed, onMounted, ref } from 'vue'
import { analyzeCall, callDetail } from '../api'
import LadderChart from '../components/LadderChart.vue'
import RawModal from '../components/RawModal.vue'
import RootCausePanel from '../components/RootCausePanel.vue'

const props = defineProps({ id: String })
const emit = defineEmits(['back'])
const data = ref(null)
const msg = ref('') // 顶部操作提示（AI 入队/反馈结果）
const ladderOpen = ref(true) // 「信令拓扑（时间流）」主视图默认展开
const topoTab = ref('sig') // 拓扑页签：sig=信令时间流 | media=媒体路径（A/B 腿）
const modalRow = ref(null) // 时序表弹框中的报文行；null 表示关闭

// ladder 点击消息 → 复用时序表的 RawModal 展示原文。
function pickLadder({ kind, e }) {
  if (kind !== 'sig') return
  const row = seq.value.find((m) => m.raw && m.raw === e.raw && m.rel === e.relMs)
  if (row) modalRow.value = row
}

async function load() { data.value = await callDetail(props.id) }
onMounted(load)

// B2BUA 组信息传给 ladder：members 按起始时间升序（A 腿先建立）——媒体带
// 的 A腿/B腿 徽标按这个顺序判定（M9）。单通话（无组）传 null。
const groupInfo = computed(() => {
  const g = data.value?.group
  if (!g || !g.members || g.members.length < 2) return null
  const byStart = new Map((g.calls || []).map((c) => [c.CallID, c.StartedAt || 0]))
  const members = [...g.members].sort((a, b) => (byStart.get(a) || 0) - (byStart.get(b) || 0))
  return { groupId: g.groupId, members }
})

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

    <!-- 拓扑（时间流，sngrep 风格）：页签分信令图与媒体图。信令 = 组件泳道
         （发起方→接收方）+ 消息自上而下按时间排布；媒体 = A腿/B腿 分组泳道
         （B2BUA 组），点击信令消息弹原文。 -->
    <div class="card">
      <h3 class="card-toggle" :aria-expanded="ladderOpen" @click="ladderOpen = !ladderOpen">
        <span>通话拓扑<span class="meta" style="margin-left:8px;font-weight:400">sngrep 风格：上→下为时间先后</span></span>
        <span class="toggle-hint">{{ ladderOpen ? '收起 ▾' : '展开 ▸' }}</span>
      </h3>
      <div v-if="ladderOpen">
        <div class="topo-tabs">
          <button class="topo-tab" :class="{ active: topoTab === 'sig' }" @click="topoTab = 'sig'">信令时间流</button>
          <button class="topo-tab" :class="{ active: topoTab === 'media' }" @click="topoTab = 'media'">
            媒体路径{{ groupInfo ? '（A/B 腿）' : '' }}
          </button>
          <span class="meta" style="margin-left:12px" v-if="topoTab === 'sig'">实线箭头=信令 · 标签在线中点（白底）· 点击消息看原文</span>
          <span class="meta" style="margin-left:12px" v-else>虚线=媒体流 · <span style="color:#0e9f6e">A 腿绿</span> / <span style="color:#7c3aed">B 腿紫</span> · 红=有丢包 · 标签显示 端口/包数/丢包/抖动</span>
        </div>
        <template v-if="seq.length || (data.streams || []).length">
          <LadderChart v-if="topoTab === 'sig' && seq.length" :topo="data.topology" :msgs="data.msgs || []"
            :streams="data.streams || []" :group="groupInfo" mode="sig" @pick="pickLadder" />
          <LadderChart v-else-if="topoTab === 'media' && (data.streams || []).length"
            :topo="data.topology" :streams="data.streams || []" :group="groupInfo" mode="media" />
          <p v-else class="empty">{{ topoTab === 'sig' ? '无信令观测' : '无媒体流观测' }}</p>
        </template>
        <p v-else class="empty">无信令/媒体观测</p>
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

<style scoped>
.topo-tabs { display: flex; align-items: center; gap: 8px; margin-bottom: 10px; }
.topo-tab {
  border: 1px solid var(--border); background: var(--bg, #fff); color: var(--text-2);
  padding: 4px 14px; border-radius: 6px 6px 0 0; cursor: pointer; font-size: 13px;
}
.topo-tab.active { background: var(--primary); color: #fff; border-color: var(--primary); font-weight: 600; }
</style>
