<script setup>
// RootCausePanel：根因面板——确定性规则分析（analysis）、AI 深度诊断
// （ai）、知识库命中（knowledge）三部分。
// M10 增强：
//  - 展示单次 AI 诊断 Token 消耗与项目按天/按周/按月配额状态；
//  - 达上限时明确告警并禁用触发按钮；
//  - 诊断排队/分析中禁止重复触发；
//  - 已成功诊断的通话未提供新故障现象前禁止再次诊断（必须输入非空且与上次不同的新现象）。
import { computed, ref, watch } from 'vue'
import { canTriggerDiagnose, fmtTokens } from '../adminModel'

const props = defineProps({
  analysis: { type: Object, default: null },
  ai: { type: Object, default: null },
  aiEnabled: { type: Boolean, default: false },
  knowledge: { type: Array, default: () => [] },
  analyzeErr: { type: String, default: '' },
  submitting: { type: Boolean, default: false },
})
const emit = defineEmits(['analyze'])

const symptom = ref('')
const showRediagnose = ref(false)
const showRaw = ref(false)

const primary = computed(() => props.analysis?.primary || null)
const aiResult = computed(() => props.ai?.result || null)
const aiStatus = computed(() => props.ai?.status || '')
const aiError = computed(() => (props.ai?.error || '').trim())
const aiUsage = computed(() => props.ai?.usage || null)
const aiQuota = computed(() => props.ai?.quota || null)
const rawOutput = computed(() => (props.ai?.rawOutput || '').trim())
const isBusy = computed(() => aiStatus.value === 'queued' || aiStatus.value === 'running' || props.submitting)
const alreadyDone = computed(() => aiStatus.value === 'done' || !!aiResult.value)
const gate = computed(() => canTriggerDiagnose(props.ai, props.aiEnabled, symptom.value))
const hasAnyLimit = computed(() => !!(
  aiQuota.value && (aiQuota.value.limitDay > 0 || aiQuota.value.limitWeek > 0 || aiQuota.value.limitMonth > 0)
))

// 切换通话时重置输入与展开态
watch(() => props.ai?.lastSymptom, () => {
  symptom.value = ''
  showRediagnose.value = false
})

function statusLabel(st) {
  switch (st) {
    case 'queued': return '排队中'
    case 'running': return '诊断中'
    case 'done': return '已完成'
    case 'error': return '失败'
    default: return st
  }
}

function analyze() {
  if (!gate.value.allowed || isBusy.value) return
  emit('analyze', symptom.value.trim())
  symptom.value = ''
  showRediagnose.value = false
}
</script>

<template>
  <div class="rc">
    <!-- 知识库命中：同类症状的历史结论（覆盖度评估也会因此跳过 AI） -->
    <section v-if="knowledge && knowledge.length" class="kb">
      <h4>知识库命中（{{ knowledge.length }} 条同类案例）</h4>
      <div v-for="k in knowledge" :key="k.id" class="kb-item">
        <b>{{ k.rootCause }}</b>
        <span v-if="k.segment" class="seg">（{{ k.segment }}）</span>
        <span class="meta">命中 {{ k.hitCount }} 次 · 来自通话 {{ k.sourceCall }}</span>
        <p v-if="k.notes" class="notes">{{ k.notes }}</p>
      </div>
    </section>

    <!-- 确定性根因分析（规则现象 → 因果链/下一步） -->
    <section v-if="primary">
      <h4>根因分析（规则）</h4>
      <p class="title">
        {{ primary.title }}
        <span v-if="primary.segment" class="seg">{{ primary.segment }}</span>
        <span class="conf">置信度 {{ primary.confidence }}</span>
      </p>
      <p class="cause">{{ primary.cause }}</p>
      <ol v-if="primary.chain && primary.chain.length" class="chain">
        <li v-for="(c, i) in primary.chain" :key="i">{{ c }}</li>
      </ol>
      <ul v-if="primary.nextSteps && primary.nextSteps.length" class="steps">
        <li v-for="(s, i) in primary.nextSteps" :key="i">{{ s }}</li>
      </ul>
    </section>
    <p v-else class="empty">规则未定位到根因——可触发 AI 深度诊断推测；根因确认后请在管理台「通话反馈」写入知识库</p>

    <!-- AI 深度诊断结果 -->
    <section v-if="aiResult">
      <h4>AI 深度诊断</h4>
      <p class="title">{{ aiResult.root_cause }}
        <span v-if="aiResult.segment" class="seg">{{ aiResult.segment }}</span>
        <span class="conf">置信度 {{ aiResult.confidence }}</span>
      </p>
      <ol v-if="aiResult.chain && aiResult.chain.length" class="chain">
        <li v-for="(c, i) in aiResult.chain" :key="i">{{ c }}</li>
      </ol>
      <ul v-if="aiResult.next_steps && aiResult.next_steps.length" class="steps">
        <li v-for="(s, i) in aiResult.next_steps" :key="i">{{ s }}</li>
      </ul>
    </section>

    <!-- 诊断中实时状态（排队/分析中禁止重复提交） -->
    <p v-if="isBusy" class="ai-busy">
      ⏳ {{ aiStatus === 'running' ? 'AI 正在深度分析中，请等待当前结果完成（期间不允许再次诊断）…' : 'AI 诊断已入队排队中，请等待当前结果完成（期间不允许再次诊断）…' }}
    </p>

    <!-- 失败报错透传 -->
    <p v-else-if="aiStatus === 'error' && aiError" class="ai-err">
      AI 诊断失败：{{ aiError }}
      <span class="ai-err-hint">——请检查管理台「项目参数」的接口地址/接口格式/模型/Key 或 Token 上限设置</span>
    </p>
    <p v-else-if="aiStatus && !aiResult" class="empty">AI 状态：{{ statusLabel(aiStatus) }}</p>

    <!-- 原始输出（M12）：截断/续写各轮全文，排查「输出在哪断的」 -->
    <div v-if="rawOutput" class="raw-out">
      <button class="btn btn-ghost btn-sm" type="button" @click="showRaw = !showRaw">
        {{ showRaw ? '收起原始输出' : '查看原始输出' }}
      </button>
      <pre v-if="showRaw" class="raw-pre">{{ rawOutput }}</pre>
    </div>

    <!-- 单次诊断 Token 消耗 + 项目配额摘要 -->
    <div v-if="(aiUsage && aiUsage.totalTokens > 0) || (aiQuota && (hasAnyLimit || aiQuota.exceeded))" class="ai-usage-bar">
      <span v-if="aiUsage && aiUsage.totalTokens > 0">
        本次 AI 用量：输入 <b>{{ fmtTokens(aiUsage.promptTokens) }}</b> · 输出 <b>{{ fmtTokens(aiUsage.completionTokens) }}</b> · 合计 <b>{{ fmtTokens(aiUsage.totalTokens) }}</b> tokens
        <span v-if="ai?.model" class="meta">（{{ ai.model }}）</span>
      </span>
      <span v-if="aiQuota && hasAnyLimit" class="quota-inline">
        <template v-if="aiQuota.limitDay > 0">今日 {{ fmtTokens(aiQuota.day?.totalTokens) }}/{{ fmtTokens(aiQuota.limitDay) }}</template>
        <template v-if="aiQuota.limitWeek > 0"> · 本周 {{ fmtTokens(aiQuota.week?.totalTokens) }}/{{ fmtTokens(aiQuota.limitWeek) }}</template>
        <template v-if="aiQuota.limitMonth > 0"> · 本月 {{ fmtTokens(aiQuota.month?.totalTokens) }}/{{ fmtTokens(aiQuota.limitMonth) }}</template>
      </span>
    </div>

    <!-- Token 上限超限阻断提示 -->
    <p v-if="aiQuota && aiQuota.exceeded" class="ai-err">
      🚫 {{ aiQuota.message || '该项目 AI Token 用量已达上限，已禁止继续使用' }}
    </p>

    <!-- 后端拦截/失败即时提示 -->
    <p v-if="analyzeErr" class="ai-err">⚠ {{ analyzeErr }}</p>

    <!-- 未配置 AI：直接提示去管理台配置（M12），不再静默隐藏 -->
    <p v-if="!aiEnabled && !isBusy && aiStatus !== 'error'" class="ai-not-configured">
      AI 诊断未配置——请先在管理台「项目参数 → AI 配置」填写接口地址、模型与 Key 并启用后再使用。
    </p>

    <!-- AI 深度诊断触发区 -->
    <section v-if="aiEnabled" class="diag">
      <template v-if="!alreadyDone">
        <textarea v-model="symptom" rows="2" :disabled="isBusy || gate.mode === 'quota'"
          placeholder="用户报告的故障现象（可选），随 AI 诊断一并提交"></textarea>
        <div class="row">
          <button class="btn btn-primary" :disabled="isBusy || !gate.allowed" @click="analyze">
            {{ isBusy ? 'AI 诊断中…' : 'AI 深度诊断' }}
          </button>
          <span v-if="!gate.allowed && gate.mode !== 'busy'" class="meta">{{ gate.reason }}</span>
        </div>
      </template>
      <template v-else>
        <div class="rediag-head">
          <span class="meta">该通话已完成 AI 诊断{{ ai?.lastSymptom ? `（上次现象：${ai.lastSymptom}）` : '' }}，未提供新信息前不允许再次诊断。</span>
          <button v-if="!aiQuota?.exceeded && !isBusy" class="btn btn-ghost btn-sm" @click="showRediagnose = !showRediagnose">
            {{ showRediagnose ? '收起' : '补充新信息重新诊断' }}
          </button>
        </div>
        <div v-if="showRediagnose && !aiQuota?.exceeded" class="rediag-box">
          <textarea v-model="symptom" rows="2" :disabled="isBusy"
            placeholder="请输入新的故障现象或补充信息（必填，且不能与上次现象相同）"></textarea>
          <div class="row">
            <button class="btn btn-primary btn-sm" :disabled="isBusy || !gate.allowed" @click="analyze">
              提交新现象重新诊断
            </button>
            <span v-if="!gate.allowed" class="meta">{{ gate.reason }}</span>
          </div>
        </div>
      </template>
    </section>
  </div>
</template>

<style scoped>
.rc section { margin-bottom: 12px; }
h4 { margin: 6px 0; color: var(--text-2); font-size: 13px; }
.title { font-weight: 600; margin: 4px 0; }
.seg { color: var(--primary); font-weight: normal; }
.conf { color: var(--text-3); font-weight: normal; font-size: 12px; margin-left: 8px; }
.cause { margin: 4px 0; }
.chain, .steps { margin: 4px 0 4px 20px; padding: 0; font-size: 13px; color: var(--text-2); }
.steps li { color: var(--ok); }
.empty { color: var(--text-3); }
.ai-busy { color: #b45309; background: #fffbeb; border: 1px solid #fde68a; border-radius: 6px; padding: 8px 12px; font-size: 13px; }
.ai-err { color: var(--danger); font-size: 13px; margin: 6px 0; }
.ai-not-configured { color: #b45309; background: #fffbeb; border: 1px solid #fde68a; border-radius: 6px; padding: 8px 12px; font-size: 13px; }
.raw-out { margin: 6px 0 10px; }
.raw-pre { background: #0f172a; color: #e2e8f0; border-radius: 6px; padding: 10px 12px; font-size: 11.5px; max-height: 360px; overflow: auto; white-space: pre-wrap; word-break: break-all; margin: 6px 0 0; }
.ai-err-hint { color: var(--text-3); font-size: 12px; }
.ai-usage-bar { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; background: #f8fafc; border: 1px solid var(--border); border-radius: 6px; padding: 6px 10px; font-size: 12px; color: var(--text-2); margin: 6px 0 10px; }
.quota-inline { color: var(--text-3); }
.kb { background: var(--warn-bg); border: 1px solid var(--warn-border); border-radius: 6px; padding: 8px 12px; }
.kb-item { margin-bottom: 6px; }
.meta { color: var(--text-3); font-size: 12px; margin-left: 8px; }
.notes { color: var(--text-2); font-size: 12px; margin: 2px 0 0; }
.diag textarea { width: 100%; box-sizing: border-box; margin: 4px 0; resize: vertical; }
.diag .row { display: flex; gap: 12px; align-items: center; flex-wrap: wrap; }
.rediag-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.rediag-head .meta { margin-left: 0; }
.rediag-box { margin-top: 8px; }
</style>
