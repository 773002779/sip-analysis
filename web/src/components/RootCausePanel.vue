<script setup>
// RootCausePanel：根因面板——确定性规则分析（analysis）、AI 深度诊断
// （ai）、知识库命中（knowledge）三部分。公开页只读展示 + AI 深度诊断按钮
// （匿名可用）；人工确认/修正根因走管理台「通话反馈」，不再在公开页收集。
// 展示口径：规则结论只陈述观测确证的定位（现象 + 故障段），根因证据不足时
// 明确写「待 AI/人工确认」，不为凑诊断率下断言。
import { computed, ref } from 'vue'

const props = defineProps({
  analysis: { type: Object, default: null },
  ai: { type: Object, default: null },
  aiEnabled: { type: Boolean, default: false },
  knowledge: { type: Array, default: () => [] },
})
const emit = defineEmits(['analyze'])

const busy = ref(false)
const symptom = ref('') // AI 深度诊断附带的现象（症状驱动再诊断，可选）

const primary = computed(() => props.analysis?.primary || null)
const aiResult = computed(() => props.ai?.result || null)
const aiStatus = computed(() => props.ai?.status || '')
const aiError = computed(() => (props.ai?.error || '').trim())

function analyze() {
  busy.value = true
  emit('analyze', symptom.value.trim())
  // 父组件入队后自行刷新数据；按钮只做防抖，短超时后恢复可点（可再次触发）。
  setTimeout(() => { busy.value = false }, 3000)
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
    <p v-else-if="aiStatus === 'error' && aiError" class="ai-err">
      AI 诊断失败：{{ aiError }}
      <span class="ai-err-hint">——请检查管理台「项目参数」的接口地址/接口格式/模型/Key 是否与端点匹配</span>
    </p>
    <p v-else-if="aiStatus" class="empty">AI 状态：{{ aiStatus }}</p>

    <!-- AI 深度诊断触发（匿名可用） -->
    <section v-if="aiEnabled && !aiResult" class="diag">
      <textarea v-model="symptom" rows="1" placeholder="用户报告的故障现象（可选），随 AI 诊断一并提交"></textarea>
      <div class="row">
        <button class="btn btn-primary" :disabled="busy" @click="analyze">AI 深度诊断</button>
      </div>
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
.ai-err { color: var(--danger); font-size: 13px; }
.ai-err-hint { color: var(--text-3); font-size: 12px; }
.kb { background: var(--warn-bg); border: 1px solid var(--warn-border); border-radius: 6px; padding: 8px 12px; }
.kb-item { margin-bottom: 6px; }
.meta { color: var(--text-3); font-size: 12px; margin-left: 8px; }
.notes { color: var(--text-2); font-size: 12px; margin: 2px 0 0; }
.diag textarea { width: 100%; box-sizing: border-box; margin: 4px 0; resize: vertical; }
.diag .row { display: flex; gap: 12px; align-items: center; }
</style>
