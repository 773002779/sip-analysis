<script setup>
// RootCausePanel：根因面板——确定性规则分析（analysis）、AI 深度诊断
// （ai）、知识库命中（knowledge）三部分。反馈表单在 AI/规则结论之后：
// 人工确认/修正根因 → POST feedback（可选写入规则）。
// 展示口径：规则结论只陈述观测确证的定位（现象 + 故障段），根因证据不足时
// 明确写「待 AI/人工确认」，不为凑诊断率下断言。
import { computed, ref } from 'vue'

const props = defineProps({
  analysis: { type: Object, default: null },
  ai: { type: Object, default: null },
  aiEnabled: { type: Boolean, default: false },
  knowledge: { type: Array, default: () => [] },
})
const emit = defineEmits(['analyze', 'feedback'])

const form = ref({ rootCause: '', component: '', notes: '', writeRule: true })
const busy = ref(false)
const done = ref('')
const err = ref('')
const symptom = ref('') // AI 深度诊断附带的现象（症状驱动再诊断，可选）

const primary = computed(() => props.analysis?.primary || null)
const aiResult = computed(() => props.ai?.result || null)
const aiStatus = computed(() => props.ai?.status || '')

function submitFeedback() {
  if (!form.value.rootCause.trim()) { err.value = '根因不能为空'; return }
  err.value = ''
  busy.value = true
  emit('feedback', { ...form.value, done: (msg) => { busy.value = false; done.value = msg } })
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
    <p v-else class="empty">规则未定位到根因——可触发 AI 深度诊断推测，或人工确认后反馈知识库</p>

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
    <p v-else-if="aiStatus" class="empty">AI 状态：{{ aiStatus }}</p>

    <!-- 人工反馈闭环：确认/修正根因 → 知识库（可选写入规则） -->
    <section class="feedback">
      <h4>人工反馈（确认/修正根因，写入知识库）</h4>
      <textarea v-model="form.rootCause" rows="2" placeholder="最终确认的根因（必填）"></textarea>
      <div class="row">
        <input v-model="form.component" placeholder="责任组件（可选）" />
        <label><input type="checkbox" v-model="form.writeRule" /> 同步生成自定义规则</label>
      </div>
      <textarea v-model="form.notes" rows="1" placeholder="备注/处置（可选）"></textarea>
      <div class="row">
        <button class="btn btn-primary" :disabled="busy" @click="submitFeedback">提交反馈</button>
        <button v-if="aiEnabled && !aiResult" class="btn btn-ghost ai" :disabled="busy"
          @click="emit('analyze', symptom.trim())">AI 深度诊断</button>
        <span v-if="done" class="ok">{{ done }}</span>
        <span v-if="err" class="err">{{ err }}</span>
      </div>
      <div v-if="aiEnabled && !aiResult" class="symptom">
        <textarea v-model="symptom" rows="1" placeholder="用户报告的故障现象（可选），随 AI 诊断一并提交"></textarea>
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
.kb { background: var(--warn-bg); border: 1px solid var(--warn-border); border-radius: 6px; padding: 8px 12px; }
.kb-item { margin-bottom: 6px; }
.meta { color: var(--text-3); font-size: 12px; margin-left: 8px; }
.notes { color: var(--text-2); font-size: 12px; margin: 2px 0 0; }
.feedback textarea, .feedback input { width: 100%; box-sizing: border-box; margin: 4px 0; }
.feedback .row { display: flex; gap: 12px; align-items: center; }
.symptom textarea { width: 100%; box-sizing: border-box; margin: 6px 0 0; resize: vertical; }
.ok { color: var(--ok); font-size: 12px; }
.err { color: var(--danger); font-size: 12px; }
button.ai { color: var(--primary); border-color: var(--primary); }
</style>
