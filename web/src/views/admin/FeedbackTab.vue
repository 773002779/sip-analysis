<script setup>
// FeedbackTab：通话反馈——检索条（关键字/环境/时间区间）→ 通话表格 → 行展开
// 反馈表单（rootCause/component/notes/writeRule）→ adminApi.feedback；成功提示
// 生成的知识库/规则 ID。
import { computed, onMounted, reactive, ref } from 'vue'
import { ApiError, adminApi } from '../../adminApi'
import { feedbackPayload, fmtTime } from '../../adminModel'

const props = defineProps({
  me: { type: Object, required: true },
})

const isSuper = computed(() => props.me.role === 'super')
const calls = ref([])
const total = ref(0)
const loading = ref(false)
const error = ref('')

// 检索条件：q/env 为文本；since/until 用 datetime-local（本地时区 → 毫秒）。
const f = reactive({ q: '', env: '', since: '', until: '' })

// 展开的反馈表单：callId → 表单状态
const openCall = ref('')
const result = ref('')
const form = reactive({ rootCause: '', component: '', notes: '', writeRule: false })
const fbBusy = ref(false)
const fbMsg = ref('')
const fbErr = ref('')

function toMs(v) {
  return v ? new Date(v).getTime() : 0
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    // 超管不带 project 即全部项目；项目管理员后端自动落本项目。
    const out = await adminApi.calls({
      q: f.q.trim(),
      env: f.env.trim(),
      since: toMs(f.since) || '',
      until: toMs(f.until) || '',
      limit: 200,
    })
    calls.value = Array.isArray(out.calls) ? out.calls : []
    total.value = calls.value.length
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `查询通话失败：${e.message}`
  } finally {
    loading.value = false
  }
}

function reset() {
  Object.assign(f, { q: '', env: '', since: '', until: '' })
  result.value = ''
  load()
}

function toggleRow(callId) {
  if (openCall.value === callId) {
    openCall.value = ''
    return
  }
  openCall.value = callId
  Object.assign(form, { rootCause: '', component: '', notes: '', writeRule: false })
  fbMsg.value = ''
  fbErr.value = ''
  result.value = ''
}

async function submitFeedback(callId) {
  fbErr.value = ''
  fbMsg.value = ''
  if (!form.rootCause.trim()) {
    fbErr.value = '根因不能为空'
    return
  }
  fbBusy.value = true
  try {
    const out = await adminApi.feedback(callId, feedbackPayload(form))
    const parts = [`知识库案例 #${out.kbId}`]
    if (out.ruleId) parts.push(`自定义规则 ${out.ruleId}`)
    // 成功提示放在表格上方的横幅里：行折叠后用户仍能看到结果。
    result.value = `通话 ${callId} 反馈已提交：${parts.join('，')}`
    openCall.value = ''
    await load()
  } catch (e) {
    fbErr.value = e instanceof ApiError ? e.message : `提交失败：${e.message}`
  } finally {
    fbBusy.value = false
  }
}

onMounted(load)
</script>

<template>
  <div class="card">
    <h3>通话反馈<span class="meta" style="margin-left:12px">{{ loading ? '查询中…' : `共 ${total} 条` }}</span></h3>
    <p v-if="!isSuper" class="meta">检索范围：{{ me.project }}（反馈将写入通话所属项目）</p>

    <div class="filters">
      <div class="field">
        <label>关键字</label>
        <input type="text" v-model="f.q" placeholder="Call-ID/主叫/被叫 模糊" style="width:200px" @keyup.enter="load" />
      </div>
      <div class="field">
        <label>环境</label>
        <input type="text" v-model="f.env" placeholder="精确匹配" style="width:120px" @keyup.enter="load" />
      </div>
      <div class="field">
        <label>开始时间</label>
        <input type="datetime-local" v-model="f.since" />
      </div>
      <div class="field">
        <label>结束时间</label>
        <input type="datetime-local" v-model="f.until" />
      </div>
      <div class="actions">
        <button class="btn btn-primary" @click="load">查 询</button>
        <button class="btn btn-ghost" @click="reset">重 置</button>
      </div>
    </div>
    <p v-if="error" class="note">{{ error }}</p>
    <p v-else-if="result" class="banner">{{ result }}</p>

    <table class="tb" v-if="calls.length">
      <thead>
        <tr>
          <th>Call-ID</th><th>项目</th><th>环境</th><th>主叫</th><th>被叫</th>
          <th>状态</th><th>问题</th><th>开始时间</th>
        </tr>
      </thead>
      <tbody>
        <template v-for="c in calls" :key="c.CallID">
          <tr :class="{ rowprob: c.HasProblem, clickable: true }" @click="toggleRow(c.CallID)">
            <td class="mono ellip" style="max-width:220px">{{ c.CallID }}</td>
            <td>{{ c.Project || 'default' }}</td>
            <td>{{ c.Env || 'default' }}</td>
            <td>{{ c.From }}</td>
            <td>{{ c.To }}</td>
            <td>{{ c.State }}</td>
            <td>
              <span v-if="c.HasProblem" class="pill pill-problem">异常</span>
              <span v-else class="pill pill-ok">正常</span>
            </td>
            <td class="mono">{{ fmtTime(c.StartedAt) }}</td>
          </tr>
          <tr v-if="openCall === c.CallID">
            <td colspan="8" style="background:#f8fafc">
              <div class="fb-form">
                <div class="field">
                  <label>确认/修正后的根因（必填）</label>
                  <textarea v-model="form.rootCause" rows="2" placeholder="人工确认的根因描述"></textarea>
                </div>
                <div class="fb-line">
                  <div class="field" style="flex:1">
                    <label>责任组件（可选）</label>
                    <input type="text" v-model="form.component" placeholder="如 natsim" />
                  </div>
                  <label class="fb-check">
                    <input type="checkbox" v-model="form.writeRule" />
                    同时生成自定义规则（同类症状自动带出该根因）
                  </label>
                </div>
                <div class="field">
                  <label>备注（可选）</label>
                  <input type="text" v-model="form.notes" />
                </div>
                <div class="fb-actions">
                  <button class="btn btn-primary btn-sm" :disabled="fbBusy" @click.stop="submitFeedback(c.CallID)">
                    {{ fbBusy ? '提交中…' : '提交反馈' }}
                  </button>
                  <span v-if="fbErr" class="fb-err">{{ fbErr }}</span>
                  <span v-else-if="fbMsg" class="meta">{{ fbMsg }}</span>
                </div>
              </div>
            </td>
          </tr>
        </template>
      </tbody>
    </table>
    <p v-else-if="!loading" class="empty">无符合条件的通话。</p>
  </div>
</template>

<style scoped>
.fb-form { display: flex; flex-direction: column; gap: 8px; padding: 8px 0 4px; }
.fb-line { display: flex; gap: 16px; align-items: flex-end; flex-wrap: wrap; }
.fb-check { display: flex; align-items: center; gap: 6px; font-size: 13px; padding-bottom: 6px; }
.fb-actions { display: flex; align-items: center; gap: 10px; }
.fb-err { color: var(--danger); font-size: 12.5px; }
</style>
