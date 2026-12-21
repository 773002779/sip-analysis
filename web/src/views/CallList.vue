<script setup>
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { analyzeCall, listCalls, metaProjects } from '../api'

const emit = defineEmits(['open'])
const calls = ref([])
const total = ref(0)
const loading = ref(false)

// 项目/环境不入 f：它们是跨查询的租户范围，reset() 不清空，且要写 localStorage。
const meta = ref([])   // [{project, env, ...}]，空库时后端返回 []
const project = ref(localStorage.getItem('siptrace.project') || '')
const env = ref(localStorage.getItem('siptrace.env') || '')
const projects = computed(() => [...new Set(meta.value.map((x) => x.project))].sort())
const envs = computed(() =>
  [...new Set(meta.value.filter((x) => !project.value || x.project === project.value).map((x) => x.env))].sort(),
)

// 筛选条件（与后端 /api/calls 参数一一对应）
const f = reactive({
  problem: '',       // ''=全部 1=有问题 0=正常
  callId: '',
  from: '',
  to: '',
  since: '',        // datetime-local 值（本地时区）
  until: '',
})

// 症状驱动再诊断：任一通话（正常/异常）都可输入故障现象发起 AI 诊断
const ai = reactive({
  callId: null,     // 当前展开输入框的通话
  symptom: '',
  busy: false,
  msg: '',
})

async function load() {
  loading.value = true
  try {
    // 后端列表空集统一返回 []，这里仍兜底一次，避免旧版本接口返回 null 时
    // 模板取 length 报错。
    const rows = await listCalls({
      project: project.value,
      env: env.value,
      problem: f.problem || '',
      callId: f.callId,
      from: f.from,
      to: f.to,
      since: f.since,
      until: f.until,
      limit: 200,
    })
    calls.value = Array.isArray(rows) ? rows : []
    total.value = calls.value.length
  } finally {
    loading.value = false
  }
}
function reset() {
  Object.assign(f, { problem: '', callId: '', from: '', to: '', since: '', until: '' })
  load()
}
// 切项目后，若已选环境不在新项目下则回落到「全部环境」，避免筛选串租户。
function onProjectChange() {
  if (env.value && !envs.value.includes(env.value)) env.value = ''
}

function openAi(callId) {
  ai.callId = ai.callId === callId ? null : callId
  ai.symptom = ''
  ai.msg = ''
}
async function runAi() {
  ai.busy = true
  ai.msg = ''
  try {
    await analyzeCall(ai.callId, ai.symptom.trim())
    ai.msg = ai.symptom.trim()
      ? '已结合故障现象发起 AI 诊断，稍后刷新查看结果（约 2–5 秒）。'
      : 'AI 诊断已入队，稍后刷新查看结果（约 2–5 秒）。'
  } catch (e) {
    ai.msg = 'AI 诊断触发失败：' + e.message
  } finally {
    ai.busy = false
    setTimeout(load, 4000)
  }
}
function fmtTime(ms) {
  return ms ? new Date(ms).toLocaleString('zh-CN', { hour12: false }) : '—'
}
// 先取项目/环境元数据，再加载列表，避免挂载时查两次。
onMounted(async () => {
  let metaOK = false
  try {
    const m = await metaProjects()
    meta.value = Array.isArray(m) ? m : []
    metaOK = Array.isArray(m)
  } catch {
    meta.value = []
  }
  // 仅在元数据可用时校验：请求失败时保留 localStorage 里记住的租户，
  // 避免一次网络抖动把用户的选择清掉。
  if (metaOK) {
    // localStorage 里的租户可能已下线/改名：回落到「全部」，避免下拉空白
    // 且把不存在的租户发给后端。
    if (project.value && !projects.value.includes(project.value)) project.value = ''
    if (env.value && !envs.value.includes(env.value)) env.value = ''
  }
  await load()
})
// 记住租户选择，刷新后仍停留在同一项目/环境。
watch([project, env], () => {
  localStorage.setItem('siptrace.project', project.value)
  localStorage.setItem('siptrace.env', env.value)
})
</script>

<template>
  <div class="card">
    <h3>通话列表<span class="meta" style="margin-left:12px">{{ loading ? '查询中…' : `共 ${total} 条` }}</span></h3>

    <div class="filters">
      <div class="field">
        <label>项目</label>
        <select v-model="project" @change="onProjectChange">
          <option value="">全部项目</option>
          <option v-for="p in projects" :key="p" :value="p">{{ p }}</option>
        </select>
      </div>
      <div class="field">
        <label>环境</label>
        <select v-model="env">
          <option value="">全部环境</option>
          <option v-for="e in envs" :key="e" :value="e">{{ e }}</option>
        </select>
      </div>
      <div class="field">
        <label>开始时间</label>
        <input type="datetime-local" v-model="f.since" />
      </div>
      <div class="field">
        <label>结束时间</label>
        <input type="datetime-local" v-model="f.until" />
      </div>
      <div class="field">
        <label>是否异常</label>
        <select v-model="f.problem">
          <option value="">全部</option>
          <option value="1">有问题</option>
          <option value="0">正常</option>
        </select>
      </div>
      <div class="field">
        <label>Call-ID</label>
        <input type="text" v-model="f.callId" placeholder="模糊匹配" style="width:180px" />
      </div>
      <div class="field">
        <label>主叫</label>
        <input type="text" v-model="f.from" placeholder="号码/URI" style="width:130px" />
      </div>
      <div class="field">
        <label>被叫</label>
        <input type="text" v-model="f.to" placeholder="号码/URI" style="width:130px" />
      </div>
      <div class="actions">
        <button class="btn btn-primary" @click="load">查 询</button>
        <button class="btn btn-ghost" @click="reset">重 置</button>
      </div>
    </div>

    <table class="tb" v-if="calls.length">
      <thead>
        <tr>
          <th>Call-ID</th><th>主叫</th><th>被叫</th><th>状态</th>
          <th>开始时间</th><th>问题</th><th>根因</th><th>AI</th><th style="width:90px">操作</th>
        </tr>
      </thead>
      <tbody>
        <template v-for="c in calls" :key="c.CallID">
          <tr :class="{ rowprob: c.HasProblem, clickable: true }" @click="emit('open', c.CallID)">
            <td class="mono ellip" style="max-width:220px">{{ c.CallID }}</td>
            <td>{{ c.From }}</td>
            <td>{{ c.To }}</td>
            <td>{{ c.State }}</td>
            <td class="mono">{{ fmtTime(c.StartedAt) }}</td>
            <td><span v-if="c.HasProblem" class="pill pill-problem">⚠ 异常</span>
                <span v-else class="pill pill-ok">正常</span></td>
            <td class="ellip" :title="c.RootCause || ''">{{ c.RootCause || '—' }}</td>
            <td>{{ c.AIStatus || '' }}</td>
            <td @click.stop>
              <button class="btn btn-ghost" style="padding:2px 10px; font-size:12px"
                @click="openAi(c.CallID)">AI 诊断</button>
            </td>
          </tr>
          <tr v-if="ai.callId === c.CallID">
            <td colspan="9" style="background:#f8fafc; border-bottom:1px solid var(--border)">
              <div class="ai-form">
                <b>AI 深度诊断{{ c.HasProblem ? '' : '（当前为正常通话，也可输入现象复核）' }}</b>
                <textarea v-model="ai.symptom" rows="2" style="flex:1"
                  placeholder="输入用户报告的故障现象（可选），如：通话前 30 秒有声，之后对方声音消失"></textarea>
                <div style="display:flex; gap:8px; align-items:center">
                  <button class="btn btn-primary" :disabled="ai.busy" @click="runAi">
                    {{ ai.busy ? '入队中…' : '发起诊断' }}</button>
                  <span v-if="ai.msg" class="meta">{{ ai.msg }}</span>
                </div>
              </div>
            </td>
          </tr>
        </template>
      </tbody>
    </table>
    <p v-else class="empty">{{ loading ? '' : '无符合条件的通话' }}</p>
  </div>
</template>

<style scoped>
.ai-form { display: flex; flex-direction: column; gap: 8px; padding: 8px 0 4px; }
.ai-form textarea { resize: vertical; }
</style>
