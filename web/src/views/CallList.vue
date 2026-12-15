<script setup>
import { onMounted, reactive, ref } from 'vue'
import { listCalls } from '../api'

const emit = defineEmits(['open'])
const calls = ref([])
const total = ref(0)
const loading = ref(false)

// 筛选条件（与后端 /api/calls 参数一一对应）
const f = reactive({
  problem: '',       // ''=全部 1=有问题 0=正常
  callId: '',
  from: '',
  to: '',
  since: '',        // datetime-local 值（本地时区）
  until: '',
})

async function load() {
  loading.value = true
  try {
    calls.value = await listCalls({
      problem: f.problem || '',
      callId: f.callId,
      from: f.from,
      to: f.to,
      since: f.since,
      until: f.until,
      limit: 200,
    })
    total.value = calls.value.length
  } finally {
    loading.value = false
  }
}
function reset() {
  Object.assign(f, { problem: '', callId: '', from: '', to: '', since: '', until: '' })
  load()
}
function fmtTime(ms) {
  return ms ? new Date(ms).toLocaleString('zh-CN', { hour12: false }) : '—'
}
onMounted(load)
</script>

<template>
  <div class="card">
    <h3>通话列表<span class="meta" style="margin-left:12px">{{ loading ? '查询中…' : `共 ${total} 条` }}</span></h3>

    <div class="filters">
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
          <th>开始时间</th><th>问题</th><th>根因</th><th>AI</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="c in calls" :key="c.CallID" :class="{ rowprob: c.HasProblem, clickable: true }"
          @click="emit('open', c.CallID)">
          <td class="mono ellip" style="max-width:220px">{{ c.CallID }}</td>
          <td>{{ c.From }}</td>
          <td>{{ c.To }}</td>
          <td>{{ c.State }}</td>
          <td class="mono">{{ fmtTime(c.StartedAt) }}</td>
          <td><span v-if="c.HasProblem" class="pill pill-problem">⚠ 异常</span>
              <span v-else class="pill pill-ok">正常</span></td>
          <td class="ellip" :title="c.RootCause || ''">{{ c.RootCause || '—' }}</td>
          <td>{{ c.AIStatus || '' }}</td>
        </tr>
      </tbody>
    </table>
    <p v-else class="empty">{{ loading ? '' : '无符合条件的通话' }}</p>
  </div>
</template>
