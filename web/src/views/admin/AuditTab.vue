<script setup>
// AuditTab：审计日志（最近 200 条）。项目管理员恒为本项目；超管可切全部/任一项目。
import { onMounted, ref } from 'vue'
import { ApiError, adminApi } from '../../adminApi'
import { fmtTime } from '../../adminModel'

const props = defineProps({
  me: { type: Object, required: true },
})

const rows = ref([])
const loading = ref(false)
const error = ref('')
const project = ref(props.me.role === 'super' ? '' : (props.me.project || ''))
const projectOptions = ref([])

async function loadProjects() {
  if (props.me.role !== 'super') return
  try {
    const out = await adminApi.projects()
    projectOptions.value = Array.isArray(out.projects) ? out.projects : []
  } catch {
    // 项目列表失败不阻塞审计查询；下拉退化为「全部项目」。
    projectOptions.value = []
  }
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    const out = await adminApi.audit(project.value, 200)
    rows.value = Array.isArray(out.audit) ? out.audit : []
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `加载审计失败：${e.message}`
  } finally {
    loading.value = false
  }
}

onMounted(async () => {
  await loadProjects()
  await load()
})
</script>

<template>
  <div class="card">
    <h3>审计日志<span class="meta" style="margin-left:12px">{{ loading ? '加载中…' : `最近 ${rows.length} 条` }}</span></h3>
    <div class="filters">
      <div v-if="me.role === 'super'" class="field">
        <label>项目</label>
        <select v-model="project" style="min-width:160px" @change="load">
          <option value="">全部项目</option>
          <option v-for="p in projectOptions" :key="p.name" :value="p.name">{{ p.displayName || p.name }}（{{ p.name }}）</option>
        </select>
      </div>
      <div v-else class="field">
        <label>项目</label>
        <input type="text" :value="me.project" disabled style="min-width:160px" />
      </div>
      <button class="btn btn-ghost btn-sm" :disabled="loading" @click="load">刷新</button>
    </div>
    <p v-if="error" class="note">{{ error }}</p>

    <table class="tb" v-if="rows.length">
      <thead>
        <tr>
          <th>时间</th><th>操作人</th><th>项目</th><th>动作</th><th>目标</th><th>IP</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="r in rows" :key="r.id">
          <td class="mono">{{ fmtTime(r.createdAt) }}</td>
          <td>{{ r.username || '—' }}</td>
          <td>{{ r.project || '—' }}</td>
          <td>{{ r.action }}</td>
          <td class="ellip mono" :title="r.target || ''">{{ r.target || '—' }}</td>
          <td class="mono">{{ r.ip || '—' }}</td>
        </tr>
      </tbody>
    </table>
    <p v-else-if="!loading" class="empty">暂无审计记录。</p>
  </div>
</template>
