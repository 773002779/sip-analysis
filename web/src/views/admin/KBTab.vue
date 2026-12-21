<script setup>
// KBTab：知识库管理——项目选择（项目管理员锁定）+ 关键字检索 → 表格 →
// 新建/编辑（编辑时指纹只读，store.UpdateKB 不允许改指纹）→ 删除确认。
import { computed, onMounted, ref, watch } from 'vue'
import { ApiError, adminApi } from '../../adminApi'
import { fmtTime, kbPayload, kbToForm, validateKbForm } from '../../adminModel'

const props = defineProps({
  me: { type: Object, required: true },
})

const isSuper = computed(() => props.me.role === 'super')
const project = ref(isSuper.value ? '' : (props.me.project || ''))
const projectOptions = ref([])
const q = ref('')

const entries = ref([])
const loading = ref(false)
const error = ref('')

// 编辑/新建表单：null=关闭；editing.id 为空表示新建
const editing = ref(null)
const form = ref(kbToForm(null))
const formErrs = ref({})
const saving = ref(false)

async function loadProjects() {
  if (!isSuper.value) return
  try {
    const out = await adminApi.projects()
    projectOptions.value = Array.isArray(out.projects) ? out.projects : []
    if (!project.value && projectOptions.value.length) project.value = projectOptions.value[0].name
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `加载项目失败：${e.message}`
  }
}

async function load() {
  if (!project.value) {
    entries.value = []
    return
  }
  loading.value = true
  error.value = ''
  try {
    const out = await adminApi.kb(project.value, q.value.trim())
    entries.value = Array.isArray(out.kb) ? out.kb : []
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `查询知识库失败：${e.message}`
  } finally {
    loading.value = false
  }
}

function startCreate() {
  editing.value = { id: null }
  form.value = kbToForm(null)
  formErrs.value = {}
}

function startEdit(e) {
  editing.value = { id: e.id }
  form.value = kbToForm(e)
  formErrs.value = {}
}

function cancelEdit() {
  editing.value = null
  formErrs.value = {}
}

async function save() {
  const errs = validateKbForm(form.value, { requireFingerprint: !editing.value.id })
  formErrs.value = errs
  if (Object.keys(errs).length) return
  saving.value = true
  error.value = ''
  try {
    if (editing.value.id == null) {
      await adminApi.createKB(project.value, kbPayload(form.value))
    } else {
      // 编辑时指纹不可改：显式带上原指纹（服务端也会忽略）。
      await adminApi.updateKB(project.value, editing.value.id, kbPayload(form.value))
    }
    editing.value = null
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `保存失败：${e.message}`
  } finally {
    saving.value = false
  }
}

async function remove(e) {
  if (!window.confirm(`确认删除知识库案例 #${e.id}（指纹 ${e.fingerprint}）？`)) return
  error.value = ''
  try {
    await adminApi.deleteKB(project.value, e.id)
    await load()
  } catch (err) {
    error.value = err instanceof ApiError ? err.message : `删除失败：${err.message}`
  }
}

watch(project, load)
onMounted(async () => {
  await loadProjects()
  await load()
})
</script>

<template>
  <div class="card">
    <h3>知识库<span class="meta" style="margin-left:12px">{{ loading ? '加载中…' : `共 ${entries.length} 条案例` }}</span></h3>

    <div class="filters">
      <div v-if="isSuper" class="field">
        <label>项目</label>
        <select v-model="project" style="min-width:200px">
          <option v-for="p in projectOptions" :key="p.name" :value="p.name">{{ p.displayName || p.name }}（{{ p.name }}）</option>
        </select>
      </div>
      <div v-else class="field">
        <label>项目</label>
        <input type="text" :value="project" disabled style="min-width:160px" />
      </div>
      <div class="field">
        <label>关键字（指纹/根因/责任组件/备注）</label>
        <input type="text" v-model="q" style="width:220px" @keyup.enter="load" />
      </div>
      <div class="actions">
        <button class="btn btn-primary btn-sm" @click="load">查 询</button>
        <button class="btn btn-primary btn-sm" @click="startCreate" :disabled="!project">新增案例</button>
      </div>
    </div>
    <p v-if="error" class="note">{{ error }}</p>

    <div v-if="editing" class="kb-edit card" style="margin-bottom:12px">
      <h3>{{ editing.id == null ? '新增知识库案例' : `编辑案例 #${editing.id}` }}</h3>
      <div class="kb-grid">
        <div class="field" style="grid-column: 1 / -1">
          <label>症状指纹{{ editing.id == null ? '' : '（编辑时不可修改）' }}</label>
          <input type="text" v-model="form.fingerprint" :readonly="editing.id != null" :disabled="editing.id != null" class="mono" placeholder="如 R-MEDIA-03@natsim→ua-b" />
          <span v-if="formErrs.fingerprint" class="st-err">{{ formErrs.fingerprint }}</span>
        </div>
        <div class="field">
          <label>命中规则 ID（多个用逗号分隔）</label>
          <input type="text" v-model="form.ruleIds" placeholder="R-MEDIA-03, R-SIG-01" />
        </div>
        <div class="field">
          <label>组件段</label>
          <input type="text" v-model="form.segment" placeholder="如 natsim→ua-b" />
        </div>
        <div class="field" style="grid-column: 1 / -1">
          <label>根因（必填）</label>
          <textarea v-model="form.rootCause" rows="2"></textarea>
          <span v-if="formErrs.rootCause" class="st-err">{{ formErrs.rootCause }}</span>
        </div>
        <div class="field">
          <label>责任组件</label>
          <input type="text" v-model="form.component" />
        </div>
        <div class="field">
          <label>备注</label>
          <input type="text" v-model="form.notes" />
        </div>
      </div>
      <div class="env-actions">
        <button class="btn btn-primary btn-sm" :disabled="saving" @click="save">保存</button>
        <button class="btn btn-ghost btn-sm" @click="cancelEdit">取消</button>
      </div>
    </div>

    <table class="tb" v-if="entries.length">
      <thead>
        <tr>
          <th>ID</th><th>指纹</th><th>根因</th><th>责任组件</th><th>命中</th>
          <th>来源通话</th><th>创建时间</th><th style="width:120px">操作</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="e in entries" :key="e.id">
          <td class="mono">#{{ e.id }}</td>
          <td class="mono ellip" style="max-width:220px" :title="e.fingerprint">{{ e.fingerprint }}</td>
          <td class="ellip" style="max-width:260px" :title="e.rootCause">{{ e.rootCause }}</td>
          <td>{{ e.component || '—' }}</td>
          <td>{{ e.hitCount }}</td>
          <td class="mono ellip" style="max-width:140px">{{ e.sourceCall || '—' }}</td>
          <td class="mono">{{ fmtTime(e.createdAt) }}</td>
          <td>
            <button class="btn btn-ghost btn-sm" @click="startEdit(e)">编辑</button>
            <button class="btn btn-ghost btn-sm" style="margin-left:4px" @click="remove(e)">删除</button>
          </td>
        </tr>
      </tbody>
    </table>
    <p v-else-if="!loading" class="empty">暂无知识库案例。</p>
  </div>
</template>

<style scoped>
.kb-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
.st-err { color: var(--danger); font-size: 12px; }
.env-actions { display: flex; gap: 8px; margin-top: 12px; }
</style>
