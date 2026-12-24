<script setup>
// KBTab：知识库管理（M9 全局两层）——作用域（全局默认 / 项目）切换；全局
// 条目只读（可「复制为项目自定义」预填新建表单，超管可「发布到项目」直接
// 复制）；项目条目全功能 CRUD。诊断匹配回落：项目未命中指纹时查全局。
import { computed, onMounted, ref, watch } from 'vue'
import { ApiError, adminApi } from '../../adminApi'
import { fmtTime, kbPayload, kbToForm, validateKbForm } from '../../adminModel'

const props = defineProps({
  me: { type: Object, required: true },
})

const isSuper = computed(() => props.me.role === 'super')
const GLOBAL = '__global__' // 全局默认作用域（与服务端 store.GlobalProject 一致）
const project = ref(isSuper.value ? (props.me.project || '') : (props.me.project || ''))
const projectOptions = ref([])
const q = ref('')

const entries = ref([])
const loading = ref(false)
const error = ref('')
const msg = ref('')

const isGlobal = computed(() => project.value === GLOBAL)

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
  msg.value = ''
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

// 从现有条目预填新建表单（全局只读条目的「复制为项目自定义」）。
function startCopy(e) {
  editing.value = { id: null }
  form.value = kbToForm(e)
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

// 发布到项目：超管把当前条目复制到指定项目（诊断回落：目标项目未命中
// 同指纹时生效）。弹输入项目名（简单可靠，项目列表已有下拉可参考）。
async function publish(e) {
  const target = window.prompt('发布（复制）到项目（项目英文标识）：')
  if (!target) return
  error.value = ''
  msg.value = ''
  try {
    await adminApi.publishKB(e.id, target.trim())
    msg.value = `已发布案例 #${e.id} 到项目 ${target.trim()}`
  } catch (err) {
    error.value = err instanceof ApiError ? err.message : `发布失败：${err.message}`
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
        <label>作用范围</label>
        <select v-model="project" style="min-width:220px">
          <option :value="GLOBAL">全局默认（只读，项目未命中时生效）</option>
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
        <button v-if="!isGlobal" class="btn btn-primary btn-sm" @click="startCreate" :disabled="!project">新增案例</button>
      </div>
    </div>
    <p v-if="isGlobal" class="note">全局默认条目只读：所有项目诊断未命中自身知识库时回落到这里。修改请在具体项目下「复制为项目自定义」。</p>
    <p v-if="error" class="note">{{ error }}</p>
    <p v-else-if="msg" class="banner">{{ msg }}</p>

    <div v-if="editing" class="kb-edit card" style="margin-bottom:12px">
      <h3>{{ editing.id == null ? (form.fingerprint ? '复制为项目自定义' : '新增知识库案例') : `编辑案例 #${editing.id}` }}</h3>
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
          <th>来源通话</th><th>创建时间</th><th style="width:200px">操作</th>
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
            <template v-if="isGlobal">
              <button class="btn btn-ghost btn-sm" @click="startCopy(e)">复制为项目自定义</button>
              <button v-if="isSuper" class="btn btn-ghost btn-sm" style="margin-left:4px" @click="publish(e)">发布到项目</button>
            </template>
            <template v-else>
              <button class="btn btn-ghost btn-sm" @click="startEdit(e)">编辑</button>
              <button class="btn btn-ghost btn-sm" style="margin-left:4px" @click="remove(e)">删除</button>
            </template>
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
