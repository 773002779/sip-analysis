<script setup>
// OverviewTab：概览——项目卡片网格（显示名/启停徽章、每环境一行在线与 24h 计数、
// 保留天数、AI 摘要含来源徽章、密钥状态）。超管可新增项目与编辑项目（显示名/启停）。
import { computed, onMounted, ref } from 'vue'
import { ApiError, adminApi } from '../../adminApi'
import { fmtTime, fmtTokens } from '../../adminModel'

const props = defineProps({
  me: { type: Object, required: true },
})
const emit = defineEmits(['refresh-me'])

// aiSourceText 把概览 AI 摘要里 model 字段的来源转成徽章文案。
function aiSourceText(source) {
  const s = source?.model || 'yaml'
  if (s === 'project') return '项目覆盖'
  if (s === 'global') return '全局覆盖'
  return 'YAML 默认'
}

const data = ref(null)          // overview 响应
const loading = ref(false)
const error = ref('')

// 新增项目表单（仅超管显示）
const creating = ref(false)
const newProject = ref({ name: '', displayName: '' })
const createError = ref('')
const createOk = ref('')

// 编辑项目（仅超管）：name → {displayName, enabled}
const editing = ref('')         // 正在编辑的项目名（''=无）
const editForm = ref({ displayName: '', enabled: true })
const editBusy = ref(false)
const editError = ref('')

const isSuper = computed(() => props.me.role === 'super')
const projects = computed(() => (Array.isArray(data.value?.projects) ? data.value.projects : []))

async function load() {
  loading.value = true
  error.value = ''
  try {
    data.value = await adminApi.overview()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `加载概览失败：${e.message}`
  } finally {
    loading.value = false
  }
}

async function createProject() {
  createError.value = ''
  createOk.value = ''
  const name = newProject.value.name.trim()
  if (!name) {
    createError.value = '请输入项目名'
    return
  }
  if (!/^[A-Za-z0-9._-]+$/.test(name)) {
    createError.value = '项目名只能包含字母、数字、点、下划线和连字符'
    return
  }
  creating.value = true
  try {
    await adminApi.createProject(name, newProject.value.displayName.trim())
    createOk.value = `项目 ${name} 已创建`
    newProject.value = { name: '', displayName: '' }
    await load()
  } catch (e) {
    createError.value = e instanceof ApiError ? e.message : `创建失败：${e.message}`
  } finally {
    creating.value = false
  }
}

function startEdit(p) {
  editing.value = p.name
  editForm.value = { displayName: p.displayName || p.name, enabled: !!p.enabled }
  editError.value = ''
}

function cancelEdit() {
  editing.value = ''
  editError.value = ''
}

async function saveEdit(name) {
  editBusy.value = true
  editError.value = ''
  try {
    const display = editForm.value.displayName.trim()
    await adminApi.updateProject(name, {
      displayName: display === name ? undefined : display,
      enabled: !!editForm.value.enabled,
    })
    editing.value = ''
    await load()
  } catch (e) {
    editError.value = e instanceof ApiError ? e.message : `保存失败：${e.message}`
  } finally {
    editBusy.value = false
  }
}

// ── 新增环境（M12：环境是采集准入的前提，采集侧未登记租户会被拒绝） ──
const envCreating = ref('')      // 正在添加环境的项目名（''=无）
const newEnv = ref({ env: '', displayName: '' })
const envCreateErr = ref('')
const envCreatingBusy = ref(false)

function startCreateEnv(p) {
  envCreating.value = p.name
  newEnv.value = { env: '', displayName: '' }
  envCreateErr.value = ''
}

async function doCreateEnv() {
  const project = envCreating.value
  const envName = newEnv.value.env.trim()
  if (!envName) {
    envCreateErr.value = '请输入环境名'
    return
  }
  if (!/^[A-Za-z0-9._-]+$/.test(envName)) {
    envCreateErr.value = '环境名只能包含字母、数字、点、下划线和连字符'
    return
  }
  envCreatingBusy.value = true
  envCreateErr.value = ''
  try {
    await adminApi.createEnv(project, envName, newEnv.value.displayName.trim())
    envCreating.value = ''
    await load()
  } catch (e) {
    envCreateErr.value = e instanceof ApiError ? e.message : `创建环境失败：${e.message}`
  } finally {
    envCreatingBusy.value = false
  }
}

onMounted(load)
</script>

<template>
  <div>
    <div class="card">
      <h3>概览
        <span class="meta" style="margin-left:12px">
          {{ loading ? '加载中…' : data ? `共 ${projects.length} 个项目 · 版本 ${data.version || '?'}` : '' }}
        </span>
      </h3>
      <p v-if="error" class="note">{{ error }}</p>

      <div v-if="isSuper" class="ov-create">
        <div class="field">
          <label>新增项目（项目名）</label>
          <input type="text" v-model="newProject.name" placeholder="如 demo" style="width:180px" @keyup.enter="createProject" />
        </div>
        <div class="field">
          <label>显示名（可选）</label>
          <input type="text" v-model="newProject.displayName" placeholder="留空则用项目名" style="width:220px" @keyup.enter="createProject" />
        </div>
        <button class="btn btn-primary btn-sm" :disabled="creating" @click="createProject">{{ creating ? '创建中…' : '新增项目' }}</button>
        <span v-if="createError" class="ov-err">{{ createError }}</span>
        <span v-else-if="createOk" class="meta">{{ createOk }}</span>
      </div>
    </div>

    <div class="ov-grid">
      <div v-for="p in projects" :key="p.name" class="card ov-card">
        <div class="ov-head">
          <b class="ov-name">{{ p.displayName || p.name }}</b>
          <span class="pill" :class="p.enabled ? 'pill-ok' : 'pill-problem'">{{ p.enabled ? '启用' : '停用' }}</span>
          <span class="meta">{{ p.name }}</span>
          <button v-if="isSuper" class="btn btn-ghost btn-sm ov-edit-btn" @click="editing === p.name ? cancelEdit() : startEdit(p)">
            {{ editing === p.name ? '收起' : '编辑' }}
          </button>
        </div>

        <div v-if="editing === p.name" class="ov-edit">
          <div class="field">
            <label>显示名</label>
            <input type="text" v-model="editForm.displayName" style="width:200px" />
          </div>
          <label class="ov-check"><input type="checkbox" v-model="editForm.enabled" /> 启用项目</label>
          <button class="btn btn-primary btn-sm" :disabled="editBusy" @click="saveEdit(p.name)">保存</button>
          <span v-if="editError" class="ov-err">{{ editError }}</span>
        </div>

        <table class="tb" v-if="p.envs && p.envs.length">
          <thead>
            <tr><th>环境</th><th>在线 agent</th><th>24h 通话</th><th>24h 问题</th></tr>
          </thead>
          <tbody>
            <tr v-for="e in p.envs" :key="e.env">
              <td>{{ e.env }}</td>
              <td>{{ e.agentsOnline }}</td>
              <td>{{ e.calls24h }}</td>
              <td>{{ e.problems24h }}</td>
            </tr>
          </tbody>
        </table>
        <p v-else class="empty">暂无环境（尚无采集点上报，可先在下方登记）</p>

        <!-- 新增环境（仅超管）：环境登记后采集侧才允许向该租户上报（M12） -->
        <div v-if="isSuper && envCreating === p.name" class="ov-edit">
          <div class="field">
            <label>环境名</label>
            <input type="text" v-model="newEnv.env" placeholder="如 default / prod / lab" style="width:160px" @keyup.enter="doCreateEnv" />
          </div>
          <div class="field">
            <label>显示名（可选）</label>
            <input type="text" v-model="newEnv.displayName" placeholder="留空则用环境名" style="width:180px" @keyup.enter="doCreateEnv" />
          </div>
          <button class="btn btn-primary btn-sm" :disabled="envCreatingBusy" @click="doCreateEnv">
            {{ envCreatingBusy ? '创建中…' : '登记环境' }}
          </button>
          <button class="btn btn-ghost btn-sm" @click="envCreating = ''">取消</button>
          <span v-if="envCreateErr" class="ov-err">{{ envCreateErr }}</span>
        </div>
        <div v-else-if="isSuper" style="margin-top:8px">
          <button class="btn btn-ghost btn-sm" @click="startCreateEnv(p)">+ 新增环境</button>
        </div>

        <div class="ov-meta">
          <div>保留天数：<b>{{ p.retentionDays }}</b></div>
          <div>
            AI 摘要：
            <span class="pill" :class="p.ai?.enabled ? 'pill-ok' : 'pill-problem'">{{ p.ai?.enabled ? '已启用' : '停用' }}</span>
            <span class="mono">{{ p.ai?.model || '—' }}</span>
            <span class="pill pill-info">{{ aiSourceText(p.ai?.source) }}</span>
          </div>
          <div>密钥状态：<span class="pill" :class="p.apiKeySet ? 'pill-ok' : 'pill-problem'">{{ p.apiKeySet ? '已配置' : '未配置' }}</span></div>
          <div v-if="p.tokenUsage">
            Token 用量：
            今日 <b>{{ fmtTokens(p.tokenUsage.day?.totalTokens) }}</b>
            <span v-if="p.ai?.tokenLimitDay > 0"> / {{ fmtTokens(p.ai.tokenLimitDay) }}</span>
            · 本月 <b>{{ fmtTokens(p.tokenUsage.month?.totalTokens) }}</b>
            <span v-if="p.ai?.tokenLimitMonth > 0"> / {{ fmtTokens(p.ai.tokenLimitMonth) }}</span>
            <span v-if="p.tokenLimitExceeded" class="pill pill-problem" style="margin-left:6px">
              已达{{ p.tokenLimitPeriod === 'day' ? '日' : p.tokenLimitPeriod === 'week' ? '周' : '月' }}上限（已停用）
            </span>
          </div>
          <div class="meta">创建时间：{{ fmtTime(p.createdAt) }}</div>
        </div>
      </div>
    </div>
    <p v-if="!loading && !projects.length && !error" class="empty">暂无项目</p>
  </div>
</template>

<style scoped>
.ov-create { display: flex; flex-wrap: wrap; gap: 12px; align-items: flex-end; padding-top: 4px; }
.ov-create .field label { font-size: 12px; color: var(--text-2); }
.ov-err { color: var(--danger); font-size: 12.5px; }
.ov-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(420px, 1fr)); gap: 16px; }
.ov-card { margin-bottom: 0; }
.ov-head { display: flex; align-items: center; gap: 8px; margin-bottom: 8px; flex-wrap: wrap; }
.ov-name { font-size: 15px; }
.ov-edit-btn { margin-left: auto; }
.ov-edit { display: flex; flex-wrap: wrap; gap: 10px; align-items: flex-end; margin-bottom: 10px; padding: 8px 10px; background: #f8fafc; border: 1px solid var(--border); border-radius: 6px; }
.ov-check { display: flex; align-items: center; gap: 6px; font-size: 13px; }
.ov-meta { display: flex; flex-direction: column; gap: 4px; margin-top: 10px; font-size: 13px; }
</style>
