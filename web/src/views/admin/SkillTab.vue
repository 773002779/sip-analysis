<script setup>
// SkillTab：诊断 Skill 管理——作用域（全局 / 项目）切换，查看记录状态
// （source 徽章 + enabled/当前版本/更新人）与实际生效内容，编辑保存为新版本；
// 版本历史支持回滚、恢复内置默认；项目作用域可「停用覆盖」恢复继承全局。
// 内容上限 64KB（与后端 skill.MaxContentBytes 同口径），前端先拦一道。
import { computed, onMounted, ref, watch } from 'vue'
import { ApiError, adminApi } from '../../adminApi'
import { fmtTime } from '../../adminModel'

const props = defineProps({
  me: { type: Object, required: true },
})

const MAX_CONTENT_BYTES = 64 * 1024
const isSuper = computed(() => props.me.role === 'super')
// scope 取值：'global' 或 'project:<项目名>'（与服务端 skill 包口径一致）。
const scope = ref(isSuper.value ? 'global' : `project:${props.me.project || ''}`)
const projectOptions = ref([])

const loading = ref(false)
const error = ref('')
const view = ref(null) // GET skill 响应：{scope, record, effective, source}
const versions = ref([])

// 编辑区：生效内容 + 版本备注；effective 为空（source=none）时从空内容出发。
const content = ref('')
const note = ref('')
const contentErr = ref('')
const saving = ref(false)
const msg = ref('')
const busyAction = ref(false)

const sourcePill = computed(() => {
  const s = view.value?.source
  if (s === 'project') return { text: '项目覆盖', cls: 'pill-info' }
  if (s === 'global') return { text: scope.value === 'global' ? '全局默认' : '继承全局', cls: 'pill-ok' }
  return { text: '无（仅基座规则）', cls: 'pill-problem' }
})

const hasRecord = computed(() => !!view.value?.record)
const recordDisabled = computed(() => hasRecord.value && !view.value.record.enabled)

// 编辑内容是否偏离当前生效内容（保存按钮的可用条件）。
const dirty = computed(() => content.value.replace(/\r\n/g, '\n') !== (view.value?.effective?.content ?? ''))

function contentBytes(s) {
  return new TextEncoder().encode(s).length
}

function checkContent() {
  const c = content.value.replace(/\r\n/g, '\n')
  if (!c.trim()) {
    contentErr.value = 'Skill 内容不能为空'
  } else if (contentBytes(c) > MAX_CONTENT_BYTES) {
    contentErr.value = `Skill 内容不能超过 ${MAX_CONTENT_BYTES} 字节（当前 ${contentBytes(c)} 字节）`
  } else {
    contentErr.value = ''
  }
  return !contentErr.value
}

async function loadProjects() {
  if (!isSuper.value) return
  try {
    const out = await adminApi.projects()
    projectOptions.value = Array.isArray(out.projects) ? out.projects : []
  } catch {
    // 项目列表失败不阻塞全局页；下拉退化为仅全局。
    projectOptions.value = []
  }
}

async function load() {
  loading.value = true
  error.value = ''
  msg.value = ''
  try {
    const [v, vs] = await Promise.all([
      adminApi.skill(scope.value),
      adminApi.skillVersions(scope.value).catch(() => null),
    ])
    view.value = v
    versions.value = Array.isArray(vs?.versions) ? vs.versions : []
    content.value = v?.effective?.content ?? ''
    note.value = ''
    contentErr.value = ''
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `加载 Skill 失败：${e.message}`
  } finally {
    loading.value = false
  }
}

async function save() {
  msg.value = ''
  if (!checkContent()) return
  saving.value = true
  try {
    const out = await adminApi.saveSkill(scope.value, content.value.replace(/\r\n/g, '\n'), note.value.trim())
    msg.value = `已保存为版本 v${out.version} 并启用该作用域`
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `保存失败：${e.message}`
  } finally {
    saving.value = false
  }
}

async function restore(v) {
  msg.value = ''
  if (!window.confirm(`确认把 ${scope.value} 的 Skill 回滚到 v${v.version}（内容${v.note ? `「${v.note}」` : ''}）？将生成新版本。`)) return
  busyAction.value = true
  try {
    const out = await adminApi.restoreSkill(scope.value, v.version)
    msg.value = `已回滚：v${v.version} 的内容已存为新版本 v${out.version}`
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `回滚失败：${e.message}`
  } finally {
    busyAction.value = false
  }
}

async function resetBuiltin() {
  msg.value = ''
  if (!window.confirm('确认恢复内置默认手册？将以内置内容生成新版本。')) return
  busyAction.value = true
  try {
    const out = await adminApi.skillBuiltin(scope.value)
    msg.value = `已恢复内置默认：新版本 v${out.version}`
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `恢复内置默认失败：${e.message}`
  } finally {
    busyAction.value = false
  }
}

async function disableOverride() {
  msg.value = ''
  if (!window.confirm('确认停用本项目覆盖？停用后恢复继承全局 Skill（版本历史保留，可重新启用）。')) return
  busyAction.value = true
  try {
    await adminApi.setSkillEnabled(scope.value, false)
    msg.value = '已停用项目覆盖：当前继承全局 Skill'
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `停用覆盖失败：${e.message}`
  } finally {
    busyAction.value = false
  }
}

async function enableOverride() {
  msg.value = ''
  busyAction.value = true
  try {
    await adminApi.setSkillEnabled(scope.value, true)
    msg.value = '已启用项目覆盖'
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `启用失败：${e.message}`
  } finally {
    busyAction.value = false
  }
}

watch(scope, load)
onMounted(async () => {
  await loadProjects()
  await load()
})
</script>

<template>
  <div class="card">
    <h3>诊断 Skill<span class="meta" style="margin-left:12px">AI 深度诊断依据的排障手册（按作用域版本化）</span></h3>

    <div class="filters">
      <template v-if="isSuper">
        <div class="field">
          <label>作用范围</label>
          <select v-model="scope" style="min-width:220px">
            <option value="global">全局默认（项目未覆盖时生效）</option>
            <option v-for="p in projectOptions" :key="p.name" :value="'project:' + p.name">
              项目 {{ p.displayName || p.name }}（{{ p.name }}）
            </option>
          </select>
        </div>
      </template>
      <div v-else class="field">
        <label>作用范围</label>
        <input type="text" :value="scope" disabled style="min-width:220px" />
      </div>
      <button class="btn btn-ghost btn-sm" :disabled="loading" @click="load">刷新</button>
    </div>

    <p v-if="error" class="note">{{ error }}</p>
    <p v-else-if="msg" class="banner">{{ msg }}</p>

    <template v-if="view">
      <div class="sk-status">
        <span>生效来源 <span class="pill" :class="sourcePill.cls">{{ sourcePill.text }}</span></span>
        <span v-if="hasRecord">
          状态
          <span class="pill" :class="view.record.enabled ? 'pill-ok' : 'pill-problem'">
            {{ view.record.enabled ? '启用' : '已停用（继承全局）' }}
          </span>
        </span>
        <span v-if="hasRecord">当前版本 <b>v{{ view.record.currentVersion }}</b></span>
        <span v-if="hasRecord">更新人 {{ view.record.updatedBy || '—' }} · {{ fmtTime(view.record.updatedAt) }}</span>
        <span v-if="view.effective">生效版本 <b>v{{ view.effective.version }}</b>（{{ view.effective.scope }}）</span>
      </div>

      <div class="sk-actions">
        <button v-if="scope !== 'global' && hasRecord && view.record.enabled" class="btn btn-ghost btn-sm"
          :disabled="busyAction" @click="disableOverride">停用覆盖（恢复继承全局）</button>
        <button v-if="scope !== 'global' && hasRecord && !view.record.enabled" class="btn btn-ghost btn-sm"
          :disabled="busyAction" @click="enableOverride">重新启用项目覆盖</button>
        <button class="btn btn-ghost btn-sm" :disabled="busyAction" @click="resetBuiltin">恢复内置默认</button>
      </div>

      <div class="sk-edit">
        <label>
          编辑内容（保存即生成新版本并启用；{{ contentBytes(content) }}/65536 字节）
          <span v-if="dirty" class="pill pill-info">有修改</span>
        </label>
        <textarea v-model="content" rows="16" class="mono" spellcheck="false"
          placeholder="AI 深度诊断遵循的排障手册（分析步骤、输出要求等）"></textarea>
        <p v-if="contentErr" class="sk-err">{{ contentErr }}</p>
        <div class="sk-save">
          <input type="text" v-model="note" placeholder="版本备注（可选，如「补充 SBC 场景」）" style="flex:1;min-width:240px" />
          <button class="btn btn-primary" :disabled="saving || !!contentErr || !dirty" @click="save">
            {{ saving ? '保存中…' : '保存为新版本' }}
          </button>
        </div>
      </div>

      <h4>版本历史（{{ versions.length }}）</h4>
      <table class="tb" v-if="versions.length">
        <thead>
          <tr>
            <th>版本</th><th>备注</th><th>操作人</th><th>时间</th><th style="width:90px">操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="v in versions" :key="v.version" :class="{ selected: view.effective && v.version === view.effective.version }">
            <td class="mono">v{{ v.version }}<span v-if="view.effective && v.version === view.effective.version" class="meta">（生效）</span></td>
            <td class="ellip" style="max-width:320px" :title="v.note || ''">{{ v.note || '—' }}</td>
            <td>{{ v.createdBy || '—' }}</td>
            <td class="mono">{{ fmtTime(v.createdAt) }}</td>
            <td>
              <button class="btn btn-ghost btn-sm" :disabled="busyAction" @click="restore(v)">回滚</button>
            </td>
          </tr>
        </tbody>
      </table>
      <p v-else class="empty">该作用域尚无版本——保存内容后即建立 v1。</p>
    </template>
    <p v-else-if="!loading && !error" class="empty">加载中…</p>
  </div>
</template>

<style scoped>
.sk-status { display: flex; flex-wrap: wrap; gap: 8px 20px; align-items: center; font-size: 13px; color: var(--text-2); margin-bottom: 10px; }
.sk-actions { display: flex; gap: 8px; margin-bottom: 12px; }
.sk-edit { display: flex; flex-direction: column; gap: 6px; margin-bottom: 16px; }
.sk-edit > label { display: flex; align-items: center; gap: 8px; font-size: 12px; color: var(--text-2); }
.sk-edit textarea { width: 100%; box-sizing: border-box; resize: vertical; line-height: 1.5; }
.sk-err { color: var(--danger); font-size: 12.5px; margin: 0; }
.sk-save { display: flex; gap: 8px; }
h4 { margin: 8px 0; color: var(--text-2); font-size: 13px; }
</style>
