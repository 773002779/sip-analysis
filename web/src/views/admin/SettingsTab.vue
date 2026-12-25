<script setup>
// SettingsTab：项目参数——保留天数（仅项目页）与 AI 配置覆盖（全局/项目）。
// 每个字段旁显示来源徽章（sourceLabel）；保存用 aiOverridePayload 生成最小覆盖：
// 继承且未改的字段不带，避免把整份有效值误存成项目覆盖。
import { computed, onMounted, ref, watch } from 'vue'
import { ApiError, adminApi } from '../../adminApi'
import {
  AI_FIELDS, API_FORMAT_OPTIONS, MAX_RETENTION_DAYS, TRIGGER_OPTIONS, aiOverridePayload,
  settingsToForm, sourceLabel, validateSettingsForm,
} from '../../adminModel'

const props = defineProps({
  me: { type: Object, required: true },
})

const isSuper = computed(() => props.me.role === 'super')
// scope 取值：'__global__'（全局默认）或项目名。项目管理员恒为本项目。
const GLOBAL = '__global__'
const project = ref(isSuper.value ? '' : (props.me.project || ''))
const projectOptions = ref([])   // 超管的项目下拉（admin/projects）
const scope = computed(() => (project.value === '' ? GLOBAL : project.value))
const isGlobal = computed(() => project.value === '')

const loading = ref(false)
const error = ref('')
const loaded = ref(null)         // GET settings 原始响应（含 aiSource/apiKey）
const form = ref(settingsToForm(null))
const aiSource = ref({})
const apiKeySet = ref(false)
const apiKeyMasked = ref('')
const masterKeyConfigured = ref(true)

const errors = ref({})
const saving = ref(false)
const saveOk = ref('')
const keyInput = ref('')
const keyBusy = ref(false)
const keyMsg = ref('')

async function loadProjects() {
  if (!isSuper.value) return
  try {
    const out = await adminApi.projects()
    projectOptions.value = Array.isArray(out.projects) ? out.projects : []
    if (!project.value && projectOptions.value.length) project.value = projectOptions.value[0].name
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `加载项目列表失败：${e.message}`
  }
}

async function load() {
  if (!project.value && !isGlobal.value) return
  loading.value = true
  error.value = ''
  saveOk.value = ''
  keyMsg.value = ''
  try {
    // 全局 scope：GET settings 需要具体项目，无法读回全局覆盖本身；表单从
    // YAML 默认值出发，来源徽章按 global 口径显示，保存即写全局覆盖。
    const s = isGlobal.value ? null : await adminApi.settings(project.value)
    loaded.value = s
    form.value = settingsToForm(s)
    aiSource.value = s?.aiSource || {}
    apiKeySet.value = !!s?.apiKeySet
    apiKeyMasked.value = s?.apiKeyMasked || ''
    masterKeyConfigured.value = s?.masterKeyConfigured !== false
    errors.value = {}
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `加载设置失败：${e.message}`
  } finally {
    loading.value = false
  }
}

function markSource(payload, scopeKind) {
  // 保存成功后本地只把本次提交的字段来源切到当前 scope（立即反馈，不必重拉）。
  const apiToKey = Object.fromEntries(AI_FIELDS.map((f) => [f.api, f.key]))
  const next = { ...aiSource.value }
  for (const api of Object.keys(payload)) {
    const k = apiToKey[api]
    if (k) next[k] = scopeKind === 'project' ? 'project' : 'global'
  }
  aiSource.value = next
}

async function save() {
  saveOk.value = ''
  const errs = validateSettingsForm(form.value, { withRetention: !isGlobal.value })
  errors.value = errs
  if (Object.keys(errs).length) return
  saving.value = true
  try {
    const payload = aiOverridePayload(form.value, settingsToForm(loaded.value), aiSource.value, isGlobal.value ? 'global' : 'project')
    await adminApi.putAI(isGlobal.value ? '' : project.value, payload)
    if (!isGlobal.value) {
      await adminApi.putRetention(project.value, Number(form.value.retentionDays))
    }
    markSource(payload, isGlobal.value ? 'global' : 'project')
    saveOk.value = isGlobal.value ? '全局默认已保存' : '参数已保存并生效'
    if (!isGlobal.value) await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `保存失败：${e.message}`
  } finally {
    saving.value = false
  }
}

async function saveKey() {
  keyMsg.value = ''
  if (!keyInput.value.trim()) {
    keyMsg.value = '请输入模型 Key'
    return
  }
  keyBusy.value = true
  try {
    await adminApi.putAIKey(isGlobal.value ? '' : project.value, keyInput.value.trim())
    keyInput.value = ''
    apiKeySet.value = true
    keyMsg.value = '模型 Key 已保存'
    await load()
  } catch (e) {
    keyMsg.value = e instanceof ApiError ? e.message : `保存失败：${e.message}`
  } finally {
    keyBusy.value = false
  }
}

async function clearKey() {
  keyMsg.value = ''
  keyBusy.value = true
  try {
    await adminApi.clearAIKey(isGlobal.value ? '' : project.value)
    apiKeySet.value = false
    apiKeyMasked.value = ''
    keyMsg.value = '模型 Key 已清除'
  } catch (e) {
    keyMsg.value = e instanceof ApiError ? e.message : `清除失败：${e.message}`
  } finally {
    keyBusy.value = false
  }
}

watch(project, load)
onMounted(async () => {
  await loadProjects()
  if (!isSuper.value) await load()
})
</script>

<template>
  <div class="card">
    <h3>项目参数
      <span class="meta" style="margin-left:12px">{{ loading ? '加载中…' : isGlobal ? '全局默认' : `项目 ${project}` }}</span>
    </h3>

    <div v-if="isSuper" class="filters">
      <div class="field">
        <label>作用范围</label>
        <select v-model="project" style="min-width:220px">
          <option :value="GLOBAL">全局默认（AI，项目未覆盖时生效）</option>
          <option v-for="p in projectOptions" :key="p.name" :value="p.name">{{ p.displayName || p.name }}（{{ p.name }}）</option>
        </select>
      </div>
    </div>

    <p v-if="error" class="note">{{ error }}</p>
    <p v-else-if="saveOk" class="banner">{{ saveOk }}</p>

    <template v-if="isGlobal">
      <p class="note">
        全局默认没有可读回的当前值：下方表单从 YAML 默认值出发，只提交您修改过的字段，
        作为「全局覆盖」（项目页未覆盖的字段继承这里的值）。项目参数请选择具体项目。
      </p>
    </template>

    <form v-if="!loading" class="st-form" @submit.prevent="save">
      <div v-if="!isGlobal" class="field st-field">
        <label>保留天数（1–{{ MAX_RETENTION_DAYS }}）</label>
        <input type="number" v-model.number="form.retentionDays" min="1" :max="MAX_RETENTION_DAYS" style="width:160px" />
        <span v-if="errors.retentionDays" class="st-err">{{ errors.retentionDays }}</span>
      </div>

      <div class="st-sep">AI 配置（{{ isGlobal ? '全局默认' : '字段旁标注来源；未覆盖字段继承全局' }}）</div>

      <label class="ov-check st-check">
        <input type="checkbox" v-model="form.enabled" />
        启用 AI
        <span class="pill pill-info">{{ sourceLabel(aiSource, 'enabled', isGlobal ? 'global' : 'project') }}</span>
      </label>

      <div class="field st-field">
        <label>接口地址（http(s)）<span class="pill pill-info">{{ sourceLabel(aiSource, 'baseUrl', isGlobal ? 'global' : 'project') }}</span></label>
        <input type="text" v-model="form.baseUrl" placeholder="OpenAI: https://host/v1 · Anthropic: https://host（或 host/v1）" style="width:360px" />
        <span v-if="errors.baseUrl" class="st-err">{{ errors.baseUrl }}</span>
      </div>

      <div class="field st-field">
        <label>接口格式<span class="pill pill-info">{{ sourceLabel(aiSource, 'apiFormat', isGlobal ? 'global' : 'project') }}</span></label>
        <select v-model="form.apiFormat" style="width:320px">
          <option v-for="o in API_FORMAT_OPTIONS" :key="o.value" :value="o.value">{{ o.label }}</option>
        </select>
        <span v-if="errors.apiFormat" class="st-err">{{ errors.apiFormat }}</span>
      </div>

      <div class="field st-field">
        <label>模型<span class="pill pill-info">{{ sourceLabel(aiSource, 'model', isGlobal ? 'global' : 'project') }}</span></label>
        <input type="text" v-model="form.model" style="width:280px" />
        <span v-if="errors.model" class="st-err">{{ errors.model }}</span>
      </div>

      <div class="field st-field">
        <label>超时（毫秒，1000–300000）<span class="pill pill-info">{{ sourceLabel(aiSource, 'timeoutMs', isGlobal ? 'global' : 'project') }}</span></label>
        <input type="number" v-model.number="form.timeoutMs" min="1000" max="300000" style="width:160px" />
        <span v-if="errors.timeoutMs" class="st-err">{{ errors.timeoutMs }}</span>
      </div>

      <div class="field st-field">
        <label>最大输出 token（0–32000）<span class="pill pill-info">{{ sourceLabel(aiSource, 'maxTokens', isGlobal ? 'global' : 'project') }}</span></label>
        <input type="number" v-model.number="form.maxTokens" min="0" max="32000" style="width:160px" />
        <span v-if="errors.maxTokens" class="st-err">{{ errors.maxTokens }}</span>
      </div>

      <div class="field st-field">
        <label>温度（0–2）<span class="pill pill-info">{{ sourceLabel(aiSource, 'temperature', isGlobal ? 'global' : 'project') }}</span></label>
        <input type="number" v-model.number="form.temperature" min="0" max="2" step="0.1" style="width:160px" />
        <span v-if="errors.temperature" class="st-err">{{ errors.temperature }}</span>
      </div>

      <div class="field st-field">
        <label>自动触发<span class="pill pill-info">{{ sourceLabel(aiSource, 'trigger', isGlobal ? 'global' : 'project') }}</span></label>
        <select v-model="form.trigger" style="width:220px">
          <option v-for="o in TRIGGER_OPTIONS" :key="o.value" :value="o.value">{{ o.label }}</option>
        </select>
        <span v-if="errors.trigger" class="st-err">{{ errors.trigger }}</span>
      </div>

      <button class="btn btn-primary" type="submit" :disabled="saving">{{ saving ? '保存中…' : '保存' }}</button>
    </form>

    <div v-if="!loading" class="st-key">
      <div class="st-sep">模型 Key</div>
      <p class="meta">
        状态：
        <span class="pill" :class="apiKeySet ? 'pill-ok' : 'pill-problem'">{{ apiKeySet ? '已配置' : '未配置' }}</span>
        <span v-if="apiKeyMasked" class="mono" style="margin-left:8px">{{ apiKeyMasked }}</span>
        <span v-if="!masterKeyConfigured" class="st-err" style="margin-left:8px">服务端未配置 admin.master_key，无法保存 Key</span>
      </p>
      <div class="filters" style="margin-bottom:0">
        <div class="field">
          <label>录入新 Key（明文只提交一次，不回显）</label>
          <input type="password" v-model="keyInput" autocomplete="off" style="width:280px" :disabled="!masterKeyConfigured" />
        </div>
        <button class="btn btn-primary btn-sm" :disabled="keyBusy || !masterKeyConfigured" @click="saveKey">设置 Key</button>
        <button class="btn btn-ghost btn-sm" :disabled="keyBusy || !apiKeySet" @click="clearKey">清除 Key</button>
      </div>
      <p v-if="keyMsg" class="meta">{{ keyMsg }}</p>
    </div>
  </div>
</template>

<style scoped>
.st-form { display: flex; flex-direction: column; gap: 12px; max-width: 560px; }
.st-field label { display: flex; align-items: center; gap: 8px; }
.st-err { color: var(--danger); font-size: 12.5px; }
.st-sep { font-weight: 600; font-size: 13.5px; color: var(--text-2); border-bottom: 1px dashed var(--border); padding-bottom: 4px; margin-top: 8px; }
.st-check { display: flex; align-items: center; gap: 8px; }
.st-key { margin-top: 16px; }
</style>
