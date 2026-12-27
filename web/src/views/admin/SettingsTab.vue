<script setup>
// SettingsTab：项目参数——保留天数（仅项目页）与 AI 配置覆盖（全局/项目），
// 以及按天 / 按周 / 按月 Token 用量展示与上限控制（M10）。
// 每个字段旁显示来源徽章（sourceLabel）；保存用 aiOverridePayload 生成最小覆盖：
// 继承且未改的字段不带，避免把整份有效值误存成项目覆盖。
import { computed, onMounted, ref, watch } from 'vue'
import { ApiError, adminApi } from '../../adminApi'
import {
  AI_FIELDS, API_FORMAT_OPTIONS, MAX_RETENTION_DAYS, TRIGGER_OPTIONS,
  aiOverridePayload, checkTokenQuota, fmtTokens, settingsToForm,
  sourceLabel, validateSettingsForm,
} from '../../adminModel'

const props = defineProps({
  me: { type: Object, required: true },
})

const isSuper = computed(() => props.me.role === 'super')
// scope 取值：'__global__'（全局默认）或项目名。项目管理员恒为本项目。
const GLOBAL = '__global__'
const project = ref(isSuper.value ? '' : (props.me.project || ''))
const projectOptions = ref([])
const isGlobal = computed(() => project.value === GLOBAL)

const loading = ref(false)
const error = ref('')
const loaded = ref(null)         // GET settings 原始响应（含 aiSource/apiKey/tokenUsage）
const form = ref(settingsToForm(null))
const aiSource = ref({})
const tokenUsage = ref(null)
const apiKeySet = ref(false)
const apiKeyMasked = ref('')
const masterKeyConfigured = ref(true)
const webrtcInfo = ref(null)

const errors = ref({})
const saving = ref(false)
const saveOk = ref('')
const resetting = ref(false)
const keyInput = ref('')
const clearKeyChecked = ref(false)
const keyMsg = ref('')
// 可用性测试（M9.2/M10）：用表单当前值 + 现填 Key 发一次最小补全并展示消耗。
const testing = ref(false)
const testMsg = ref('')

const quotaState = computed(() => checkTokenQuota(tokenUsage.value, form.value))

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
  if (!project.value) return
  loading.value = true
  error.value = ''
  saveOk.value = ''
  keyMsg.value = ''
  try {
    const reqProject = isGlobal.value ? GLOBAL : project.value
    const s = await adminApi.settings(reqProject)
    loaded.value = s
    form.value = settingsToForm(s)
    aiSource.value = s?.aiSource || {}
    tokenUsage.value = s?.tokenUsage || null
    apiKeySet.value = !!s?.apiKeySet
    apiKeyMasked.value = s?.apiKeyMasked || ''
    masterKeyConfigured.value = s?.masterKeyConfigured !== false
    webrtcInfo.value = s?.webrtc || null
    errors.value = {}
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `加载设置失败：${e.message}`
  } finally {
    loading.value = false
  }
}

function markSource(payload, scopeKind) {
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
    // 内联 Key（M12）：输入了新 Key 随保存提交；勾选清除则传 CLEAR；否则不动。
    let apiKeyArg = undefined
    if (keyInput.value.trim()) apiKeyArg = keyInput.value.trim()
    else if (clearKeyChecked.value) apiKeyArg = 'CLEAR'
    await adminApi.putAI(isGlobal.value ? '' : project.value, payload, apiKeyArg)
    if (!isGlobal.value) {
      await adminApi.putRetention(project.value, Number(form.value.retentionDays))
    }
    markSource(payload, isGlobal.value ? 'global' : 'project')
    keyInput.value = ''
    clearKeyChecked.value = false
    saveOk.value = isGlobal.value ? '全局默认已保存' : '参数已保存并生效'
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `保存失败：${e.message}`
  } finally {
    saving.value = false
  }
}

async function resetUsage() {
  if (isGlobal.value || !project.value) return
  if (!window.confirm(`确认清零项目 ${project.value} 的全部 Token 消耗统计？此操作不可撤销。`)) return
  resetting.value = true
  error.value = ''
  saveOk.value = ''
  try {
    await adminApi.resetAIUsage(project.value)
    saveOk.value = 'Token 用量统计已清零'
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `清零失败：${e.message}`
  } finally {
    resetting.value = false
  }
}

async function testAI() {
  testMsg.value = null
  if (!String(form.value.baseUrl || '').trim() || !String(form.value.model || '').trim()) {
    testMsg.value = { ok: false, text: '请先填写接口地址与模型' }
    return
  }
  testing.value = true
  try {
    const r = await adminApi.testAI(isGlobal.value ? '' : project.value, {
      baseUrl: form.value.baseUrl,
      apiFormat: form.value.apiFormat,
      model: form.value.model,
      maxTokens: Number(form.value.maxTokens) || 0,
      apiKey: keyInput.value.trim(),
    })
    if (r.ok) {
      keyMsg.value = ''
      const tok = r.usage?.totalTokens ? ` · 用量 ${fmtTokens(r.usage.totalTokens)} tokens` : ''
      testMsg.value = { ok: true, text: `可用 ✓ ${r.model} · 延迟 ${r.latencyMs}ms${tok} · 回复「${r.sample}」` }
    } else {
      testMsg.value = { ok: false, text: `不可用 ✗ ${r.error}` }
    }
  } catch (e) {
    testMsg.value = { ok: false, text: e instanceof ApiError ? e.message : `测试失败：${e.message}` }
  } finally {
    testing.value = false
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

    <template v-if="!loading">
      <!-- Token 用量统计看板（按天 / 按周 / 按月） -->
      <div class="st-sep">大模型 Token 用量与上限（{{ isGlobal ? '全平台累计' : `项目 ${project}` }}）</div>
      <div v-if="quotaState.exceeded" class="note" style="margin:6px 0">
        ⚠ {{ quotaState.label }} Token 用量已达上限（已用 {{ fmtTokens(quotaState.used) }} / 上限 {{ fmtTokens(quotaState.limit) }}），当前已禁止继续调用大模型！请调高上限或清零统计后恢复。
      </div>
      <div v-if="tokenUsage" class="usage-grid">
        <div class="usage-box" :class="{ over: form.tokenLimitDay > 0 && tokenUsage.day.totalTokens >= form.tokenLimitDay }">
          <div class="usage-title">今日用量</div>
          <div class="usage-val">{{ fmtTokens(tokenUsage.day.totalTokens) }}</div>
          <div class="usage-sub">
            输入 {{ fmtTokens(tokenUsage.day.promptTokens) }} · 输出 {{ fmtTokens(tokenUsage.day.completionTokens) }} · {{ tokenUsage.day.calls }} 次
          </div>
          <div class="usage-lim">
            {{ form.tokenLimitDay > 0 ? `日上限 ${fmtTokens(form.tokenLimitDay)}` : '日上限：不限' }}
          </div>
        </div>
        <div class="usage-box" :class="{ over: form.tokenLimitWeek > 0 && tokenUsage.week.totalTokens >= form.tokenLimitWeek }">
          <div class="usage-title">本周用量</div>
          <div class="usage-val">{{ fmtTokens(tokenUsage.week.totalTokens) }}</div>
          <div class="usage-sub">
            输入 {{ fmtTokens(tokenUsage.week.promptTokens) }} · 输出 {{ fmtTokens(tokenUsage.week.completionTokens) }} · {{ tokenUsage.week.calls }} 次
          </div>
          <div class="usage-lim">
            {{ form.tokenLimitWeek > 0 ? `周上限 ${fmtTokens(form.tokenLimitWeek)}` : '周上限：不限' }}
          </div>
        </div>
        <div class="usage-box" :class="{ over: form.tokenLimitMonth > 0 && tokenUsage.month.totalTokens >= form.tokenLimitMonth }">
          <div class="usage-title">本月用量</div>
          <div class="usage-val">{{ fmtTokens(tokenUsage.month.totalTokens) }}</div>
          <div class="usage-sub">
            输入 {{ fmtTokens(tokenUsage.month.promptTokens) }} · 输出 {{ fmtTokens(tokenUsage.month.completionTokens) }} · {{ tokenUsage.month.calls }} 次
          </div>
          <div class="usage-lim">
            {{ form.tokenLimitMonth > 0 ? `月上限 ${fmtTokens(form.tokenLimitMonth)}` : '月上限：不限' }}
          </div>
        </div>
      </div>

      <div v-if="webrtcInfo && webrtcInfo.enabled" class="webrtc-box">
        <div class="usage-title">浏览器 WebRTC 软电话遥测接收端（已启用）</div>
        <div class="usage-sub" style="margin-top:4px">
          接收接口：<span class="mono">POST {{ webrtcInfo.endpoint }}</span> ·
          已配置上报 Token：{{ webrtcInfo.tokenCount }} 个 ·
          探针示例：<span class="mono">web/examples/siptrace-webrtc-probe.js</span>
        </div>
      </div>

      <form class="st-form" @submit.prevent="save">
        <div v-if="!isGlobal" class="field st-field">
          <label>保留天数（1–{{ MAX_RETENTION_DAYS }}）</label>
          <input type="number" v-model.number="form.retentionDays" min="1" :max="MAX_RETENTION_DAYS" style="width:160px" />
          <span v-if="errors.retentionDays" class="st-err">{{ errors.retentionDays }}</span>
        </div>

        <!-- ── 分区一：接口（参考主流客户端：地址 + 格式 + 模型 一屏可见） ── -->
        <div class="st-sep">接口</div>
        <div class="st-card">
          <label class="ov-check st-check">
            <input type="checkbox" v-model="form.enabled" />
            启用 AI 诊断
            <span class="pill pill-info">{{ sourceLabel(aiSource, 'enabled', isGlobal ? 'global' : 'project') }}</span>
          </label>
          <div class="st-grid">
            <div class="field st-field st-span2">
              <label>接口地址（Base URL）<span class="pill pill-info">{{ sourceLabel(aiSource, 'baseUrl', isGlobal ? 'global' : 'project') }}</span></label>
              <input type="text" v-model="form.baseUrl" placeholder="OpenAI: https://host/v1 · Anthropic: https://host（或 host/v1）" />
              <span v-if="errors.baseUrl" class="st-err">{{ errors.baseUrl }}</span>
            </div>
            <div class="field st-field">
              <label>接口格式<span class="pill pill-info">{{ sourceLabel(aiSource, 'apiFormat', isGlobal ? 'global' : 'project') }}</span></label>
              <select v-model="form.apiFormat">
                <option v-for="o in API_FORMAT_OPTIONS" :key="o.value" :value="o.value">{{ o.label }}</option>
              </select>
              <span v-if="errors.apiFormat" class="st-err">{{ errors.apiFormat }}</span>
            </div>
            <div class="field st-field">
              <label>模型<span class="pill pill-info">{{ sourceLabel(aiSource, 'model', isGlobal ? 'global' : 'project') }}</span></label>
              <input type="text" v-model="form.model" placeholder="如 gpt-4o-mini / claude-sonnet-4-5" />
              <span v-if="errors.model" class="st-err">{{ errors.model }}</span>
            </div>
          </div>
        </div>

        <!-- ── 分区二：认证（Key 随表单保存，去掉独立的设置/清除按钮；未配置黄条提示） ── -->
        <div class="st-sep">认证</div>
        <div class="st-card">
          <div class="field st-field">
            <label>
              API Key
              <span class="pill" :class="apiKeySet ? 'pill-ok' : 'pill-warn-k'">{{ apiKeySet ? `已配置 ${apiKeyMasked}` : '未配置' }}</span>
            </label>
            <input type="password" v-model="keyInput" autocomplete="off" placeholder="sk-…（输入新 Key 覆盖旧值；留空保持不变）" :disabled="!masterKeyConfigured" />
            <span v-if="!masterKeyConfigured" class="st-err">服务端未配置 admin.master_key，无法保存 Key</span>
            <span class="meta st-hint">明文只提交一次不回显；清除请勾选下方「同时清除已保存的 Key」</span>
            <label v-if="apiKeySet && !keyInput" class="st-clear-check">
              <input type="checkbox" v-model="clearKeyChecked" /> 同时清除已保存的 Key
            </label>
          </div>
          <p v-if="keyMsg" class="meta" style="margin:0">{{ keyMsg }}</p>
        </div>

        <!-- ── 分区三：生成参数 ── -->
        <div class="st-sep">生成参数</div>
        <div class="st-card">
          <div class="st-grid">
            <div class="field st-field">
              <label>超时（毫秒，1000–300000）<span class="pill pill-info">{{ sourceLabel(aiSource, 'timeoutMs', isGlobal ? 'global' : 'project') }}</span></label>
              <input type="number" v-model.number="form.timeoutMs" min="1000" max="300000" />
              <span style="color:#7a869a;font-size:12px">LLM 是生成完成后才返回首包，建议 ≥60000；偶发「等待 N ms 未收到响应」即此值不足</span>
              <span v-if="errors.timeoutMs" class="st-err">{{ errors.timeoutMs }}</span>
            </div>
            <div class="field st-field">
              <label>最大输出 token（0–32000）<span class="pill pill-info">{{ sourceLabel(aiSource, 'maxTokens', isGlobal ? 'global' : 'project') }}</span></label>
              <input type="number" v-model.number="form.maxTokens" min="0" max="32000" />
              <span v-if="errors.maxTokens" class="st-err">{{ errors.maxTokens }}</span>
            </div>
            <div class="field st-field">
              <label>温度（0–2）<span class="pill pill-info">{{ sourceLabel(aiSource, 'temperature', isGlobal ? 'global' : 'project') }}</span></label>
              <input type="number" v-model.number="form.temperature" min="0" max="2" step="0.1" />
              <span v-if="errors.temperature" class="st-err">{{ errors.temperature }}</span>
            </div>
            <div class="field st-field">
              <label>自动触发<span class="pill pill-info">{{ sourceLabel(aiSource, 'trigger', isGlobal ? 'global' : 'project') }}</span></label>
              <select v-model="form.trigger">
                <option v-for="o in TRIGGER_OPTIONS" :key="o.value" :value="o.value">{{ o.label }}</option>
              </select>
              <span v-if="errors.trigger" class="st-err">{{ errors.trigger }}</span>
            </div>
          </div>
        </div>

        <div class="st-sep">Token 用量上限（0 表示不限制；任一周期达上限后自动停用大模型）</div>

        <div class="st-card">
          <div class="st-grid st-grid3">
            <div class="field st-field">
              <label>每日上限<span class="pill pill-info">{{ sourceLabel(aiSource, 'tokenLimitDay', isGlobal ? 'global' : 'project') }}</span></label>
              <input type="number" v-model.number="form.tokenLimitDay" min="0" max="1000000000" />
              <span class="meta">tokens · 自然日 00:00 重置</span>
              <span v-if="errors.tokenLimitDay" class="st-err">{{ errors.tokenLimitDay }}</span>
            </div>
            <div class="field st-field">
              <label>每周上限<span class="pill pill-info">{{ sourceLabel(aiSource, 'tokenLimitWeek', isGlobal ? 'global' : 'project') }}</span></label>
              <input type="number" v-model.number="form.tokenLimitWeek" min="0" max="1000000000" />
              <span class="meta">tokens · 周一 00:00 重置</span>
              <span v-if="errors.tokenLimitWeek" class="st-err">{{ errors.tokenLimitWeek }}</span>
            </div>
            <div class="field st-field">
              <label>每月上限<span class="pill pill-info">{{ sourceLabel(aiSource, 'tokenLimitMonth', isGlobal ? 'global' : 'project') }}</span></label>
              <input type="number" v-model.number="form.tokenLimitMonth" min="0" max="1000000000" />
              <span class="meta">tokens · 1 日 00:00 重置</span>
              <span v-if="errors.tokenLimitMonth" class="st-err">{{ errors.tokenLimitMonth }}</span>
            </div>
          </div>
        </div>

        <div class="st-actions">
          <button class="btn btn-primary" type="submit" :disabled="saving">{{ saving ? '保存中…' : '保存' }}</button>
          <button class="btn" type="button" :disabled="testing || saving" @click="testAI">
            {{ testing ? '测试中…' : '测试可用性' }}
          </button>
          <button v-if="!isGlobal" class="btn btn-ghost" type="button" :disabled="resetting || saving" @click="resetUsage">
            {{ resetting ? '清零中…' : '清零本项目用量' }}
          </button>
          <span v-if="testMsg" :class="testMsg.ok ? 'st-test-ok' : 'st-err'">{{ testMsg.text }}</span>
        </div>
      </form>
    </template>
  </div>
</template>

<style scoped>
.st-form { display: flex; flex-direction: column; gap: 12px; max-width: 680px; margin-top: 10px; }
.st-field label { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.st-err { color: var(--danger); font-size: 12.5px; }
.st-sep { font-weight: 600; font-size: 13.5px; color: var(--text-2); border-bottom: 1px dashed var(--border); padding-bottom: 4px; margin-top: 8px; }
.st-check { display: flex; align-items: center; gap: 8px; }
.st-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.st-test-ok { color: var(--ok, #0e9f6e); font-size: 12.5px; }
/* 分区卡片（M12：参考主流客户端的分组表单布局） */
.st-card { background: #f8fafc; border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; display: flex; flex-direction: column; gap: 10px; }
.st-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px 14px; }
.st-grid3 { grid-template-columns: 1fr 1fr 1fr; }
.st-span2 { grid-column: span 2; }
.st-card input[type="text"], .st-card input[type="password"], .st-card input[type="number"], .st-card select { width: 100%; box-sizing: border-box; }
.st-hint { margin-left: 0; }
.st-clear-check { display: flex; align-items: center; gap: 6px; font-size: 12.5px; color: var(--text-2); }
.pill-warn-k { background: #fef3c7; color: #b45309; }
.usage-grid { display: grid; grid-template-columns: repeat(3, minmax(160px, 1fr)); gap: 10px; max-width: 680px; margin: 8px 0 4px; }
.usage-box { background: #f8fafc; border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; }
.usage-box.over { background: #fef2f2; border-color: #fca5a5; }
.usage-title { font-size: 12px; color: var(--text-3); }
.usage-val { font-size: 20px; font-weight: 700; margin: 2px 0; color: var(--text-1); }
.usage-box.over .usage-val { color: var(--danger); }
.usage-sub { font-size: 11.5px; color: var(--text-3); }
.usage-lim { font-size: 12px; color: var(--text-2); margin-top: 4px; font-weight: 500; }
</style>
