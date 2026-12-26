<script setup>
// RuleKBTab：统一的「诊断规则知识库」管理页（M11）——
// 合并原「知识库」与「诊断规则」，按知识库方式统一维护：
//   - 默认继承全局（21 条内置规则基线 + 全局覆盖/案例）；
//   - 超管可直接维护全局默认（__global__）；
//   - 项目默认继承全局，可对任意内置规则或全局案例「覆盖定制」（改级别/文案/根因/建议或停用，停用内置规则时收尾引擎同步跳过），
//     可随时「恢复继承全局」，也可单独新增本项目规则知识库案例。
import { computed, onMounted, ref, watch } from 'vue'
import { ApiError, adminApi } from '../../adminApi'
import { SEVERITY_OPTIONS, fmtTime, splitList } from '../../adminModel'

const props = defineProps({
  me: { type: Object, required: true },
})

const isSuper = computed(() => props.me.role === 'super')
const GLOBAL = '__global__'
const project = ref(isSuper.value ? GLOBAL : (props.me.project || ''))
const projectOptions = ref([])
const isGlobal = computed(() => project.value === GLOBAL)

const items = ref([])
const customRules = ref([])
const loading = ref(false)
const error = ref('')
const msg = ref('')

// 筛选：来源、分类、关键字
const originFilter = ref('all') // all | inherited | override | local | disabled
const category = ref('全部')
const keyword = ref('')

// 编辑 / 覆盖 / 新增内联表单
const editing = ref(null) // { mode: 'create' | 'edit' | 'override', id, builtinId, globalId, isInherited }
const form = ref(emptyForm())
const formErr = ref('')
const saving = ref(false)

function emptyForm() {
  return {
    builtinId: '',
    title: '',
    category: '经验案例',
    severity: '重要',
    problem: true,
    enabled: true,
    fingerprint: '',
    ruleIds: '',
    segment: '',
    conditionText: '',
    explanation: '',
    rootCause: '',
    component: '',
    advice: '',
    notes: '',
  }
}

const categories = computed(() => {
  const set = new Set(['全部'])
  for (const it of items.value) {
    if (it.category) set.add(it.category)
  }
  return [...set]
})

const filteredItems = computed(() => {
  return items.value.filter((it) => {
    if (originFilter.value === 'inherited' && !it.inherited) return false
    if (originFilter.value === 'override' && !it.overridden) return false
    if (originFilter.value === 'local' && it.origin !== 'project_local' && it.origin !== 'global_case') return false
    if (originFilter.value === 'disabled' && it.enabled) return false
    return true
  })
})

function originBadge(it) {
  switch (it.origin) {
    case 'builtin':
      return { text: '内置基线', cls: 'pill-info' }
    case 'global_override':
      return { text: '全局已覆盖', cls: 'pill-warn' }
    case 'global_case':
      return { text: '全局案例', cls: 'pill-ok' }
    case 'global_inherited':
      return { text: it.builtinId ? '继承全局（内置）' : '继承全局', cls: 'pill-info' }
    case 'project_override':
      return { text: it.builtinId ? '本项目覆盖内置' : '本项目覆盖全局', cls: 'pill-warn' }
    case 'project_local':
      return { text: '本项目新增', cls: 'pill-ok' }
    default:
      return { text: it.origin || '条目', cls: 'pill-info' }
  }
}

function sevClass(sev) {
  if (sev === '严重') return 'pill-problem'
  if (sev === '重要') return 'pill-warn'
  return 'pill-info'
}

async function loadProjects() {
  if (!isSuper.value) return
  try {
    const out = await adminApi.projects()
    projectOptions.value = Array.isArray(out.projects) ? out.projects : []
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `加载项目失败：${e.message}`
  }
}

async function load() {
  if (!project.value) {
    items.value = []
    customRules.value = []
    return
  }
  loading.value = true
  error.value = ''
  msg.value = ''
  try {
    const out = await adminApi.ruleKB(project.value, {
      category: category.value === '全部' ? '' : category.value,
      q: keyword.value.trim(),
    })
    items.value = Array.isArray(out.items) ? out.items : []
    customRules.value = Array.isArray(out.customRules) ? out.customRules : []
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `查询规则知识库失败：${e.message}`
  } finally {
    loading.value = false
  }
}

function startCreate() {
  editing.value = { mode: 'create', id: null, builtinId: '', globalId: 0 }
  form.value = emptyForm()
  formErr.value = ''
}

function startOverride(it) {
  editing.value = {
    mode: 'override',
    id: it.id || null,
    builtinId: it.builtinId || '',
    globalId: it.builtinId ? 0 : (it.id || 0),
    title: it.title,
  }
  form.value = {
    builtinId: it.builtinId || '',
    title: it.title || '',
    category: it.category || '经验案例',
    severity: it.severity || '重要',
    problem: !!it.problem,
    enabled: it.enabled !== false,
    fingerprint: it.fingerprint || '',
    ruleIds: (it.ruleIds || []).join(', '),
    segment: it.segment || '',
    conditionText: it.conditionText || '',
    explanation: it.explanation || '',
    rootCause: it.rootCause || '',
    component: it.component || '',
    advice: it.advice || '',
    notes: it.notes || '',
  }
  formErr.value = ''
}

function startEdit(it) {
  editing.value = {
    mode: 'edit',
    id: it.id,
    builtinId: it.builtinId || '',
    globalId: 0,
    title: it.title,
  }
  form.value = {
    builtinId: it.builtinId || '',
    title: it.title || '',
    category: it.category || '',
    severity: it.severity || '重要',
    problem: !!it.problem,
    enabled: it.enabled !== false,
    fingerprint: it.fingerprint || '',
    ruleIds: (it.ruleIds || []).join(', '),
    segment: it.segment || '',
    conditionText: it.conditionText || '',
    explanation: it.explanation || '',
    rootCause: it.rootCause || '',
    component: it.component || '',
    advice: it.advice || '',
    notes: it.notes || '',
  }
  formErr.value = ''
}

function cancelEdit() {
  editing.value = null
  formErr.value = ''
}

async function save() {
  formErr.value = ''
  const isBuiltin = !!editing.value?.builtinId
  if (!isBuiltin) {
    if (editing.value?.mode !== 'edit' && !form.value.fingerprint.trim()) {
      formErr.value = '症状指纹不能为空（如 R-MEDIA-03@natsim→ua-b）'
      return
    }
    if (!form.value.rootCause.trim()) {
      formErr.value = '根因结论不能为空'
      return
    }
  }
  saving.value = true
  error.value = ''
  msg.value = ''
  const payload = {
    builtinId: form.value.builtinId,
    title: form.value.title.trim(),
    category: form.value.category.trim(),
    severity: form.value.severity,
    problem: !!form.value.problem,
    enabled: !!form.value.enabled,
    fingerprint: form.value.fingerprint.trim(),
    ruleIds: splitList(form.value.ruleIds),
    segment: form.value.segment.trim(),
    conditionText: form.value.conditionText.trim(),
    explanation: form.value.explanation.trim(),
    rootCause: form.value.rootCause.trim(),
    component: form.value.component.trim(),
    advice: form.value.advice.trim(),
    notes: form.value.notes.trim(),
  }
  try {
    if (editing.value.mode === 'override') {
      if (editing.value.globalId) payload.globalId = editing.value.globalId
      await adminApi.overrideRuleKB(project.value, payload)
      msg.value = `已保存${isGlobal.value ? '全局' : '本项目'}覆盖配置，立即生效`
    } else if (editing.value.mode === 'edit') {
      await adminApi.updateRuleKB(project.value, editing.value.id, payload)
      msg.value = '规则知识库条目已更新'
    } else {
      await adminApi.createRuleKB(project.value, payload)
      msg.value = '已新增规则知识库条目'
    }
    editing.value = null
    await load()
  } catch (e) {
    formErr.value = e instanceof ApiError ? e.message : `保存失败：${e.message}`
  } finally {
    saving.value = false
  }
}

async function revertOrDelete(it) {
  const tip = it.builtinId
    ? (isGlobal.value
      ? `确认恢复内置规则 ${it.builtinId}（${it.title}）为系统默认基线？`
      : `确认取消本项目对 ${it.builtinId}（${it.title}）的覆盖并恢复继承全局？`)
    : (it.origin === 'project_override'
      ? `确认删除本项目对案例 ${it.title} 的覆盖并恢复继承全局？`
      : `确认删除规则知识库条目「${it.title}」？`)
  if (!window.confirm(tip)) return
  error.value = ''
  msg.value = ''
  try {
    await adminApi.deleteRuleKB(project.value, it.id)
    msg.value = it.builtinId
      ? (isGlobal.value ? `已恢复 ${it.builtinId} 内置默认基线` : `已恢复 ${it.builtinId} 继承全局`)
      : '已删除条目'
    if (editing.value && editing.value.id === it.id) editing.value = null
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `操作失败：${e.message}`
  }
}

async function quickToggleEnabled(it) {
  error.value = ''
  msg.value = ''
  const nextEnabled = !it.enabled
  const payload = {
    builtinId: it.builtinId || '',
    globalId: it.builtinId ? 0 : (it.id || 0),
    title: it.title,
    category: it.category,
    severity: it.severity,
    problem: !!it.problem,
    enabled: nextEnabled,
    fingerprint: it.fingerprint || '',
    ruleIds: it.ruleIds || [],
    segment: it.segment || '',
    conditionText: it.conditionText || '',
    explanation: it.explanation || '',
    rootCause: it.rootCause || '',
    component: it.component || '',
    advice: it.advice || '',
    notes: it.notes || '',
  }
  try {
    await adminApi.overrideRuleKB(project.value, payload)
    msg.value = `${it.builtinId || it.title} 已${nextEnabled ? '启用' : '停用（诊断将跳过）'}`
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `切换状态失败：${e.message}`
  }
}

async function toggleCustom(r) {
  try {
    await adminApi.setRuleEnabled(project.value, r.id, !r.enabled)
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `操作失败：${e.message}`
  }
}

async function removeCustom(r) {
  if (!window.confirm(`确认删除历史规则 ${r.id}（${r.title}）？`)) return
  try {
    await adminApi.deleteRule(project.value, r.id)
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `删除失败：${e.message}`
  }
}

watch([project, category], load)
onMounted(async () => {
  await loadProjects()
  await load()
})
</script>

<template>
  <div class="card">
    <h3>
      诊断规则知识库
      <span class="meta" style="margin-left:12px">
        {{ loading ? '加载中…' : `共 ${items.length} 条（继承全局 ${items.filter(i => i.inherited).length} · 本级覆盖/新增 ${items.filter(i => !i.inherited).length}）` }}
      </span>
    </h3>
    <p class="meta" style="margin:0 0 10px">
      {{ isGlobal
        ? '当前维护「全局默认」规则知识库：修改或新增后对所有项目默认生效；各项目可在此基础上单独新增或覆盖。'
        : `当前项目（${project}）默认继承全局全部 21 条内置规则与全局案例；可点击「覆盖定制」调整规则级别/根因/排查建议或在本项目停用，也可单独新增本项目案例。`
      }}
    </p>

    <div class="filters">
      <div class="field">
        <label>作用范围</label>
        <select v-if="isSuper" v-model="project" style="min-width:220px">
          <option :value="GLOBAL">全局默认（所有项目默认继承）</option>
          <option v-for="p in projectOptions" :key="p.name" :value="p.name">{{ p.displayName || p.name }}（{{ p.name }}）</option>
        </select>
        <input v-else type="text" :value="project" disabled style="min-width:160px" />
      </div>
      <div class="field">
        <label>来源状态</label>
        <select v-model="originFilter" style="min-width:130px">
          <option value="all">全部条目</option>
          <option value="inherited">继承自全局/内置</option>
          <option value="override">已覆盖定制</option>
          <option value="local">{{ isGlobal ? '全局新增案例' : '本项目新增' }}</option>
          <option value="disabled">已停用</option>
        </select>
      </div>
      <div class="field">
        <label>搜索</label>
        <input type="text" v-model="keyword" placeholder="编号 / 名称 / 指纹 / 关键词" style="width:200px" @keyup.enter="load" />
      </div>
      <div class="actions">
        <button class="btn btn-primary btn-sm" @click="load">查 询</button>
        <button class="btn btn-primary btn-sm" @click="startCreate" :disabled="!project">
          {{ isGlobal ? '新增全局案例' : '新增项目规则/案例' }}
        </button>
      </div>
    </div>

    <div class="cat-tabs" style="margin-bottom:10px">
      <button v-for="c in categories" :key="c" class="btn btn-sm"
        :class="category === c ? 'btn-primary' : 'btn-ghost'" @click="category = c">
        {{ c }}
      </button>
    </div>

    <p v-if="error" class="note">{{ error }}</p>
    <p v-else-if="msg" class="banner">{{ msg }}</p>

    <!-- 内联编辑/覆盖/新增表单 -->
    <div v-if="editing" class="rkb-editor card">
      <h4>
        <template v-if="editing.mode === 'create'">{{ isGlobal ? '新增全局规则知识库案例' : `在项目 ${project} 单独新增规则/案例` }}</template>
        <template v-else-if="editing.mode === 'override'">
          {{ isGlobal ? '覆盖内置基线' : '覆盖继承条目' }}：{{ editing.builtinId ? `${editing.builtinId} · ` : '' }}{{ editing.title }}
        </template>
        <template v-else>编辑条目：{{ editing.builtinId ? `${editing.builtinId} · ` : '' }}{{ editing.title }}</template>
      </h4>
      <div class="rkb-grid">
        <div v-if="!editing.builtinId" class="field" style="grid-column:1 / -1">
          <label>症状指纹{{ editing.mode === 'edit' ? '（编辑时不可修改）' : '（必填，如 R-MEDIA-03@natsim→ua-b）' }}</label>
          <input type="text" v-model="form.fingerprint" class="mono" :disabled="editing.mode === 'edit'" placeholder="R-MEDIA-03@natsim→ua-b" />
        </div>
        <div class="field">
          <label>规则/案例标题</label>
          <input type="text" v-model="form.title" placeholder="简明描述该诊断规则或故障场景" />
        </div>
        <div class="field">
          <label>分类</label>
          <input type="text" v-model="form.category" placeholder="信令 / 媒体质量 / NAT与中继 / 跨跳对比 / 经验案例" />
        </div>
        <div class="field">
          <label>严重级别</label>
          <select v-model="form.severity">
            <option v-for="o in SEVERITY_OPTIONS" :key="o.value" :value="o.value">{{ o.label }}</option>
          </select>
        </div>
        <div class="field">
          <label>状态与判定</label>
          <div class="check-row">
            <label class="chk"><input type="checkbox" v-model="form.enabled" /> 启用（取消勾选则在本级停用，诊断时跳过）</label>
            <label class="chk"><input type="checkbox" v-model="form.problem" /> 判定为故障</label>
          </div>
        </div>
        <div v-if="!editing.builtinId" class="field">
          <label>关联规则 ID（逗号分隔，可选）</label>
          <input type="text" v-model="form.ruleIds" placeholder="R-MEDIA-03, R-SIG-01" />
        </div>
        <div v-if="!editing.builtinId" class="field">
          <label>组件段（可选）</label>
          <input type="text" v-model="form.segment" placeholder="如 natsim→ua-b" />
        </div>
        <div class="field" style="grid-column:1 / -1">
          <label>触发条件（自然语言描述）</label>
          <textarea v-model="form.conditionText" rows="2" placeholder="描述满足什么信令/媒体特征时触发该规则"></textarea>
        </div>
        <div class="field" style="grid-column:1 / -1">
          <label>影响说明</label>
          <textarea v-model="form.explanation" rows="2" placeholder="说明该现象对通话质量或业务的影响"></textarea>
        </div>
        <div class="field" style="grid-column:1 / -1">
          <label>根因结论{{ editing.builtinId ? '（可选，覆盖默认根因说明）' : '（必填）' }}</label>
          <textarea v-model="form.rootCause" rows="2" placeholder="人工确认的根因结论，命中时直接展示给排障人员与 AI"></textarea>
        </div>
        <div class="field">
          <label>责任组件（可选）</label>
          <input type="text" v-model="form.component" placeholder="如 natsim / freeswitch" />
        </div>
        <div class="field">
          <label>备注（可选）</label>
          <input type="text" v-model="form.notes" placeholder="补充记录" />
        </div>
        <div class="field" style="grid-column:1 / -1">
          <label>排查建议</label>
          <textarea v-model="form.advice" rows="2" placeholder="给出推荐的排查步骤与处理建议"></textarea>
        </div>
      </div>
      <p v-if="formErr" class="st-err">{{ formErr }}</p>
      <div class="env-actions">
        <button class="btn btn-primary btn-sm" :disabled="saving" @click="save">{{ saving ? '保存中…' : '保存生效' }}</button>
        <button class="btn btn-ghost btn-sm" @click="cancelEdit">取消</button>
      </div>
    </div>

    <!-- 统一规则知识库卡片列表 -->
    <div v-if="filteredItems.length" class="rule-list">
      <div v-for="it in filteredItems" :key="it.key" class="rule-card" :class="{ disabled: !it.enabled, overridden: it.overridden }">
        <div class="rule-head">
          <span class="mono rule-id">{{ it.builtinId || `#${it.id}` }}</span>
          <b class="rule-name">{{ it.title }}</b>
          <span class="pill" :class="originBadge(it).cls">{{ originBadge(it).text }}</span>
          <span class="pill" :class="it.enabled ? 'pill-ok' : 'pill-problem'">{{ it.enabled ? '启用' : '已停用' }}</span>
          <span class="pill" :class="sevClass(it.severity)">{{ it.severity }}</span>
          <span class="pill" :class="it.problem ? 'pill-problem' : 'pill-info'">
            {{ it.problem ? '判定为故障' : '过程观察' }}
          </span>
          <span class="meta">{{ it.category }} · 命中 {{ it.hitCount || 0 }} 次</span>

          <div class="rule-ops">
            <template v-if="it.inherited">
              <button class="btn btn-primary btn-sm" @click="startOverride(it)">
                {{ isGlobal ? '覆盖基线' : '覆盖定制' }}
              </button>
              <button class="btn btn-ghost btn-sm" @click="quickToggleEnabled(it)">
                {{ it.enabled ? '停用' : '启用' }}
              </button>
            </template>
            <template v-else>
              <button class="btn btn-ghost btn-sm" @click="startEdit(it)">编辑</button>
              <button class="btn btn-ghost btn-sm" @click="quickToggleEnabled(it)">
                {{ it.enabled ? '停用' : '启用' }}
              </button>
              <button v-if="it.canRevert" class="btn btn-ghost btn-sm" @click="revertOrDelete(it)">
                {{ isGlobal ? '恢复内置基线' : '恢复继承全局' }}
              </button>
              <button v-else class="btn btn-ghost btn-sm" @click="revertOrDelete(it)">删除</button>
            </template>
          </div>
        </div>

        <div class="rule-body">
          <p v-if="it.conditionText"><b>触发条件：</b>{{ it.conditionText }}</p>
          <p v-if="it.fingerprint && !it.builtinId" class="mono meta">症状指纹：{{ it.fingerprint }}<span v-if="it.segment"> · 组件段 {{ it.segment }}</span></p>
          <p v-if="it.explanation"><b>影响说明：</b>{{ it.explanation }}</p>
          <p v-if="it.rootCause"><b>根因结论：</b>{{ it.rootCause }}<span v-if="it.component" class="meta">（责任组件：{{ it.component }}）</span></p>
          <p v-if="it.advice"><b>排查建议：</b>{{ it.advice }}</p>
          <p v-if="it.sourceCall || it.updatedAt" class="meta" style="font-size:11.5px">
            <span v-if="it.sourceCall">来源通话：{{ it.sourceCall }}</span>
            <span v-if="it.updatedAt" style="margin-left:10px">最近更新：{{ fmtTime(it.updatedAt) }}</span>
          </p>
        </div>
      </div>
    </div>
    <p v-else-if="!loading" class="empty">没有匹配的诊断规则知识库条目。</p>

    <!-- 历史自定义规则兼容只读/启停区 -->
    <template v-if="customRules.length">
      <h4 class="sec-title">历史自定义规则（{{ customRules.length }}）</h4>
      <div class="rule-list">
        <div v-for="r in customRules" :key="r.id" class="rule-card custom">
          <div class="rule-head">
            <span class="mono rule-id">{{ r.id }}</span>
            <b class="rule-name">{{ r.title }}</b>
            <span class="pill" :class="r.enabled ? 'pill-ok' : 'pill-problem'">{{ r.enabled ? '启用' : '停用' }}</span>
            <div class="rule-ops">
              <button class="btn btn-ghost btn-sm" @click="toggleCustom(r)">{{ r.enabled ? '停用' : '启用' }}</button>
              <button class="btn btn-ghost btn-sm" @click="removeCustom(r)">删除</button>
            </div>
          </div>
          <div class="rule-body"><p>{{ r.naturalText }}</p></div>
        </div>
      </div>
    </template>
  </div>
</template>

<style scoped>
.cat-tabs { display: flex; gap: 6px; flex-wrap: wrap; }
.rkb-editor { background: #f8fafc; margin-bottom: 14px; }
.rkb-editor h4 { margin: 0 0 10px; font-size: 14px; }
.rkb-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
.check-row { display: flex; gap: 14px; flex-wrap: wrap; padding-top: 6px; }
.chk { display: inline-flex; align-items: center; gap: 5px; font-size: 13px; cursor: pointer; }
.rule-list { display: flex; flex-direction: column; gap: 10px; margin-top: 8px; }
.rule-card { border: 1px solid var(--border); border-radius: 8px; padding: 10px 14px; background: #fff; }
.rule-card.overridden { border-left: 3px solid var(--primary); }
.rule-card.disabled { opacity: 0.65; background: #f8fafc; }
.rule-card.custom { background: #f8fafc; }
.rule-head { display: flex; align-items: center; gap: 7px; flex-wrap: wrap; margin-bottom: 6px; }
.rule-id { color: var(--primary); font-weight: 600; font-size: 12.5px; }
.rule-name { font-size: 14px; color: var(--text-1); }
.rule-body p { margin: 3px 0; font-size: 13px; color: var(--text-2); line-height: 1.55; }
.rule-body b { color: var(--text-1); font-weight: 600; }
.rule-ops { margin-left: auto; display: flex; gap: 6px; flex-wrap: wrap; }
.sec-title { margin: 18px 0 8px; font-size: 13.5px; color: var(--text-2); border-bottom: 1px dashed var(--border); padding-bottom: 4px; }
.env-actions { display: flex; gap: 8px; margin-top: 10px; }
.st-err { color: var(--danger); font-size: 12px; }
.pill-warn { background: #fef3c7; color: #b45309; }
</style>
