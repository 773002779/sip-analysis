<script setup>
// RulesTab：自定义规则管理（M9 全局两层）——作用域（全局默认 / 项目）切换；
// 全局条目只读（可「复制为项目自定义」预填新建表单，超管可「发布到项目」）；
// 项目条目全功能 CRUD。诊断回落：项目启用规则 + 全局默认中未被同触发键
// 遮蔽的规则；同键项目规则覆盖全局。
import { computed, onMounted, ref, watch } from 'vue'
import { ApiError, adminApi } from '../../adminApi'
import { fmtTime, rulePayload, ruleToForm, validateRuleForm } from '../../adminModel'

const props = defineProps({
  me: { type: Object, required: true },
})

const isSuper = computed(() => props.me.role === 'super')
const GLOBAL = '__global__' // 全局默认作用域（与服务端 store.GlobalProject 一致）
const project = ref(isSuper.value ? '' : (props.me.project || ''))
const projectOptions = ref([])

const rules = ref([])
const loading = ref(false)
const error = ref('')
const msg = ref('')

const isGlobal = computed(() => project.value === GLOBAL)

const editing = ref(null)   // null=关闭；{id: string|null}
const form = ref(ruleToForm(null))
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
    rules.value = []
    return
  }
  loading.value = true
  error.value = ''
  msg.value = ''
  try {
    const out = await adminApi.rules(project.value)
    rules.value = Array.isArray(out.rules) ? out.rules : []
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `查询规则失败：${e.message}`
  } finally {
    loading.value = false
  }
}

function startCreate() {
  editing.value = { id: null }
  form.value = ruleToForm(null)
  formErrs.value = {}
}

// 从现有条目预填新建表单（全局只读条目的「复制为项目自定义」）。
function startCopy(r) {
  editing.value = { id: null }
  form.value = ruleToForm(r)
  formErrs.value = {}
}

function startEdit(r) {
  editing.value = { id: r.id }
  form.value = ruleToForm(r)
  formErrs.value = {}
}

function cancelEdit() {
  editing.value = null
  formErrs.value = {}
}

async function save() {
  const errs = validateRuleForm(form.value)
  formErrs.value = errs
  if (Object.keys(errs).length) return
  saving.value = true
  error.value = ''
  try {
    if (editing.value.id == null) {
      await adminApi.createRule(project.value, rulePayload(form.value))
    } else {
      await adminApi.updateRule(project.value, editing.value.id, rulePayload(form.value))
    }
    editing.value = null
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `保存失败：${e.message}`
  } finally {
    saving.value = false
  }
}

async function toggle(r) {
  error.value = ''
  try {
    await adminApi.setRuleEnabled(project.value, r.id, !r.enabled)
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `操作失败：${e.message}`
  }
}

async function remove(r) {
  if (!window.confirm(`确认删除规则 ${r.id}（${r.title}）？`)) return
  error.value = ''
  try {
    await adminApi.deleteRule(project.value, r.id)
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `删除失败：${e.message}`
  }
}

// 发布到项目：超管把当前条目复制到指定项目（目标项目重新取号；同触发键
// 冲突时服务端 409 并提示）。
async function publish(r) {
  const target = window.prompt('发布（复制）到项目（项目英文标识）：')
  if (!target) return
  error.value = ''
  msg.value = ''
  try {
    const out = await adminApi.publishRule(r.id, target.trim())
    msg.value = `已发布规则 ${r.id} 到项目 ${target.trim()}（新 ID ${out.id}）`
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `发布失败：${e.message}`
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
    <h3>自定义规则<span class="meta" style="margin-left:12px">{{ loading ? '加载中…' : `共 ${rules.length} 条` }}</span></h3>

    <div class="filters">
      <div v-if="isSuper" class="field">
        <label>作用范围</label>
        <select v-model="project" style="min-width:220px">
          <option :value="GLOBAL">全局默认（只读，项目未覆盖时生效）</option>
          <option v-for="p in projectOptions" :key="p.name" :value="p.name">{{ p.displayName || p.name }}（{{ p.name }}）</option>
        </select>
      </div>
      <div v-else class="field">
        <label>项目</label>
        <input type="text" :value="project" disabled style="min-width:160px" />
      </div>
      <div class="actions">
        <button v-if="!isGlobal" class="btn btn-primary btn-sm" @click="startCreate" :disabled="!project">新增规则</button>
      </div>
    </div>
    <p v-if="isGlobal" class="note">全局默认规则只读：所有项目的诊断都会评估这里启用中的规则（项目内同触发键规则会覆盖）。修改请在具体项目下「复制为项目自定义」。</p>
    <p v-if="error" class="note">{{ error }}</p>
    <p v-else-if="msg" class="banner">{{ msg }}</p>

    <div v-if="editing" class="card" style="margin-bottom:12px">
      <h3>{{ editing.id == null ? (form.title ? '复制为项目自定义' : '新增自定义规则') : `编辑规则 ${editing.id}` }}</h3>
      <div class="kb-grid">
        <div class="field">
          <label>标题（必填）</label>
          <input type="text" v-model="form.title" />
          <span v-if="formErrs.title" class="st-err">{{ formErrs.title }}</span>
        </div>
        <div class="field">
          <label>级别</label>
          <select v-model="form.severity">
            <option value="严重">严重</option>
            <option value="重要">重要</option>
            <option value="提示">提示</option>
          </select>
        </div>
        <div class="field">
          <label>置信度（0–1）</label>
          <input type="number" v-model.number="form.confidence" min="0" max="1" step="0.1" style="width:120px" />
          <span v-if="formErrs.confidence" class="st-err">{{ formErrs.confidence }}</span>
        </div>
        <label class="rule-check">
          <input type="checkbox" v-model="form.problem" /> 作为问题结论
        </label>
        <div class="field" style="grid-column: 1 / -1">
          <label>需命中的内置规则 ID（多个用逗号分隔）</label>
          <input type="text" v-model="form.ruleIds" placeholder="R-MEDIA-03, R-SIG-01" />
          <span v-if="formErrs.ruleIds" class="st-err">{{ formErrs.ruleIds }}</span>
        </div>
        <div class="field">
          <label>组件段（精确匹配，空=不限）</label>
          <input type="text" v-model="form.segment" placeholder="如 natsim→ua-b" />
        </div>
        <div class="field">
          <label>最终响应码（空=不限）</label>
          <input type="text" v-model="form.sipCode" placeholder="如 486" style="width:120px" />
          <span v-if="formErrs.sipCode" class="st-err">{{ formErrs.sipCode }}</span>
        </div>
        <div class="field" style="grid-column: 1 / -1">
          <label>结论文本（必填）</label>
          <textarea v-model="form.text" rows="2"></textarea>
          <span v-if="formErrs.text" class="st-err">{{ formErrs.text }}</span>
        </div>
        <div class="field" style="grid-column: 1 / -1">
          <label>根因说明</label>
          <textarea v-model="form.cause" rows="2"></textarea>
        </div>
        <label class="rule-check" style="grid-column: 1 / -1">
          <input type="checkbox" v-model="form.enabled" /> 启用该规则
        </label>
      </div>
      <div class="env-actions">
        <button class="btn btn-primary btn-sm" :disabled="saving" @click="save">保存</button>
        <button class="btn btn-ghost btn-sm" @click="cancelEdit">取消</button>
      </div>
    </div>

    <table class="tb" v-if="rules.length">
      <thead>
        <tr>
          <th>ID</th><th>标题</th><th>级别</th><th>置信度</th><th>组件段</th>
          <th>响应码</th><th>状态</th><th>创建时间</th><th style="width:230px">操作</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="r in rules" :key="r.id">
          <td class="mono">{{ r.id }}</td>
          <td class="ellip" style="max-width:220px" :title="r.title">{{ r.title }}</td>
          <td>{{ r.severity }}</td>
          <td>{{ r.confidence }}</td>
          <td class="mono ellip" style="max-width:140px">{{ r.segment || '—' }}</td>
          <td class="mono">{{ r.sipCode || '—' }}</td>
          <td>
            <span class="pill" :class="r.enabled ? 'pill-ok' : 'pill-problem'">{{ r.enabled ? '启用' : '停用' }}</span>
          </td>
          <td class="mono">{{ fmtTime(r.createdAt) }}</td>
          <td>
            <template v-if="isGlobal">
              <button class="btn btn-ghost btn-sm" @click="startCopy(r)">复制为项目自定义</button>
              <button v-if="isSuper" class="btn btn-ghost btn-sm" style="margin-left:4px" @click="publish(r)">发布到项目</button>
            </template>
            <template v-else>
              <button class="btn btn-ghost btn-sm" @click="startEdit(r)">编辑</button>
              <button class="btn btn-ghost btn-sm" style="margin-left:4px" @click="toggle(r)">{{ r.enabled ? '停用' : '启用' }}</button>
              <button class="btn btn-ghost btn-sm" style="margin-left:4px" @click="remove(r)">删除</button>
            </template>
          </td>
        </tr>
      </tbody>
    </table>
    <p v-else-if="!loading" class="empty">暂无自定义规则。</p>
  </div>
</template>

<style scoped>
.kb-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
.st-err { color: var(--danger); font-size: 12px; }
.rule-check { display: flex; align-items: center; gap: 6px; font-size: 13px; }
.env-actions { display: flex; gap: 8px; margin-top: 12px; }
</style>
