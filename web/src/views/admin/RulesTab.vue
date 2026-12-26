<script setup>
// RulesTab：诊断规则（M10）——纯自然语言展示全部内置诊断规则（21 条）与历史已沉淀
// 自定义规则；彻底移除新增/编辑规则功能（仅保留已有历史自定义规则的启停与删除维护）。
import { computed, onMounted, ref, watch } from 'vue'
import { ApiError, adminApi } from '../../adminApi'

const props = defineProps({
  me: { type: Object, required: true },
})

const isSuper = computed(() => props.me.role === 'super')
const project = ref(isSuper.value ? 'default' : (props.me.project || ''))
const projectOptions = ref([])

const builtinRules = ref([])
const customRules = ref([])
const loading = ref(false)
const error = ref('')

// 筛选条件：按分类与关键字快速定位规则
const category = ref('全部')
const keyword = ref('')

const categories = computed(() => {
  const set = new Set(['全部'])
  for (const r of builtinRules.value) {
    if (r.category) set.add(r.category)
  }
  return [...set]
})

const filteredBuiltin = computed(() => {
  const kw = keyword.value.trim().toLowerCase()
  return builtinRules.value.filter((r) => {
    if (category.value !== '全部' && r.category !== category.value) return false
    if (!kw) return true
    return [r.id, r.name, r.category, r.condition, r.explanation, r.advice]
      .some((v) => String(v || '').toLowerCase().includes(kw))
  })
})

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
    if (projectOptions.value.length && !projectOptions.value.some((p) => p.name === project.value)) {
      project.value = projectOptions.value[0].name
    }
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `加载项目失败：${e.message}`
  }
}

async function load() {
  if (!project.value) return
  loading.value = true
  error.value = ''
  try {
    const out = await adminApi.rules(project.value)
    builtinRules.value = Array.isArray(out.builtinRules) ? out.builtinRules : []
    customRules.value = Array.isArray(out.rules) ? out.rules : []
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `查询诊断规则失败：${e.message}`
  } finally {
    loading.value = false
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
  if (!window.confirm(`确认删除历史规则 ${r.id}（${r.title}）？`)) return
  error.value = ''
  try {
    await adminApi.deleteRule(project.value, r.id)
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `删除失败：${e.message}`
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
    <h3>诊断规则
      <span class="meta" style="margin-left:12px">
        {{ loading ? '加载中…' : `内置 ${builtinRules.length} 条 · 历史自定义 ${customRules.length} 条` }}
      </span>
    </h3>
    <p class="meta" style="margin:0 0 10px">
      以下为系统当前运行的全部内置诊断规则（以自然语言描述触发条件、故障含义与排查建议）。
    </p>

    <div class="filters">
      <div class="field">
        <label>规则分类</label>
        <div class="cat-tabs">
          <button v-for="c in categories" :key="c" class="btn btn-sm"
            :class="category === c ? 'btn-primary' : 'btn-ghost'" @click="category = c">
            {{ c }}
          </button>
        </div>
      </div>
      <div class="field">
        <label>搜索</label>
        <input type="text" v-model="keyword" placeholder="编号 / 名称 / 关键词" style="width:200px" />
      </div>
      <div v-if="isSuper && projectOptions.length" class="field">
        <label>项目（查看历史自定义规则）</label>
        <select v-model="project" style="min-width:160px">
          <option v-for="p in projectOptions" :key="p.name" :value="p.name">{{ p.displayName || p.name }}（{{ p.name }}）</option>
        </select>
      </div>
    </div>

    <p v-if="error" class="note">{{ error }}</p>

    <!-- 内置诊断规则（21 条自然语言展示） -->
    <div v-if="filteredBuiltin.length" class="rule-list">
      <div v-for="r in filteredBuiltin" :key="r.id" class="rule-card">
        <div class="rule-head">
          <span class="mono rule-id">{{ r.id }}</span>
          <b class="rule-name">{{ r.name }}</b>
          <span class="pill" :class="sevClass(r.severity)">{{ r.severity }}</span>
          <span class="pill" :class="r.problem ? 'pill-problem' : 'pill-info'">
            {{ r.problem ? '判定为故障' : '过程观察' }}
          </span>
          <span class="meta">{{ r.category }} · 置信度 {{ r.confidence }}</span>
        </div>
        <div class="rule-body">
          <p><b>触发条件：</b>{{ r.condition }}</p>
          <p><b>影响说明：</b>{{ r.explanation }}</p>
          <p><b>排查建议：</b>{{ r.advice }}</p>
        </div>
      </div>
    </div>
    <p v-else-if="!loading" class="empty">没有匹配的诊断规则。</p>

    <!-- 历史已沉淀的自定义规则（自然语言只读展示，无新增入口） -->
    <template v-if="customRules.length">
      <h4 class="sec-title">历史自定义规则（{{ customRules.length }}）</h4>
      <div class="rule-list">
        <div v-for="r in customRules" :key="r.id" class="rule-card custom">
          <div class="rule-head">
            <span class="mono rule-id">{{ r.id }}</span>
            <b class="rule-name">{{ r.title }}</b>
            <span class="pill" :class="sevClass(r.severity)">{{ r.severity }}</span>
            <span class="pill" :class="r.enabled ? 'pill-ok' : 'pill-problem'">{{ r.enabled ? '启用' : '停用' }}</span>
            <div class="custom-ops">
              <button class="btn btn-ghost btn-sm" @click="toggle(r)">{{ r.enabled ? '停用' : '启用' }}</button>
              <button class="btn btn-ghost btn-sm" @click="remove(r)">删除</button>
            </div>
          </div>
          <div class="rule-body">
            <p>{{ r.naturalText }}</p>
          </div>
        </div>
      </div>
    </template>
  </div>
</template>

<style scoped>
.cat-tabs { display: flex; gap: 6px; flex-wrap: wrap; }
.rule-list { display: flex; flex-direction: column; gap: 10px; margin-top: 8px; }
.rule-card { border: 1px solid var(--border); border-radius: 8px; padding: 10px 14px; background: #fff; }
.rule-card.custom { background: #f8fafc; }
.rule-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 6px; }
.rule-id { color: var(--primary); font-weight: 600; font-size: 12.5px; }
.rule-name { font-size: 14px; color: var(--text-1); }
.rule-body p { margin: 3px 0; font-size: 13px; color: var(--text-2); line-height: 1.55; }
.rule-body b { color: var(--text-1); font-weight: 600; }
.custom-ops { margin-left: auto; display: flex; gap: 6px; }
.sec-title { margin: 18px 0 8px; font-size: 13.5px; color: var(--text-2); border-bottom: 1px dashed var(--border); padding-bottom: 4px; }
.pill-warn { background: #fef3c7; color: #b45309; }
</style>
