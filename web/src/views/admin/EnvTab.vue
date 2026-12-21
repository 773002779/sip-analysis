<script setup>
// EnvTab：环境组件清单编辑。项目/环境来自概览数据（含已停用项目）；组件行编辑
// （name/role/ips 文本，多个 IP 用逗号/空格分隔），保存前 validateComponentRows
// 校验；「恢复继承全局」= deleteEnvComponents（确认后）。inherited 时显示徽章并
// 提供「从全局默认复制」。
import { computed, onMounted, ref, watch } from 'vue'
import { ApiError, adminApi } from '../../adminApi'
import {
  ROLE_OPTIONS, componentsToRows, rowsToComponents, validateComponentRows,
} from '../../adminModel'

const props = defineProps({
  me: { type: Object, required: true },
})

const isSuper = computed(() => props.me.role === 'super')

// 项目/环境列表：取概览（超管含已停用项目）；项目管理员只有一个项目。
const pairs = ref([])   // [{project, env}]
const project = ref(isSuper.value ? '' : (props.me.project || ''))
const env = ref('')
const projectNames = computed(() => [...new Set(pairs.value.map((p) => p.project))])
const envOptions = computed(() => pairs.value.filter((p) => p.project === project.value).map((p) => p.env))

const loading = ref(false)
const error = ref('')
const data = ref(null)          // GET env components 响应
const rows = ref([])
const rowErrs = ref({})
const saving = ref(false)
const saveOk = ref('')

async function loadPairs() {
  try {
    const ov = await adminApi.overview()
    pairs.value = (ov.projects || []).flatMap((p) => (p.envs || []).map((e) => ({ project: p.name, env: e.env })))
    if (isSuper.value) {
      if (!project.value && projectNames.value.length) project.value = projectNames.value[0]
    }
    if (!envOptions.value.includes(env.value)) env.value = envOptions.value[0] || ''
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `加载项目/环境失败：${e.message}`
  }
}

async function load() {
  if (!project.value || !env.value) {
    data.value = null
    rows.value = []
    return
  }
  loading.value = true
  error.value = ''
  saveOk.value = ''
  try {
    const d = await adminApi.envComponents(project.value, env.value)
    data.value = d
    rows.value = componentsToRows(d.components)
    rowErrs.value = {}
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `加载组件清单失败：${e.message}`
  } finally {
    loading.value = false
  }
}

function addRow() {
  rows.value = [...rows.value, { name: '', role: 'endpoint', ips: '' }]
}

function removeRow(i) {
  rows.value = rows.value.filter((_, idx) => idx !== i)
  rowErrs.value = {}
}

function copyGlobal() {
  if (!data.value?.globalComponents?.length) return
  rows.value = componentsToRows(data.value.globalComponents)
  rowErrs.value = {}
}

async function save() {
  saveOk.value = ''
  const comps = rowsToComponents(rows.value)
  const errs = validateComponentRows(rows.value)
  rowErrs.value = errs
  if (Object.keys(errs).length) return
  if (!comps.length) {
    error.value = '组件清单不能为空；要恢复继承全局请使用「恢复继承」'
    return
  }
  saving.value = true
  try {
    await adminApi.putEnvComponents(project.value, env.value, comps)
    saveOk.value = '组件清单已保存并生效'
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `保存失败：${e.message}`
  } finally {
    saving.value = false
  }
}

async function resetInherit() {
  if (!window.confirm(`确认恢复 ${project.value}/${env.value} 继承全局组件清单？本环境的覆盖将被删除。`)) return
  saving.value = true
  error.value = ''
  try {
    await adminApi.deleteEnvComponents(project.value, env.value)
    saveOk.value = '已恢复继承全局清单'
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `恢复继承失败：${e.message}`
  } finally {
    saving.value = false
  }
}

watch([project, env], load)
onMounted(async () => {
  await loadPairs()
  await load()
})
</script>

<template>
  <div class="card">
    <h3>环境组件
      <span class="meta" style="margin-left:12px">{{ loading ? '加载中…' : data ? `${project} / ${env}` : '' }}</span>
      <span v-if="data && data.inherited" class="pill pill-info" style="margin-left:8px">继承全局</span>
      <span v-else-if="data" class="pill pill-ok" style="margin-left:8px">本环境覆盖</span>
    </h3>

    <div class="filters">
      <div class="field">
        <label>项目</label>
        <select v-model="project" :disabled="!isSuper && project" style="min-width:160px">
          <option v-if="!projectNames.length && project" :value="project">{{ project }}</option>
          <option v-for="p in projectNames" :key="p" :value="p">{{ p }}</option>
        </select>
      </div>
      <div class="field">
        <label>环境</label>
        <select v-model="env" style="min-width:140px">
          <option v-for="e in envOptions" :key="e" :value="e">{{ e }}</option>
        </select>
      </div>
    </div>

    <p v-if="error" class="note">{{ error }}</p>
    <p v-else-if="saveOk" class="banner">{{ saveOk }}</p>

    <template v-if="data">
      <table class="tb" v-if="rows.length">
        <thead>
          <tr>
            <th style="width:180px">组件名</th>
            <th style="width:160px">角色</th>
            <th>IP（多个用逗号或空格分隔）</th>
            <th style="width:70px">操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(r, i) in rows" :key="i">
            <td>
              <input type="text" v-model="r.name" style="width:160px" />
              <div v-if="rowErrs[`name${i}`]" class="st-err">{{ rowErrs[`name${i}`] }}</div>
            </td>
            <td>
              <select v-model="r.role" style="width:140px">
                <option v-for="o in ROLE_OPTIONS" :key="o.value" :value="o.value">{{ o.label }}</option>
              </select>
            </td>
            <td>
              <input type="text" v-model="r.ips" style="width:100%" placeholder="10.0.0.1, fd00::1" />
              <div v-if="rowErrs[`ips${i}`]" class="st-err">{{ rowErrs[`ips${i}`] }}</div>
            </td>
            <td><button class="btn btn-ghost btn-sm" @click="removeRow(i)">删除行</button></td>
          </tr>
        </tbody>
      </table>
      <p v-else class="empty">该环境还没有组件清单。</p>

      <div class="env-actions">
        <button class="btn btn-ghost btn-sm" @click="addRow">添加行</button>
        <button v-if="data.inherited && data.globalComponents?.length" class="btn btn-ghost btn-sm" @click="copyGlobal">
          从全局默认复制
        </button>
        <button class="btn btn-primary btn-sm" :disabled="saving" @click="save">保存</button>
        <button v-if="!data.inherited" class="btn btn-ghost btn-sm" :disabled="saving" @click="resetInherit">恢复继承全局</button>
      </div>
      <p v-if="data.inherited" class="meta" style="margin-top:8px">
        当前继承全局清单（{{ (data.globalComponents || []).length }} 个组件）；保存后即为本环境覆盖。
      </p>
    </template>
    <p v-else-if="!loading && !error" class="empty">请选择项目与环境。</p>
  </div>
</template>

<style scoped>
.env-actions { display: flex; gap: 8px; margin-top: 12px; }
.st-err { color: var(--danger); font-size: 12px; }
</style>
