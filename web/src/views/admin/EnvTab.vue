<script setup>
// EnvTab：环境组件清单编辑 + 组件自动登记（M9）。项目/环境来自概览数据
// （含已停用项目）；组件行编辑（name/role/ips 文本，多个 IP 用逗号/空格分隔），
// 保存前 validateComponentRows 校验；「恢复继承全局」= deleteEnvComponents
// （确认后）。inherited 时显示徽章并提供「从全局默认复制」。
// 自动登记区：采集点列表（agent/HEP 来源徽章 + 在线状态）+ 未登记 IP 候选
// （上报自动发现 → 填名称/角色确认并入清单，或忽略）。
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

// 自动登记（M9）：采集点与候选组件。
const agents = ref([])          // [{agentId, host, source, lastSeen, online}]
const candidates = ref([])      // [{project, env, ip, agentId, source, firstSeen, lastSeen, status}]
const confirming = ref(null)    // {ip, agentId, source} → 弹出名称/角色表单
const confirmForm = ref({ name: '', role: 'endpoint' })
const confirmErr = ref('')
const busyCand = ref(false)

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
    agents.value = []
    candidates.value = []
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
    const [a, c] = await Promise.all([
      adminApi.envAgents(project.value, env.value).catch(() => ({ agents: [] })),
      adminApi.candidates(project.value, env.value).catch(() => ({ candidates: [] })),
    ])
    agents.value = Array.isArray(a.agents) ? a.agents : []
    candidates.value = Array.isArray(c.candidates) ? c.candidates : []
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

// ---- 组件自动登记（M9） ----

function startConfirm(c) {
  confirming.value = { ip: c.ip, agentId: c.agentId, source: c.source }
  // 默认组件名沿用 agent_id（sidecar 约定 agent_id 与组件同名）。
  confirmForm.value = { name: c.agentId || '', role: 'endpoint' }
  confirmErr.value = ''
}

async function doConfirm() {
  if (!confirmForm.value.name.trim()) {
    confirmErr.value = '组件名不能为空'
    return
  }
  busyCand.value = true
  confirmErr.value = ''
  error.value = ''
  try {
    await adminApi.confirmCandidate(project.value, env.value, confirming.value.ip,
      confirmForm.value.name.trim(), confirmForm.value.role)
    saveOk.value = `已把 ${confirming.value.ip} 登记为组件 ${confirmForm.value.name.trim()}`
    confirming.value = null
    await load()
  } catch (e) {
    confirmErr.value = e instanceof ApiError ? e.message : `确认失败：${e.message}`
  } finally {
    busyCand.value = false
  }
}

async function ignoreCandidate(c) {
  if (!window.confirm(`确认忽略候选 IP ${c.ip}？上报不会再提醒（可从组件清单手工登记）。`)) return
  busyCand.value = true
  error.value = ''
  try {
    await adminApi.ignoreCandidate(project.value, env.value, c.ip)
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `忽略失败：${e.message}`
  } finally {
    busyCand.value = false
  }
}

function fmtTime(ms) { return ms ? new Date(ms).toLocaleString('zh-CN', { hour12: false }) : '—' }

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

    <!-- 采集点（M9）：来源徽章区分 sidecar agent 与 HEP 直报 -->
    <h4 class="sec-title">采集点（{{ agents.length }}）</h4>
    <table class="tb" v-if="agents.length">
      <thead>
        <tr><th>agent_id</th><th>主机</th><th>采集方式</th><th>最近上报</th><th>状态</th></tr>
      </thead>
      <tbody>
        <tr v-for="a in agents" :key="a.agentId">
          <td class="mono">{{ a.agentId }}</td>
          <td class="mono">{{ a.host || '—' }}</td>
          <td>
            <span class="pill" :class="a.source === 'hep' ? 'pill-info' : 'pill-ok'">
              {{ a.source === 'hep' ? 'HEP 直报' : 'agent 抓包' }}
            </span>
          </td>
          <td class="mono">{{ fmtTime(a.lastSeen) }}</td>
          <td>
            <span class="pill" :class="a.online ? 'pill-ok' : 'pill-problem'">{{ a.online ? '在线' : '离线' }}</span>
          </td>
        </tr>
      </tbody>
    </table>
    <p v-else class="empty">该环境尚无采集点上报。</p>

    <!-- 候选组件（M9）：上报自动发现的未登记 IP -->
    <h4 class="sec-title">未登记 IP 候选（{{ candidates.length }}）</h4>
    <p class="meta" style="margin:0 0 6px">上报数据里出现、但不在组件清单里的 IP 会自动登记到这里；确认后并入组件清单（拓扑不再显示 unknown），或忽略。</p>
    <div v-if="confirming" class="card" style="margin-bottom:10px">
      <h4 style="margin:0 0 8px">确认候选组件 {{ confirming.ip }}
        <span class="meta">（观测采集点 {{ confirming.agentId || '—' }} · {{ confirming.source === 'hep' ? 'HEP' : 'agent' }}）</span>
      </h4>
      <div class="filters" style="margin-bottom:0">
        <div class="field">
          <label>组件名</label>
          <input type="text" v-model="confirmForm.name" style="width:180px" />
        </div>
        <div class="field">
          <label>角色</label>
          <select v-model="confirmForm.role" style="width:150px">
            <option v-for="o in ROLE_OPTIONS" :key="o.value" :value="o.value">{{ o.label }}</option>
          </select>
        </div>
        <div class="actions">
          <button class="btn btn-primary btn-sm" :disabled="busyCand" @click="doConfirm">确认并入清单</button>
          <button class="btn btn-ghost btn-sm" @click="confirming = null">取消</button>
        </div>
      </div>
      <p v-if="confirmErr" class="st-err">{{ confirmErr }}</p>
    </div>
    <table class="tb" v-if="candidates.length">
      <thead>
        <tr><th>IP</th><th>观测采集点</th><th>来源</th><th>首次观测</th><th>最近观测</th><th style="width:190px">操作</th></tr>
      </thead>
      <tbody>
        <tr v-for="c in candidates" :key="c.ip">
          <td class="mono">{{ c.ip }}</td>
          <td class="mono">{{ c.agentId || '—' }}</td>
          <td>
            <span class="pill" :class="c.source === 'hep' ? 'pill-info' : 'pill-ok'">
              {{ c.source === 'hep' ? 'HEP' : 'agent' }}
            </span>
          </td>
          <td class="mono">{{ fmtTime(c.firstSeen) }}</td>
          <td class="mono">{{ fmtTime(c.lastSeen) }}</td>
          <td>
            <button class="btn btn-primary btn-sm" :disabled="busyCand" @click="startConfirm(c)">确认</button>
            <button class="btn btn-ghost btn-sm" style="margin-left:4px" :disabled="busyCand" @click="ignoreCandidate(c)">忽略</button>
          </td>
        </tr>
      </tbody>
    </table>
    <p v-else class="empty">没有待确认的候选 IP。</p>

    <!-- 组件清单编辑 -->
    <h4 class="sec-title">组件清单</h4>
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
.sec-title { margin: 16px 0 8px; font-size: 13.5px; color: var(--text-2); border-bottom: 1px dashed var(--border); padding-bottom: 4px; }
</style>
