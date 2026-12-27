<script setup>
// EnvTab：环境组件与采集点管理（M12 精简版）：
//   1. 采集点列表即唯一视图：第一列显示采集类型（agent 抓包 / HEP 直报 / WebRTC 遥测）
//      与采集端 IP；离线采集点默认收缩成一行摘要，点展开图标后再显示运行详情；
//      操作列提供「停止采集 / 恢复采集」（心跳热下发，Agent 收到后丢弃信令与媒体包）；
//   2. 环境/项目必须在概览页先创建（M12 采集准入：未登记租户的上报一律拒绝），
//      组件清单随采集点的「配置采集组件」维护，不再有独立的候选/清单两张表。
import { computed, onMounted, ref, watch } from 'vue'
import { ApiError, adminApi } from '../../adminApi'
import {
  ROLE_OPTIONS, componentsToRows, rowsToComponents, validateComponentRows,
} from '../../adminModel'

const props = defineProps({
  me: { type: Object, required: true },
})

const isSuper = computed(() => props.me.role === 'super')

const pairs = ref([])
const project = ref(isSuper.value ? '' : (props.me.project || ''))
const env = ref('')
const projectNames = computed(() => [...new Set(pairs.value.map((p) => p.project))])
const envOptions = computed(() => pairs.value.filter((p) => p.project === project.value).map((p) => p.env))

const loading = ref(false)
const error = ref('')
const saveOk = ref('')

// 采集点（Agent）与绑定组件
const agentScope = ref('env') // 'env' | 'all'
const agents = ref([])
const reassigning = ref(null)
const reassignBusy = ref(false)
const reassignErr = ref('')
const captureBusyId = ref('') // 正在执行停止/恢复采集的 agent

// 离线行收缩：默认折叠，展开的 agentId 集合
const expanded = ref(new Set())
function toggleExpand(id) {
  const next = new Set(expanded.value)
  if (next.has(id)) next.delete(id)
  else next.add(id)
  expanded.value = next
}

// 编辑某 Agent 负责采集的组件与 SIP 端口（保存后经心跳热下发给 Agent）
const bindingAgent = ref(null)
const bindingBusy = ref(false)
const bindingErr = ref('')

const ROLE_LABEL_MAP = Object.fromEntries(ROLE_OPTIONS.map((o) => [o.value, o.label]))

// 采集端 IP：部署 agent 的主机/容器出口 IP（服务端按上报链路对端地址登记）。
// WebRTC 遥测即上报终端的 IP；无登记值时回落主机名。
function captureIPs(a) {
  return a.captureIp ? [a.captureIp] : (a.host ? [a.host] : [])
}

function sourceBadge(src) {
  if (src === 'hep') return { text: 'HEP 直报', cls: 'pill-info' }
  if (src === 'webrtc') return { text: 'WebRTC 遥测', cls: 'pill-warn' }
  return { text: 'Agent 抓包', cls: 'pill-ok' }
}

// 在线/离线分组：离线默认收缩（M12）
const onlineAgents = computed(() => agents.value.filter((a) => a.online))
const offlineAgents = computed(() => agents.value.filter((a) => !a.online))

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

async function loadAgentsOnly() {
  try {
    const a = agentScope.value === 'all' && isSuper.value
      ? await adminApi.allAgents()
      : (project.value && env.value ? await adminApi.envAgents(project.value, env.value) : { agents: [] })
    agents.value = Array.isArray(a.agents) ? a.agents : []
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `加载采集点失败：${e.message}`
  }
}

async function load() {
  if (!project.value || !env.value) {
    if (agentScope.value === 'env') agents.value = []
    return
  }
  loading.value = true
  error.value = ''
  saveOk.value = ''
  try {
    await loadAgentsOnly()
  } finally {
    loading.value = false
  }
}

function startReassign(a) {
  reassigning.value = {
    agentId: a.agentId,
    project: a.project || (project.value || 'default'),
    env: a.env || (env.value || 'default'),
    host: a.host || '',
  }
  reassignErr.value = ''
}

async function doReassign() {
  if (!reassigning.value) return
  const targetProj = reassigning.value.project.trim()
  const targetEnv = reassigning.value.env.trim()
  if (!targetProj || !targetEnv) {
    reassignErr.value = '目标项目与环境均不能为空'
    return
  }
  reassignBusy.value = true
  reassignErr.value = ''
  error.value = ''
  try {
    await adminApi.reassignAgent(reassigning.value.agentId, targetProj, targetEnv)
    saveOk.value = `已将采集点 ${reassigning.value.agentId} 归属修改为 ${targetProj}/${targetEnv}（agent 下次心跳将自动热生效）`
    reassigning.value = null
    await loadPairs()
    await load()
  } catch (e) {
    reassignErr.value = e instanceof ApiError ? e.message : `修改归属失败：${e.message}`
  } finally {
    reassignBusy.value = false
  }
}

// 停止/恢复采集（M12）：写服务端标记，agent 下个心跳（15s 内）热生效后
// 丢弃抓到的信令与媒体包。
async function setCapture(a, stop) {
  const verb = stop ? '停止' : '恢复'
  if (!window.confirm(`确认${verb}采集点 ${a.agentId} 在 ${a.project}/${a.env} 的数据采集？${stop ? '该采集点将不再上报任何信令与媒体数据（心跳保留，可随时恢复）。' : ''}`)) return
  captureBusyId.value = a.agentId
  error.value = ''
  saveOk.value = ''
  try {
    await adminApi.setAgentCapture(a.project || project.value, a.env || env.value, a.agentId, stop)
    saveOk.value = `已${verb}采集点 ${a.agentId} 的采集（agent 下次心跳 15 秒内热生效）`
    await loadAgentsOnly()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `${verb}采集失败：${e.message}`
  } finally {
    captureBusyId.value = ''
  }
}

function startBindComponents(a) {
  const list = (a.assignedComponents || []).map((c) => ({
    name: c.componentName || '',
    role: c.role || 'endpoint',
    ips: (c.ips || []).join(', '),
    sipPorts: (c.sipPorts || []).join(', '),
  }))
  bindingAgent.value = {
    agentId: a.agentId,
    project: a.project || project.value,
    env: a.env || env.value,
    rows: list,
    errs: {},
  }
  bindingErr.value = ''
}

function addBindingRow() {
  if (!bindingAgent.value) return
  bindingAgent.value.rows.push({ name: '', role: 'endpoint', ips: '', sipPorts: '5060' })
}

function removeBindingRow(idx) {
  if (!bindingAgent.value) return
  bindingAgent.value.rows.splice(idx, 1)
}

async function saveAgentBindings() {
  if (!bindingAgent.value) return
  const b = bindingAgent.value
  const comps = rowsToComponents(b.rows)
  const errs = validateComponentRows(b.rows)
  b.errs = errs
  if (Object.keys(errs).length) return
  bindingBusy.value = true
  bindingErr.value = ''
  error.value = ''
  try {
    await adminApi.putAgentComponents(b.project, b.env, b.agentId, comps)
    saveOk.value = `已更新采集点 ${b.agentId} 的采集组件关系（共 ${comps.length} 个组件），agent 下次心跳（15 秒内）自动热下发分流规则`
    bindingAgent.value = null
    await load()
  } catch (e) {
    bindingErr.value = e instanceof ApiError ? e.message : `保存绑定失败：${e.message}`
  } finally {
    bindingBusy.value = false
  }
}

function formatDetected(list) {
  if (!Array.isArray(list) || !list.length) return '—'
  return list.map((d) => {
    const nm = d.name ? `${d.name}(${ROLE_LABEL_MAP[d.role] || d.role || ''})` : (ROLE_LABEL_MAP[d.role] || d.role || '组件')
    const ps = Array.isArray(d.ports) && d.ports.length ? `:${d.ports.join(',')}` : ''
    const ipTxt = Array.isArray(d.ips) && d.ips.length ? d.ips.join(',') : (d.ip || '')
    return `${ipTxt} ${nm}${ps}`.trim()
  }).join('；')
}

function fmtTime(ms) { return ms ? new Date(ms).toLocaleString('zh-CN', { hour12: false }) : '—' }

watch([project, env], load)
watch(agentScope, loadAgentsOnly)
onMounted(async () => {
  await loadPairs()
  await load()
})
</script>

<template>
  <div class="card">
    <h3>环境组件与采集点
      <span class="meta" style="margin-left:12px">{{ loading ? '加载中…' : project && env ? `${project} / ${env}` : '' }}</span>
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
      <span class="meta" style="align-self:flex-end">
        项目/环境请先在「概览」页创建——未登记的租户上报会被服务端拒绝
      </span>
    </div>

    <p v-if="error" class="note">{{ error }}</p>
    <p v-else-if="saveOk" class="banner">{{ saveOk }}</p>

    <!-- 修改归属 -->
    <div v-if="reassigning" class="card sub-panel">
      <h4 style="margin:0 0 8px">修改采集点归属：<span class="mono">{{ reassigning.agentId }}</span>
        <span v-if="reassigning.host" class="meta">（主机 {{ reassigning.host }}）</span>
      </h4>
      <div class="filters" style="margin-bottom:0">
        <div class="field">
          <label>目标项目</label>
          <input type="text" v-model="reassigning.project" style="width:160px" placeholder="须为已登记项目名" />
        </div>
        <div class="field">
          <label>目标环境</label>
          <input type="text" v-model="reassigning.env" placeholder="如 default / prod" style="width:160px" />
        </div>
        <div class="actions">
          <button class="btn btn-primary btn-sm" :disabled="reassignBusy" @click="doReassign">
            {{ reassignBusy ? '保存中…' : '确认修改' }}
          </button>
          <button class="btn btn-ghost btn-sm" @click="reassigning = null">取消</button>
        </div>
      </div>
      <p v-if="reassignErr" class="st-err">{{ reassignErr }}</p>
    </div>

    <!-- 编辑某 Agent 负责采集的组件及 SIP 端口 -->
    <div v-if="bindingAgent" class="card sub-panel">
      <h4 style="margin:0 0 8px">
        配置采集点 <span class="mono">{{ bindingAgent.agentId }}</span> 负责采集的组件
        <span class="meta">（{{ bindingAgent.project }} / {{ bindingAgent.env }} · 保存后 15s 内经心跳热下发分流规则）</span>
      </h4>
      <table class="tb" v-if="bindingAgent.rows.length">
        <thead>
          <tr><th>组件名</th><th style="width:140px">角色</th><th>绑定 IP（逗号分隔）</th><th style="width:150px">SIP 端口（区分同IP多组件）</th><th style="width:70px">操作</th></tr>
        </thead>
        <tbody>
          <tr v-for="(br, idx) in bindingAgent.rows" :key="idx">
            <td>
              <input type="text" v-model="br.name" style="width:150px" placeholder="如 kamailio / freeswitch" />
              <div v-if="bindingAgent.errs[`name${idx}`]" class="st-err">{{ bindingAgent.errs[`name${idx}`] }}</div>
            </td>
            <td>
              <select v-model="br.role" style="width:128px">
                <option v-for="o in ROLE_OPTIONS" :key="o.value" :value="o.value">{{ o.label }}</option>
              </select>
            </td>
            <td>
              <input type="text" v-model="br.ips" style="width:100%" placeholder="172.20.0.2" />
              <div v-if="bindingAgent.errs[`ips${idx}`]" class="st-err">{{ bindingAgent.errs[`ips${idx}`] }}</div>
            </td>
            <td>
              <input type="text" v-model="br.sipPorts" style="width:136px" placeholder="5060 或 5080" />
              <div v-if="bindingAgent.errs[`sipPorts${idx}`]" class="st-err">{{ bindingAgent.errs[`sipPorts${idx}`] }}</div>
            </td>
            <td><button class="btn btn-ghost btn-sm" @click="removeBindingRow(idx)">移除</button></td>
          </tr>
        </tbody>
      </table>
      <p v-else class="empty" style="padding:8px 0">该 Agent 当前未绑定组件，点击下方「添加组件」绑定要分流采集的目标组件。</p>
      <p v-if="bindingErr" class="st-err">{{ bindingErr }}</p>
      <div class="env-actions">
        <button class="btn btn-ghost btn-sm" @click="addBindingRow">添加组件</button>
        <button class="btn btn-primary btn-sm" :disabled="bindingBusy" @click="saveAgentBindings">
          {{ bindingBusy ? '保存中…' : '保存绑定并热下发' }}
        </button>
        <button class="btn btn-ghost btn-sm" @click="bindingAgent = null">取消</button>
      </div>
    </div>

    <!-- 采集点列表（在线在上；离线默认收缩，点 ▸ 展开） -->
    <table class="tb" v-if="onlineAgents.length || offlineAgents.length">
      <thead>
        <tr>
          <th style="width:34px"></th>
          <th style="width:190px">采集类型 / 采集端 IP</th>
          <th>Agent / 负责采集的组件</th>
          <th v-if="agentScope === 'all'" style="width:130px">归属租户</th>
          <th style="width:150px">最近上报</th>
          <th style="width:225px">操作</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="a in onlineAgents" :key="`on-${a.project}/${a.env}/${a.agentId}`">
          <td></td>
          <td>
            <span class="pill" :class="sourceBadge(a.source).cls">{{ sourceBadge(a.source).text }}</span>
            <span class="pill pill-ok" style="margin-left:4px">在线</span>
            <div class="meta mono" style="margin-top:3px">{{ captureIPs(a).join(', ') || '—' }}</div>
          </td>
          <td>
            <div class="mono"><b>{{ a.agentId }}</b>
              <span v-if="a.overridden" class="pill pill-info" style="margin-left:4px" title="归属已由控制台覆盖">已改归属</span>
              <span v-if="a.captureDisabled" class="pill pill-problem" style="margin-left:4px">已停止采集</span>
            </div>
            <div v-if="a.assignedComponents && a.assignedComponents.length" class="comp-chips" style="margin-top:4px">
              <div v-for="c in a.assignedComponents" :key="c.componentName" class="comp-chip">
                <b>{{ c.componentName }}</b>
                <span class="meta">{{ ROLE_LABEL_MAP[c.role] || c.role || '' }}</span>
                <span class="mono meta">{{ (c.ips || []).join(',') }}<template v-if="c.sipPorts?.length">:{{ c.sipPorts.join(',') }}</template></span>
              </div>
            </div>
            <span v-else class="meta">未绑定独立组件（默认按 agent_id 单组件上报）</span>
            <div v-if="a.statusDetail" class="st-err">{{ a.statusDetail }}</div>
          </td>
          <td v-if="agentScope === 'all'" class="mono">{{ a.project }} / {{ a.env }}</td>
          <td class="mono">{{ fmtTime(a.lastSeen) }}</td>
          <td>
            <button v-if="a.source !== 'hep'" class="btn btn-ghost btn-sm" @click="startBindComponents(a)">配置采集组件</button>
            <button class="btn btn-ghost btn-sm" style="margin-left:4px" :disabled="captureBusyId === a.agentId" @click="setCapture(a, !a.captureDisabled)">
              {{ captureBusyId === a.agentId ? '执行中…' : (a.captureDisabled ? '恢复采集' : '停止采集') }}
            </button>
            <button v-if="isSuper && a.source !== 'hep'" class="btn btn-ghost btn-sm" style="margin-left:4px" @click="startReassign(a)">改归属</button>
          </td>
        </tr>
        <!-- 离线：默认收缩成一行，点 ▸ 展开完整行 -->
        <template v-for="a in offlineAgents" :key="`off-${a.project}/${a.env}/${a.agentId}`">
          <tr class="offline-row" v-if="!expanded.has(a.agentId)">
            <td>
              <button class="expander" :title="`展开 ${a.agentId}`" @click="toggleExpand(a.agentId)">▸</button>
            </td>
            <td>
              <span class="pill" :class="sourceBadge(a.source).cls">{{ sourceBadge(a.source).text }}</span>
              <span class="pill pill-problem" style="margin-left:4px">离线</span>
              <span class="meta mono" style="margin-left:6px">{{ a.agentId }}</span>
            </td>
            <td class="meta">{{ captureIPs(a).join(', ') || '—' }} · 上次上报 {{ fmtTime(a.lastSeen) }}（点击 ▸ 展开详情）</td>
            <td v-if="agentScope === 'all'" class="mono">{{ a.project }} / {{ a.env }}</td>
            <td class="mono">{{ fmtTime(a.lastSeen) }}</td>
            <td>
              <button v-if="a.source !== 'hep'" class="btn btn-ghost btn-sm" @click="startBindComponents(a)">配置采集组件</button>
              <button class="btn btn-ghost btn-sm" style="margin-left:4px" :disabled="captureBusyId === a.agentId" @click="setCapture(a, !a.captureDisabled)">
                {{ captureBusyId === a.agentId ? '执行中…' : (a.captureDisabled ? '恢复采集' : '停止采集') }}
              </button>
            </td>
          </tr>
          <tr v-else class="offline-row">
            <td>
              <button class="expander" title="收起" @click="toggleExpand(a.agentId)">▾</button>
            </td>
            <td>
              <span class="pill" :class="sourceBadge(a.source).cls">{{ sourceBadge(a.source).text }}</span>
              <span class="pill pill-problem" style="margin-left:4px">离线</span>
              <div class="meta mono" style="margin-top:3px">{{ captureIPs(a).join(', ') || '—' }}</div>
            </td>
            <td>
              <div class="mono"><b>{{ a.agentId }}</b>
                <span v-if="a.overridden" class="pill pill-info" style="margin-left:4px">已改归属</span>
                <span v-if="a.captureDisabled" class="pill pill-problem" style="margin-left:4px">已停止采集</span>
              </div>
              <div class="meta mono" style="font-size:11.5px">
                主机 {{ a.host || '—' }}
                <template v-if="a.iface"> · {{ a.iface }}</template>
                <template v-if="a.version"> · v{{ a.version }}</template>
              </div>
              <div v-if="a.assignedComponents && a.assignedComponents.length" class="comp-chips" style="margin-top:4px">
                <div v-for="c in a.assignedComponents" :key="c.componentName" class="comp-chip">
                  <b>{{ c.componentName }}</b>
                  <span class="mono meta">{{ (c.ips || []).join(',') }}<template v-if="c.sipPorts?.length">:{{ c.sipPorts.join(',') }}</template></span>
                </div>
              </div>
              <div v-if="a.detected && a.detected.length" class="meta" style="margin-top:3px">
                自动识别：{{ formatDetected(a.detected) }}
              </div>
            </td>
            <td v-if="agentScope === 'all'" class="mono">{{ a.project }} / {{ a.env }}</td>
            <td class="mono">{{ fmtTime(a.lastSeen) }}</td>
            <td>
              <button v-if="a.source !== 'hep'" class="btn btn-ghost btn-sm" @click="startBindComponents(a)">配置采集组件</button>
              <button class="btn btn-ghost btn-sm" style="margin-left:4px" :disabled="captureBusyId === a.agentId" @click="setCapture(a, !a.captureDisabled)">
                {{ captureBusyId === a.agentId ? '执行中…' : (a.captureDisabled ? '恢复采集' : '停止采集') }}
              </button>
              <button v-if="isSuper && a.source !== 'hep'" class="btn btn-ghost btn-sm" style="margin-left:4px" @click="startReassign(a)">改归属</button>
            </td>
          </tr>
        </template>
      </tbody>
    </table>
    <p v-else class="empty">{{ agentScope === 'all' ? '全平台尚无采集点上报。' : '该环境尚无采集点上报。' }}</p>

    <div v-if="isSuper" class="scope-switch" style="margin-top:10px">
      <span class="meta" style="margin-right:6px">视图：</span>
      <button class="btn btn-sm" :class="agentScope === 'env' ? 'btn-primary' : 'btn-ghost'" @click="agentScope = 'env'">当前环境</button>
      <button class="btn btn-sm" :class="agentScope === 'all' ? 'btn-primary' : 'btn-ghost'" @click="agentScope = 'all'">全平台</button>
    </div>
  </div>
</template>

<style scoped>
.env-actions { display: flex; gap: 8px; margin-top: 12px; }
.st-err { color: var(--danger); font-size: 12px; }
.sub-panel { margin: 8px 0 12px; background: #f8fafc; }
.comp-chips { display: flex; flex-direction: column; gap: 4px; }
.comp-chip { display: inline-flex; align-items: center; gap: 6px; flex-wrap: wrap; background: #f1f5f9; border: 1px solid var(--border); border-radius: 6px; padding: 3px 8px; font-size: 12px; width: fit-content; }
.scope-switch { display: flex; gap: 4px; align-items: center; }
.pill-warn { background: #fef3c7; color: #b45309; }
.offline-row td { opacity: 0.75; }
.offline-row { background: #fafafa; }
.expander { border: 1px solid var(--border); background: #fff; border-radius: 4px; width: 22px; height: 22px; cursor: pointer; font-size: 11px; line-height: 1; color: var(--text-2); }
.expander:hover { background: #f1f5f9; }
</style>
