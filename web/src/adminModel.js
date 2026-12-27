// adminModel.js：管理台的纯函数模型——标签页权限、表单 ↔ 请求体映射、校验。
// 不依赖 Vue，可直接用 Node 内置测试覆盖（web/test/adminModel.test.js）。
// 服务端才是规则的最终裁判；这里的校验只为即时提示，避免明显错误的表单发出去。

export const ROLE_LABEL = { super: '超级管理员', project: '项目管理员' }

// TABS 是管理台的全部标签页；roles 列出可见角色（规格 §10.3）。
export const TABS = [
  { id: 'overview', label: '概览', roles: ['super', 'project'] },
  { id: 'settings', label: '项目参数', roles: ['super', 'project'] },
  { id: 'env', label: '环境组件', roles: ['super', 'project'] },
  { id: 'admins', label: '管理员', roles: ['super'] },
  { id: 'feedback', label: '通话反馈', roles: ['super', 'project'] },
  { id: 'rulekb', label: '规则知识库', roles: ['super', 'project'] },
  { id: 'skill', label: '诊断 Skill', roles: ['super', 'project'] },
  { id: 'audit', label: '审计日志', roles: ['super', 'project'] },
]

export function tabsFor(me) {
  return TABS.filter((t) => t.roles.includes(me?.role))
}

// canSeeTab 判断当前管理员能否停留在某标签页（刷新/切换前的兜底）。
export function canSeeTab(me, id) {
  return tabsFor(me).some((t) => t.id === id)
}

// ---------------------------------------------------------------- 设置表单

// AI_FIELDS 是 AI 配置的字段表：key 用于表单与 aiSource（驼峰），api 用于
// PUT settings/ai 的请求体（下划线，对应 settings.AIOverride 的 JSON tag）。
export const MAX_RETENTION_DAYS = 36500
export const MAX_TOKEN_LIMIT = 1000000000

// AI_FIELDS 是 AI 配置的字段表：key 用于表单与 aiSource（驼峰），api 用于
// PUT settings/ai 的请求体（下划线，对应 settings.AIOverride 的 JSON tag）。
export const AI_FIELDS = [
  { key: 'enabled', api: 'enabled', label: '启用 AI', type: 'bool' },
  { key: 'baseUrl', api: 'base_url', label: '接口地址', type: 'text' },
  { key: 'apiFormat', api: 'api_format', label: '接口格式', type: 'enum' },
  { key: 'model', api: 'model', label: '模型', type: 'text' },
  { key: 'timeoutMs', api: 'timeout_ms', label: '超时（毫秒）', type: 'int', min: 1000, max: 300000 },
  { key: 'maxTokens', api: 'max_tokens', label: '最大输出 token', type: 'int', min: 0, max: 32000 },
  { key: 'temperature', api: 'temperature', label: '温度', type: 'num', min: 0, max: 2 },
  { key: 'trigger', api: 'trigger', label: '自动触发', type: 'enum' },
  { key: 'tokenLimitDay', api: 'token_limit_day', label: '每日 Token 上限', type: 'int', min: 0, max: MAX_TOKEN_LIMIT },
  { key: 'tokenLimitWeek', api: 'token_limit_week', label: '每周 Token 上限', type: 'int', min: 0, max: MAX_TOKEN_LIMIT },
  { key: 'tokenLimitMonth', api: 'token_limit_month', label: '每月 Token 上限', type: 'int', min: 0, max: MAX_TOKEN_LIMIT },
]
export const TRIGGER_OPTIONS = [
  { value: 'manual', label: '仅手动（通话完成不自动诊断）' },
  { value: 'uncovered', label: '规则未覆盖时' },
  { value: 'always', label: '总是' },
]
export const API_FORMAT_OPTIONS = [
  { value: 'openai', label: 'OpenAI 兼容（/chat/completions）' },
  { value: 'anthropic', label: 'Anthropic（/v1/messages）' },
]

// settingsToForm 把 GET settings 的响应变成表单初值。
export function settingsToForm(settings) {
  const ai = settings?.ai || {}
  return {
    retentionDays: settings?.retentionDays ?? 0,
    enabled: !!ai.enabled,
    baseUrl: ai.baseUrl || '',
    apiFormat: ai.apiFormat || 'openai',
    model: ai.model || '',
    timeoutMs: ai.timeoutMs ?? 20000,
    maxTokens: ai.maxTokens ?? 2048,
    temperature: ai.temperature ?? 0,
    trigger: ai.trigger || 'manual',
    tokenLimitDay: ai.tokenLimitDay ?? 0,
    tokenLimitWeek: ai.tokenLimitWeek ?? 0,
    tokenLimitMonth: ai.tokenLimitMonth ?? 0,
  }
}

// fmtTokens 格式化 Token 数量（千分位）。
export function fmtTokens(n) {
  const v = Number(n) || 0
  return v.toLocaleString('en-US')
}

// checkTokenQuota 检查按天/按周/按月是否达到上限；返回 { exceeded, period, label }。
export function checkTokenQuota(usage, limits) {
  const checks = [
    { key: 'day', label: '今日', used: usage?.day?.totalTokens || 0, limit: Number(limits?.tokenLimitDay ?? limits?.limitDay) || 0 },
    { key: 'week', label: '本周', used: usage?.week?.totalTokens || 0, limit: Number(limits?.tokenLimitWeek ?? limits?.limitWeek) || 0 },
    { key: 'month', label: '本月', used: usage?.month?.totalTokens || 0, limit: Number(limits?.tokenLimitMonth ?? limits?.limitMonth) || 0 },
  ]
  for (const c of checks) {
    if (c.limit > 0 && c.used >= c.limit) {
      return { exceeded: true, period: c.key, label: c.label, used: c.used, limit: c.limit }
    }
  }
  return { exceeded: false, period: '', label: '', used: 0, limit: 0 }
}

// canTriggerDiagnose 判定通话详情页是否允许发起 AI 诊断（M10 防重与超限门控）：
//  - AI 未启用 / 已达 Token 上限 → 禁止；
//  - 诊断中（queued / running）→ 禁止；
//  - 已成功诊断（done 或已有 result）→ 必须提供非空且与上次不同的新现象才允许再次诊断；
//  - 未诊断或上次失败（error）→ 允许触发。
export function canTriggerDiagnose(ai, aiEnabled, symptom = '') {
  if (!aiEnabled) return { allowed: false, mode: 'disabled', reason: '该项目未启用 AI 诊断' }
  if (ai?.quota?.exceeded) {
    return { allowed: false, mode: 'quota', reason: ai.quota.message || 'AI Token 用量已达上限，已禁止继续使用' }
  }
  const st = ai?.status || ''
  if (st === 'queued' || st === 'running') {
    return { allowed: false, mode: 'busy', reason: st === 'queued' ? 'AI 诊断排队中，请等待结果完成' : 'AI 诊断分析中，请等待结果完成' }
  }
  const alreadyDone = st === 'done' || !!ai?.result
  if (alreadyDone) {
    const trimmed = String(symptom || '').trim()
    if (!trimmed) {
      return { allowed: false, mode: 'need_info', reason: '该通话已完成 AI 诊断，请先补充新的故障现象或信息后再重新诊断' }
    }
    const prev = String(ai?.lastSymptom || '').trim()
    if (prev && trimmed === prev) {
      return { allowed: false, mode: 'same_info', reason: '与上次诊断提供的现象完全相同，请补充新的信息后再重新诊断' }
    }
    return { allowed: true, mode: 'rediagnose', reason: '' }
  }
  return { allowed: true, mode: 'initial', reason: '' }
}

// validateSettingsForm 校验设置表单，返回 {字段名: 错误文案}（空对象即通过）。
// 保留天数只在做项目设置时校验（全局没有保留天数）。
export function validateSettingsForm(form, { withRetention = true } = {}) {
  const errs = {}
  if (withRetention) {
    const days = Number(form.retentionDays)
    if (!Number.isInteger(days) || days < 1 || days > MAX_RETENTION_DAYS) {
      errs.retentionDays = `保留天数须为 1 到 ${MAX_RETENTION_DAYS} 的整数`
    }
  }
  const baseUrl = String(form.baseUrl || '').trim()
  if (baseUrl && !/^https?:\/\/\S+$/.test(baseUrl)) errs.baseUrl = '接口地址须为 http(s) 地址'
  if (form.enabled && !baseUrl) errs.baseUrl = '启用 AI 时必须填写接口地址'
  if (form.enabled && !String(form.model || '').trim()) errs.model = '启用 AI 时必须填写模型'
  for (const f of AI_FIELDS) {
    if (f.type !== 'int' && f.type !== 'num') continue
    const v = Number(form[f.key])
    if (!Number.isFinite(v) || v < f.min || v > f.max) errs[f.key] = `${f.label}须在 ${f.min} 到 ${f.max} 之间`
  }
  if (!TRIGGER_OPTIONS.some((t) => t.value === form.trigger)) errs.trigger = '请选择触发方式'
  if (!API_FORMAT_OPTIONS.some((t) => t.value === form.apiFormat)) errs.apiFormat = '请选择接口格式'
  return errs
}

// aiOverridePayload 生成 PUT settings/ai 的 ai 对象（指针字段语义：不出现 = 继承）：
//  - 已在当前作用域覆盖的字段（aiSource 等于本层）继续带上，取表单现值；
//  - 用户改动的字段（与加载时的有效值不同）也带上；
//  - 其余字段不出现，保持继承。
// scope 为 'global' 或 'project'。清空的文本字段不出现在请求里。
export function aiOverridePayload(form, loadedForm, source, scope) {
  const out = {}
  for (const f of AI_FIELDS) {
    const overridden = source?.[f.key] === scope
    const changed = String(form?.[f.key] ?? '') !== String(loadedForm?.[f.key] ?? '')
    if (!overridden && !changed) continue
    const v = form?.[f.key]
    if (f.type === 'bool') out[f.api] = !!v
    else if (f.type === 'int' || f.type === 'num') {
      if (Number.isFinite(Number(v))) out[f.api] = Number(v)
    } else if (String(v ?? '').trim() !== '') {
      out[f.api] = String(v).trim()
    }
  }
  return out
}

// sourceLabel 给字段来源打标：项目页把全局与 YAML 都显示为「继承全局」。
export function sourceLabel(source, key, scope) {
  const s = source?.[key] || 'yaml'
  if (scope === 'project') return s === 'project' ? '项目覆盖' : '继承全局'
  return s === 'global' ? '全局覆盖' : 'YAML 默认'
}

// ---------------------------------------------------------------- 环境组件

export const ROLE_OPTIONS = [
  { value: 'endpoint', label: '终端' },
  { value: 'sip-proxy', label: 'SIP 代理' },
  { value: 'b2bua', label: 'B2BUA' },
  { value: 'media-relay', label: '媒体中继' },
  { value: 'nat', label: 'NAT' },
  { value: 'other', label: '其它' },
]

export function splitList(s) {
  return String(s || '').split(/[\s,;，；]+/).map((x) => x.trim()).filter(Boolean)
}

// isIP 判断 IPv4 字面量或含冒号的 IPv6 写法（完整校验在服务端）。
export function isIP(s) {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return s.split('.').every((n) => Number(n) <= 255)
  return s.includes(':') && /^[0-9a-fA-F:.]+$/.test(s)
}

// componentsToRows 把组件清单变成可编辑行（ips/sipPorts 用分隔符文本，便于表格内编辑）。
export function componentsToRows(components) {
  return (components || []).map((c) => ({
    name: c.name || '',
    role: c.role || 'endpoint',
    ips: (c.ips || []).join(', '),
    sipPorts: (c.sipPorts || []).join(', '),
    agentId: c.agentId || '',
  }))
}

// rowsToComponents 把可编辑行还原成请求体里的 components。
export function rowsToComponents(rows) {
  return (rows || []).map((r) => {
    const sipPorts = splitList(r.sipPorts).map((x) => Number(x)).filter((n) => Number.isInteger(n) && n > 0 && n <= 65535)
    const out = {
      name: String(r.name || '').trim(),
      role: r.role || 'endpoint',
      ips: splitList(r.ips),
    }
    if (sipPorts.length) out.sipPorts = sipPorts
    if (String(r.agentId || '').trim()) out.agentId = String(r.agentId).trim()
    return out
  })
}

// validateComponentRows 校验组件行，返回 {行内字段名: 错误文案}。
export function validateComponentRows(rows) {
  const errs = {}
  const names = new Set()
  ;(rows || []).forEach((r, i) => {
    const name = String(r.name || '').trim()
    if (!name) errs[`name${i}`] = '组件名不能为空'
    else if (names.has(name)) errs[`name${i}`] = '组件名重复'
    names.add(name)
    const ips = splitList(r.ips)
    if (!ips.length) errs[`ips${i}`] = '至少填写一个 IP'
    else if (ips.some((ip) => !isIP(ip))) errs[`ips${i}`] = 'IP 格式不正确'
    const ports = splitList(r.sipPorts)
    if (ports.some((p) => !/^\d+$/.test(p) || Number(p) < 1 || Number(p) > 65535)) {
      errs[`sipPorts${i}`] = 'SIP 端口须为 1..65535 整数'
    }
  })
  return errs
}

// ---------------------------------------------------------------- 知识库 / 规则 / 反馈

export const SEVERITY_OPTIONS = [
  { value: '严重', label: '严重' },
  { value: '重要', label: '重要' },
  { value: '提示', label: '提示' },
]

export function kbToForm(e) {
  return {
    fingerprint: e?.fingerprint || '',
    ruleIds: (e?.ruleIds || []).join(', '),
    segment: e?.segment || '',
    rootCause: e?.rootCause || '',
    component: e?.component || '',
    notes: e?.notes || '',
  }
}

export function kbPayload(form) {
  return {
    fingerprint: String(form.fingerprint || '').trim(),
    ruleIds: splitList(form.ruleIds),
    segment: String(form.segment || '').trim(),
    rootCause: String(form.rootCause || '').trim(),
    component: String(form.component || '').trim(),
    notes: String(form.notes || '').trim(),
  }
}

// validateKbForm 校验知识库表单；新增时必须带指纹，编辑时指纹不可改。
export function validateKbForm(form, { requireFingerprint }) {
  const errs = {}
  if (requireFingerprint && !String(form.fingerprint || '').trim()) errs.fingerprint = '症状指纹不能为空'
  if (!String(form.rootCause || '').trim()) errs.rootCause = '根因不能为空'
  return errs
}

export function ruleToForm(r) {
  return {
    title: r?.title || '',
    severity: r?.severity || '重要',
    confidence: r?.confidence ?? 0.8,
    problem: r ? !!r.problem : true,
    ruleIds: (r?.ruleIds || []).join(', '),
    segment: r?.segment || '',
    sipCode: r?.sipCode || '',
    text: r?.text || '',
    cause: r?.cause || '',
    enabled: r ? !!r.enabled : true,
  }
}

export function rulePayload(form) {
  return {
    title: String(form.title || '').trim(),
    severity: form.severity,
    confidence: Number(form.confidence),
    problem: !!form.problem,
    ruleIds: splitList(form.ruleIds),
    segment: String(form.segment || '').trim(),
    sipCode: String(form.sipCode || '').trim(),
    text: String(form.text || '').trim(),
    cause: String(form.cause || '').trim(),
    enabled: !!form.enabled,
  }
}

// validateRuleForm 校验自定义规则。没有匹配条件的规则会对所有带结论的通话生效，
// 必须在这里就拦住（与服务端 rules.ValidateCustomRule 同口径）。
export function validateRuleForm(form) {
  const errs = {}
  if (!String(form.title || '').trim()) errs.title = '标题不能为空'
  if (!String(form.text || '').trim()) errs.text = '结论文本不能为空'
  const c = Number(form.confidence)
  if (!Number.isFinite(c) || c < 0 || c > 1) errs.confidence = '置信度须在 0 到 1 之间'
  if (!splitList(form.ruleIds).length && !String(form.segment || '').trim() && !String(form.sipCode || '').trim()) {
    errs.ruleIds = '至少需要一个匹配条件（规则 ID、组件段或响应码）'
  }
  const code = String(form.sipCode || '').trim()
  if (code && !/^[1-6]\d\d$/.test(code)) errs.sipCode = '响应码须为 3 位数字（1xx–6xx）'
  return errs
}

export function feedbackPayload(form) {
  return {
    rootCause: String(form.rootCause || '').trim(),
    component: String(form.component || '').trim(),
    notes: String(form.notes || '').trim(),
  }
}

// ---------------------------------------------------------------- 账号 / 审计

// validatePassword 与服务端口径一致：至少 10 个字符，且不等于用户名。
export function validatePassword(pw, username) {
  if ([...String(pw || '')].length < 10) return '密码至少 10 个字符'
  if (username && String(pw) === username) return '密码不能与用户名相同'
  return ''
}

// validateUsername 与服务端口径一致：2–32 个字符，字母、数字、点、下划线、连字符。
export function validateUsername(name) {
  const s = String(name || '')
  if (s.length < 2 || s.length > 32) return '用户名须为 2 到 32 个字符'
  if (!/^[A-Za-z0-9._-]+$/.test(s)) return '用户名只能包含字母、数字、点、下划线和连字符'
  return ''
}

export const ACTION_LABEL = {
  'login.ok': '登录',
  'login.fail': '登录失败',
  'login.blocked': '登录限流',
  logout: '登出',
  'password.change': '修改密码',
  'admin.create': '创建管理员',
  'admin.enable': '启用账号',
  'admin.disable': '停用账号',
  'admin.reset_password': '重置密码',
  'admin.delete': '删除账号',
  'project.create': '新增项目',
  'project.update': '修改项目',
  'settings.retention': '修改保留天数',
  'settings.ai': '保存 AI 配置',
  'settings.ai_test': '测试 AI 可用性',
  'settings.ai_usage.reset': '重置 Token 用量',
  'settings.ai_key': '录入模型 Key',
  'settings.ai_key.clear': '清除模型 Key',
  'agent.reassign': '修改采集点归属',
  'agent.components.bind': '绑定采集组件',
  'env.components.save': '保存环境组件',
  'env.components.clear': '恢复环境组件继承',
  'env.candidate.confirm': '确认候选组件',
  'env.candidate.ignore': '忽略候选组件',
  'feedback.submit': '提交通话反馈',
  'rulekb.create': '新增规则知识库',
  'rulekb.update': '编辑规则知识库',
  'rulekb.override': '覆盖继承规则知识库',
  'rulekb.delete': '删除/恢复继承规则知识库',
  'kb.create': '新增知识库',
  'kb.update': '编辑知识库',
  'kb.delete': '删除知识库',
  'rule.create': '新增规则',
  'rule.update': '编辑规则',
  'rule.enable': '启用规则',
  'rule.disable': '停用规则',
  'rule.delete': '删除规则',
  'skill.save': '保存 Skill',
  'skill.restore': '回滚 Skill',
  'skill.enable': '启用 Skill',
  'skill.disable': '停用 Skill',
  'skill.builtin': '恢复内置 Skill',
  'skill.inherit': '恢复继承',
}

export function actionLabel(action) {
  return ACTION_LABEL[action] || action || '—'
}

export function fmtTime(ms) {
  return ms ? new Date(ms).toLocaleString('zh-CN', { hour12: false }) : '—'
}
