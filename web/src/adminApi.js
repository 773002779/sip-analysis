// adminApi.js：管理接口的请求封装。
// - 非 GET 自动带 CSRF 头 X-Requested-With（服务端校验，缺失 403）；
// - 统一解析 {"error": "..."}，失败抛 ApiError（status + 服务端中文说明）；
// - 401 通知「未登录」、403 must_change_password 通知「需改密」，由 AdminRoot 切换页面。
// 会话凭据是 HttpOnly cookie，前端只依赖浏览器自动携带。
export class ApiError extends Error {
  constructor(status, code) {
    super(code)
    this.status = status
    this.code = code
  }
}

const handlers = { unauthorized: () => {}, mustChange: () => {} }

// setAuthHandlers 注册 401 / 需改密的回调（AdminRoot 启动时调用）。
export function setAuthHandlers(h) {
  Object.assign(handlers, h)
}

// requestHeaders 按方法与是否有请求体生成请求头（纯函数，便于测试）。
export function requestHeaders(method, hasBody) {
  const h = {}
  if (method !== 'GET') h['X-Requested-With'] = 'siptrace-admin'
  if (hasBody) h['Content-Type'] = 'application/json'
  return h
}

// parseBody 把响应文本解析成对象；空响应或非 JSON（如静态页 404）回落为
// {error: "HTTP <状态码>"}，调用方只需处理 error 文案。
export function parseBody(text, status) {
  let data
  try {
    data = text ? JSON.parse(text) : {}
  } catch {
    data = {}
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) data = {}
  if (status >= 400 && !data.error) data.error = `HTTP ${status}`
  return data
}

async function request(method, url, body) {
  const init = { method, headers: requestHeaders(method, body !== undefined) }
  if (body !== undefined) init.body = JSON.stringify(body)
  const r = await fetch(url, init)
  const data = parseBody(await r.text(), r.status)
  if (!r.ok) {
    if (r.status === 401) handlers.unauthorized()
    else if (r.status === 403 && data.error === 'must_change_password') handlers.mustChange()
    throw new ApiError(r.status, data.error || `HTTP ${r.status}`)
  }
  return data
}

// qs 把参数对象拼成查询串；空值（''/null/undefined）不出现在 URL 里。
export function qs(params = {}) {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') q.set(k, v)
  }
  const s = q.toString()
  return s ? '?' + s : ''
}

const enc = encodeURIComponent
const envBase = (project, env) => `/api/admin/envs/${enc(project)}/${enc(env)}/components`

export const adminApi = {
  login: (username, password) => request('POST', '/api/admin/login', { username, password }),
  logout: () => request('POST', '/api/admin/logout', {}),
  me: () => request('GET', '/api/admin/me'),
  changePassword: (oldPassword, newPassword) =>
    request('POST', '/api/admin/password', { oldPassword, newPassword }),

  overview: () => request('GET', '/api/admin/overview'),
  projects: () => request('GET', '/api/admin/projects'),
  createProject: (name, displayName) => request('POST', '/api/admin/projects', { name, displayName }),
  updateProject: (name, patch) => request('PUT', `/api/admin/projects/${enc(name)}`, patch),

  // project 为空串表示全局（仅超级管理员）。
  settings: (project) => request('GET', '/api/admin/settings' + qs({ project })),
  putRetention: (project, days) => request('PUT', '/api/admin/settings/retention', { project, days }),
  putAI: (project, ai) => request('PUT', '/api/admin/settings/ai', { project, ai }),
  // 测试 AI 配置可用性：cfg 是表单当前值（baseUrl/apiFormat/model/apiKey/maxTokens）。
  testAI: (project, cfg) => request('POST', '/api/admin/settings/ai-test', { project, ...cfg }),
  putAIKey: (project, apiKey) => request('PUT', '/api/admin/settings/ai-key', { project, apiKey }),
  clearAIKey: (project) => request('DELETE', '/api/admin/settings/ai-key' + qs({ project })),

  envComponents: (project, env) => request('GET', envBase(project, env)),
  putEnvComponents: (project, env, components) => request('PUT', envBase(project, env), { components }),
  deleteEnvComponents: (project, env) => request('DELETE', envBase(project, env)),

  // 组件自动登记（M9）：采集点列表（含 agent/HEP 来源）与候选组件。
  envAgents: (project, env) =>
    request('GET', `/api/admin/envs/${enc(project)}/${enc(env)}/agents`),
  candidates: (project, env, status) =>
    request('GET', `/api/admin/envs/${enc(project)}/${enc(env)}/candidates` + qs({ status })),
  confirmCandidate: (project, env, ip, name, role) =>
    request('POST', `/api/admin/envs/${enc(project)}/${enc(env)}/candidates/confirm`, { ip, name, role }),
  ignoreCandidate: (project, env, ip) =>
    request('POST', `/api/admin/envs/${enc(project)}/${enc(env)}/candidates/ignore` + qs({ ip }), {}),

  admins: () => request('GET', '/api/admin/admins'),
  createAdmin: (username, project, password) =>
    request('POST', '/api/admin/admins', { username, project, password }),
  resetAdminPassword: (id) => request('POST', `/api/admin/admins/${id}/reset-password`, {}),
  setAdminDisabled: (id, disabled) =>
    request('POST', `/api/admin/admins/${id}/${disabled ? 'disable' : 'enable'}`, {}),
  deleteAdmin: (id) => request('DELETE', `/api/admin/admins/${id}`),

  // 通话检索（项目管理员恒为本项目；超级管理员不带 project 即全部）。
  calls: (params) => request('GET', '/api/admin/calls' + qs(params)),
  callDetail: (id) => request('GET', `/api/calls/${enc(id)}`),
  feedback: (callId, payload) => request('POST', `/api/admin/calls/${enc(callId)}/feedback`, payload),

  kb: (project, q) => request('GET', '/api/admin/kb' + qs({ project, q })),
  createKB: (project, entry) => request('POST', '/api/admin/kb' + qs({ project }), entry),
  updateKB: (project, id, entry) => request('PUT', `/api/admin/kb/${id}` + qs({ project }), entry),
  deleteKB: (project, id) => request('DELETE', `/api/admin/kb/${id}` + qs({ project })),
  publishKB: (id, project) => request('POST', `/api/admin/kb/${id}/publish`, { project }),

  rules: (project) => request('GET', '/api/admin/rules' + qs({ project })),
  createRule: (project, rule) => request('POST', '/api/admin/rules' + qs({ project }), rule),
  updateRule: (project, id, rule) =>
    request('PUT', `/api/admin/rules/${enc(id)}` + qs({ project }), rule),
  setRuleEnabled: (project, id, enabled) =>
    request('POST', `/api/admin/rules/${enc(id)}/${enabled ? 'enable' : 'disable'}` + qs({ project }), {}),
  deleteRule: (project, id) => request('DELETE', `/api/admin/rules/${enc(id)}` + qs({ project })),
  publishRule: (id, project) => request('POST', `/api/admin/rules/${enc(id)}/publish`, { project }),

  // 诊断 Skill：scope 为 'global' 或 'project:<项目名>'。
  skill: (scope) => request('GET', '/api/admin/skill' + qs({ scope })),
  skillVersions: (scope) => request('GET', '/api/admin/skill/versions' + qs({ scope })),
  saveSkill: (scope, content, note) => request('PUT', '/api/admin/skill', { scope, content, note }),
  restoreSkill: (scope, version) =>
    request('POST', `/api/admin/skill/versions/${version}/restore`, { scope }),
  setSkillEnabled: (scope, enabled) => request('PUT', '/api/admin/skill/enabled', { scope, enabled }),
  skillBuiltin: (scope) => request('POST', '/api/admin/skill/builtin', { scope }),

  audit: (project, limit = 200) => request('GET', '/api/admin/audit' + qs({ project, limit })),
}
