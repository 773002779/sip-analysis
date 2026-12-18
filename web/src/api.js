async function get(url) {
  const r = await fetch(url)
  if (!r.ok) throw new Error(`HTTP ${r.status}`)
  return r.json()
}
async function post(url, body) {
  const r = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body || {}),
  })
  const text = await r.text()
  if (!r.ok) throw new Error(text || `HTTP ${r.status}`)
  try { return JSON.parse(text) } catch { return {} }
}

// listCalls 支持列表筛选：{project, env, problem: '1'|'0'|'', callId, from, to,
// since, until, limit}。project/env 为空表示不限（全部项目/全部环境）。
// since/until 为 Date 或 ISO 字符串，转 RFC3339 交给后端 parseTimeParam。
export function listCalls(params = {}) {
  const q = new URLSearchParams()
  if (params.project) q.set('project', params.project)
  if (params.env) q.set('env', params.env)
  if (params.problem) q.set('problem', params.problem)
  if (params.callId) q.set('call_id', params.callId.trim())
  if (params.from) q.set('from', params.from.trim())
  if (params.to) q.set('to', params.to.trim())
  const toIso = (v) => (v instanceof Date ? v.toISOString() : (v ? new Date(v).toISOString() : ''))
  if (params.since && toIso(params.since)) q.set('since', toIso(params.since))
  if (params.until && toIso(params.until)) q.set('until', toIso(params.until))
  if (params.limit) q.set('limit', String(params.limit))
  const qs = q.toString()
  return get(`/api/calls${qs ? '?' + qs : ''}`)
}
export const callDetail = (id) => get(`/api/calls/${encodeURIComponent(id)}`)
// analyzeCall 手动触发 AI 深度诊断；symptom 为用户报告的故障现象
// （症状驱动再诊断，正常/异常通话都可触发），可为空。
export const analyzeCall = (id, symptom = '') =>
  post(`/api/calls/${encodeURIComponent(id)}/analyze`, symptom ? { symptom } : {})
export const feedbackCall = (id, payload) => post(`/api/calls/${encodeURIComponent(id)}/feedback`, payload)
export const listKB = () => get('/api/kb')
// metaProjects 返回公开的项目→环境元数据（登录页与筛选下拉用，匿名可达）。
export const metaProjects = () => get('/api/meta/projects')
