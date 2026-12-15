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
export const listCalls = (q = '') => get(`/api/calls${q}`)
export const callDetail = (id) => get(`/api/calls/${encodeURIComponent(id)}`)
export const analyzeCall = (id) => post(`/api/calls/${encodeURIComponent(id)}/analyze`)
export const feedbackCall = (id, payload) => post(`/api/calls/${encodeURIComponent(id)}/feedback`, payload)
export const listKB = () => get('/api/kb')
