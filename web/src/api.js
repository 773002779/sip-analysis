async function get(url) {
  const r = await fetch(url)
  if (!r.ok) throw new Error(`HTTP ${r.status}`)
  return r.json()
}
export const listCalls = (q = '') => get(`/api/calls${q}`)
export const callDetail = (id) => get(`/api/calls/${encodeURIComponent(id)}`)
