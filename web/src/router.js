// router.js：极简 hash 路由（不引入 vue-router）。
//   #/              通话列表（公开）
//   #/call/<id>     通话详情（公开；id 经 encodeURIComponent）
//   #/admin         管理台（未登录时由 AdminRoot 切到登录页）
//   #/admin/login   登录页
// 管理台内部用标签切换，不进入 hash 子路由（刷新仍停在 #/admin）。
export const LIST_PATH = '#/'
export const ADMIN_PATH = '#/admin'
export const LOGIN_PATH = '#/admin/login'

function decodePart(s) {
  try {
    return decodeURIComponent(s)
  } catch {
    return s
  }
}

// parseHash 把 location.hash 解析成路由对象；无法识别的 hash 一律回列表页。
export function parseHash(hash) {
  const h = String(hash || '').replace(/^#/, '')
  if (h === '' || h === '/') return { name: 'list' }
  const m = /^\/call\/([^?]+)$/.exec(h)
  if (m) return { name: 'detail', id: decodePart(m[1]) }
  if (h === '/admin' || h === '/admin/') return { name: 'admin' }
  if (h === '/admin/login') return { name: 'login' }
  return { name: 'list' }
}

// callPath 生成详情页 hash：Call-ID 可能含 @、% 等字符，必须编码。
export function callPath(id) {
  return `#/call/${encodeURIComponent(id)}`
}

// go 切换路由（集中一处，便于测试与复用）。
export function go(path) {
  window.location.hash = path
}
