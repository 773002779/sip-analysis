import { test } from 'node:test'
import assert from 'node:assert/strict'
import { ApiError, parseBody, qs, requestHeaders } from '../src/adminApi.js'

test('requestHeaders：只有非 GET 带 CSRF 头；有请求体才带 JSON 类型', () => {
  assert.deepEqual(requestHeaders('GET', false), {})
  assert.deepEqual(requestHeaders('GET', true), { 'Content-Type': 'application/json' })
  assert.deepEqual(requestHeaders('PUT', true), {
    'X-Requested-With': 'siptrace-admin', 'Content-Type': 'application/json',
  })
  assert.deepEqual(requestHeaders('DELETE', false), { 'X-Requested-With': 'siptrace-admin' })
})

test('parseBody：服务端错误原样保留；非 JSON 与空响应回落为 HTTP 状态', () => {
  assert.deepEqual(parseBody('{"error":"用户名或密码错误"}', 401), { error: '用户名或密码错误' })
  assert.deepEqual(parseBody('<html>404</html>', 404), { error: 'HTTP 404' })
  assert.deepEqual(parseBody('', 200), {})
  assert.deepEqual(parseBody('', 500), { error: 'HTTP 500' })
  assert.deepEqual(parseBody('[1,2]', 200), {})
})

test('qs：空值不出现在查询串；无参数时为空串', () => {
  assert.equal(qs({ project: 'demo', q: '' }), '?project=demo')
  assert.equal(qs({ project: 'a b', limit: 200 }), '?project=a+b&limit=200')
  assert.equal(qs({}), '')
})

test('ApiError 携带状态码与服务端说明', () => {
  const e = new ApiError(409, '项目已存在')
  assert.equal(e.status, 409)
  assert.equal(e.message, '项目已存在')
  assert.ok(e instanceof Error)
})

test('skill 方法：URL 与请求体口径（mock fetch 断言）', async () => {
  // adminApi.js 用全局 fetch；Node 测试里临时替换以捕获请求参数。
  const calls = []
  const originalFetch = globalThis.fetch
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init, body: init?.body ? JSON.parse(init.body) : undefined })
    return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } })
  }
  try {
    const { adminApi } = await import('../src/adminApi.js')

    await adminApi.skill('project:demo')
    assert.equal(calls.at(-1).url, '/api/admin/skill?scope=project%3Ademo')
    assert.equal(calls.at(-1).init.method, 'GET')

    await adminApi.skill('global')
    assert.equal(calls.at(-1).url, '/api/admin/skill?scope=global')

    await adminApi.skillVersions('project:demo')
    assert.equal(calls.at(-1).url, '/api/admin/skill/versions?scope=project%3Ademo')
    assert.equal(calls.at(-1).init.method, 'GET')

    await adminApi.saveSkill('global', '手册内容', '备注')
    assert.equal(calls.at(-1).url, '/api/admin/skill')
    assert.equal(calls.at(-1).init.method, 'PUT')
    assert.deepEqual(calls.at(-1).body, { scope: 'global', content: '手册内容', note: '备注' })

    await adminApi.restoreSkill('project:demo', 3)
    assert.equal(calls.at(-1).url, '/api/admin/skill/versions/3/restore')
    assert.equal(calls.at(-1).init.method, 'POST')
    assert.deepEqual(calls.at(-1).body, { scope: 'project:demo' })

    await adminApi.setSkillEnabled('project:demo', false)
    assert.equal(calls.at(-1).url, '/api/admin/skill/enabled')
    assert.equal(calls.at(-1).init.method, 'PUT')
    assert.deepEqual(calls.at(-1).body, { scope: 'project:demo', enabled: false })

    await adminApi.skillBuiltin('global')
    assert.equal(calls.at(-1).url, '/api/admin/skill/builtin')
    assert.equal(calls.at(-1).init.method, 'POST')
    assert.deepEqual(calls.at(-1).body, { scope: 'global' })

    // 非 GET 请求带 CSRF 头。
    assert.equal(calls.at(-1).init.headers['X-Requested-With'], 'siptrace-admin')
  } finally {
    globalThis.fetch = originalFetch
  }
})
