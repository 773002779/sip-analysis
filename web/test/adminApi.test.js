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
