import { test } from 'node:test'
import assert from 'node:assert/strict'
import { ADMIN_PATH, LIST_PATH, LOGIN_PATH, callPath, parseHash } from '../src/router.js'

test('parseHash：列表 / 详情 / 管理台 / 登录，未知 hash 回列表', () => {
  assert.deepEqual(parseHash(''), { name: 'list' })
  assert.deepEqual(parseHash(LIST_PATH), { name: 'list' })
  assert.deepEqual(parseHash(ADMIN_PATH), { name: 'admin' })
  assert.deepEqual(parseHash(LOGIN_PATH), { name: 'login' })
  assert.deepEqual(parseHash('#/call/abc123'), { name: 'detail', id: 'abc123' })
  assert.deepEqual(parseHash('#/no-such-page'), { name: 'list' })
})

// Call-ID 可能含 @、%;、空格 等字符：必须编码进 hash，解析时原样还原。
test('Call-ID 含特殊字符时往返一致', () => {
  for (const id of ['abc@192.168.1.1', 'a%20b;c=d', 'call id with spaces', 'x/y?z', '中文']) {
    const h = callPath(id)
    assert.ok(h.startsWith('#/call/'), `${id}: ${h}`)
    assert.equal(parseHash(h).id, id)
  }
})
