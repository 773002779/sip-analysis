import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  actionLabel, aiOverridePayload, canSeeTab, canTriggerDiagnose, checkTokenQuota,
  componentsToRows, feedbackPayload, fmtTokens, isIP, kbPayload,
  kbToForm, rulePayload, ruleToForm, rowsToComponents, settingsToForm, sourceLabel, tabsFor,
  validateComponentRows, validateKbForm, validatePassword, validateRuleForm, validateSettingsForm,
  validateUsername,
} from '../src/adminModel.js'

test('标签页按角色可见：项目管理员没有「管理员」，规则与知识库合并为 rulekb', () => {
  const superTabs = tabsFor({ role: 'super' }).map((t) => t.id)
  const pmTabs = tabsFor({ role: 'project' }).map((t) => t.id)
  assert.equal(superTabs.length, 8)
  assert.ok(superTabs.includes('admins'))
  assert.ok(superTabs.includes('rulekb'))
  assert.ok(!superTabs.includes('kb'))
  assert.ok(!superTabs.includes('rules'))
  assert.equal(pmTabs.length, 7)
  assert.ok(!pmTabs.includes('admins'))
  assert.ok(canSeeTab({ role: 'super' }, 'admins'))
  assert.ok(!canSeeTab({ role: 'project' }, 'admins'))
  assert.deepEqual(tabsFor(null), [])
  assert.equal(actionLabel('admin.create'), '创建管理员')
  assert.equal(actionLabel('unknown.action'), 'unknown.action')
})

const loaded = settingsToForm({
  retentionDays: 7,
  ai: { enabled: false, baseUrl: 'http://yaml/v1', model: 'yaml-model', timeoutMs: 20000, maxTokens: 2048, temperature: 0, trigger: 'uncovered' },
  aiSource: { model: 'project' },
})

test('settingsToForm：缺省值兜底，不会把 undefined 带进表单', () => {
  assert.deepEqual(settingsToForm(null), {
    retentionDays: 0, enabled: false, baseUrl: '', apiFormat: 'openai', model: '', timeoutMs: 20000,
    maxTokens: 2048, temperature: 0, trigger: 'uncovered',
    tokenLimitDay: 0, tokenLimitWeek: 0, tokenLimitMonth: 0,
  })
  assert.equal(loaded.baseUrl, 'http://yaml/v1')
})

test('aiOverridePayload：继承且未改的不带、已覆盖的保留、改动的带上', () => {
  // 项目当前覆盖了 model；用户又改了 baseUrl。
  const form = { ...loaded, baseUrl: 'http://proj/v1', model: 'proj-model' }
  assert.deepEqual(aiOverridePayload(form, loaded, { model: 'project' }, 'project'), {
    base_url: 'http://proj/v1', model: 'proj-model',
  })
  // 什么都没改：只保留已有覆盖（取表单现值）。
  assert.deepEqual(aiOverridePayload(loaded, loaded, { model: 'project' }, 'project'), { model: 'yaml-model' })
  // 全局页：只保留来源为 global 的字段。
  assert.deepEqual(aiOverridePayload(loaded, loaded, { timeoutMs: 'global' }, 'global'), { timeout_ms: 20000 })
  // 清空已覆盖的文本字段 → 不出现在请求里（恢复继承）。
  assert.deepEqual(aiOverridePayload({ ...loaded, model: '' }, loaded, { model: 'project' }, 'project'), {})
  // 勾选启用（布尔）与数字字段按类型输出。
  assert.deepEqual(aiOverridePayload({ ...loaded, enabled: true, temperature: '0.3' }, loaded, {}, 'project'), {
    enabled: true, temperature: 0.3,
  })
})

test('sourceLabel：项目页把全局与 YAML 都显示为继承', () => {
  assert.equal(sourceLabel({ model: 'project' }, 'model', 'project'), '项目覆盖')
  assert.equal(sourceLabel({ model: 'global' }, 'model', 'project'), '继承全局')
  assert.equal(sourceLabel({}, 'model', 'project'), '继承全局')
  assert.equal(sourceLabel({ model: 'global' }, 'model', 'global'), '全局覆盖')
  assert.equal(sourceLabel({ model: 'yaml' }, 'model', 'global'), 'YAML 默认')
})

test('validateSettingsForm：启用 AI 必须有地址与模型；数值有范围；保留天数 1–36500', () => {
  // 启用 AI 但地址与模型为空（继承到的 YAML 值为空）时必须报错。
  assert.deepEqual(validateSettingsForm({ ...settingsToForm(null), retentionDays: 7, enabled: true }), {
    baseUrl: '启用 AI 时必须填写接口地址', model: '启用 AI 时必须填写模型',
  })
  assert.deepEqual(validateSettingsForm({ ...loaded, baseUrl: 'ftp://x' }).baseUrl, '接口地址须为 http(s) 地址')
  assert.deepEqual(validateSettingsForm({ ...loaded, timeoutMs: 10 }).timeoutMs, '超时（毫秒）须在 1000 到 300000 之间')
  assert.deepEqual(validateSettingsForm({ ...loaded, temperature: 3 }).temperature, '温度须在 0 到 2 之间')
  assert.deepEqual(validateSettingsForm({ ...loaded, retentionDays: 0 }).retentionDays, '保留天数须为 1 到 36500 的整数')
  assert.deepEqual(validateSettingsForm({ ...loaded, retentionDays: 1.5 }).retentionDays, '保留天数须为 1 到 36500 的整数')
  // 全局页不校验保留天数。
  assert.deepEqual(validateSettingsForm({ ...loaded, retentionDays: 0 }, { withRetention: false }), {})
  assert.deepEqual(validateSettingsForm(loaded), {})
})

test('组件清单：行与请求体互转（支持中英文逗号、SIP端口与绑定Agent）', () => {
  const rows = componentsToRows([{ name: 'kam', role: 'sip-proxy', ips: ['10.0.0.1', '10.0.0.2'], sipPorts: [5060], agentId: 'host-1' }])
  assert.deepEqual(rows, [{ name: 'kam', role: 'sip-proxy', ips: '10.0.0.1, 10.0.0.2', sipPorts: '5060', agentId: 'host-1' }])
  assert.deepEqual(rowsToComponents([
    { name: ' kam ', role: 'nat', ips: '10.0.0.1，10.0.0.2;\n10.0.0.3', sipPorts: '5060, 5080', agentId: 'edge-1' },
    { name: 'x', ips: '' },
  ]), [
    { name: 'kam', role: 'nat', ips: ['10.0.0.1', '10.0.0.2', '10.0.0.3'], sipPorts: [5060, 5080], agentId: 'edge-1' },
    { name: 'x', role: 'endpoint', ips: [] },
  ])
  assert.deepEqual(componentsToRows(null), [])
  assert.equal(isIP('10.0.0.1'), true)
  assert.equal(isIP('10.0.0.256'), false)
  assert.equal(isIP('1'), false)
  assert.equal(isIP('fe80::1'), true)
})

test('validateComponentRows：空名、重名、缺 IP、坏 IP 都报错，键带行号', () => {
  assert.deepEqual(validateComponentRows([{ name: 'a', ips: '10.0.0.1' }]), {})
  assert.deepEqual(validateComponentRows([
    { name: '', ips: '10.0.0.1' },
    { name: 'a', ips: '10.0.0.1' },
    { name: 'a', ips: '' },
    { name: 'b', ips: '10.0.0.999' },
  ]), {
    name0: '组件名不能为空',
    name2: '组件名重复',
    ips2: '至少填写一个 IP',
    ips3: 'IP 格式不正确',
  })
})

test('自定义规则：表单互转；无匹配条件的规则必须被拦住', () => {
  const rule = { title: 'NAT 老化', severity: '重要', confidence: 0.9, problem: true,
    ruleIds: ['R-MEDIA-07', 'R-SIG-01'], segment: 'natsim→ua-b', sipCode: '', text: '结论', cause: '根因', enabled: true }
  const form = ruleToForm(rule)
  assert.equal(form.ruleIds, 'R-MEDIA-07, R-SIG-01')
  const out = rulePayload({ ...form, title: '  新标题 ' })
  assert.deepEqual(out, { ...rule, title: '新标题' })
  assert.deepEqual(ruleToForm(null), {
    title: '', severity: '重要', confidence: 0.8, problem: true, ruleIds: '', segment: '', sipCode: '',
    text: '', cause: '', enabled: true,
  })
  assert.deepEqual(validateRuleForm(ruleToForm(rule)), {})
  assert.deepEqual(validateRuleForm(ruleToForm({ ...rule, ruleIds: [], segment: '', sipCode: '' })).ruleIds,
    '至少需要一个匹配条件（规则 ID、组件段或响应码）')
  assert.deepEqual(validateRuleForm(ruleToForm({ ...rule, sipCode: '99' })).sipCode, '响应码须为 3 位数字（1xx–6xx）')
  assert.ok(validateRuleForm(ruleToForm({ ...rule, confidence: 1.5 })).confidence)
  assert.ok(validateRuleForm(ruleToForm({ ...rule, title: ' ' })).title)
  assert.ok(validateRuleForm(ruleToForm({ ...rule, text: '' })).text)
})

test('知识库与反馈：表单互转', () => {
  const entry = { fingerprint: 'R-MEDIA-03@natsim→ua-b', ruleIds: ['R-MEDIA-03'], segment: 'natsim→ua-b',
    rootCause: 'NAT 过期', component: 'natsim', notes: '重启' }
  assert.deepEqual(kbPayload({ ...kbToForm(entry), rootCause: ' 新根因 ' }), { ...entry, rootCause: '新根因' })
  assert.deepEqual(validateKbForm(kbToForm(null), { requireFingerprint: true }), {
    fingerprint: '症状指纹不能为空', rootCause: '根因不能为空',
  })
  assert.deepEqual(validateKbForm(kbToForm(entry), { requireFingerprint: false }), {})
  assert.deepEqual(feedbackPayload({ rootCause: ' r ', component: ' c', notes: ' n ' }),
    { rootCause: 'r', component: 'c', notes: 'n' })
})

test('M10：Token 配额校验（按天/按周/按月）与诊断防重门控', () => {
  assert.equal(fmtTokens(12345), '12,345')
  assert.equal(checkTokenQuota({ day: { totalTokens: 1000 }, week: { totalTokens: 2000 }, month: { totalTokens: 3000 } },
    { tokenLimitDay: 5000, tokenLimitWeek: 2000, tokenLimitMonth: 10000 }).period, 'week')
  assert.equal(checkTokenQuota({ day: { totalTokens: 500 }, week: { totalTokens: 500 }, month: { totalTokens: 500 } },
    { tokenLimitDay: 1000, tokenLimitWeek: 2000, tokenLimitMonth: 5000 }).exceeded, false)

  // 未启用 / 超限 / 诊断中（queued/running）一律不允许触发
  assert.equal(canTriggerDiagnose(null, false, '').allowed, false)
  assert.equal(canTriggerDiagnose({ quota: { exceeded: true, message: '达日上限' } }, true, '新现象').mode, 'quota')
  assert.equal(canTriggerDiagnose({ status: 'queued' }, true, '').mode, 'busy')
  assert.equal(canTriggerDiagnose({ status: 'running' }, true, '新现象').mode, 'busy')

  // 已诊断过：未提供新现象 / 相同现象 → 禁止；提供新现象 → 允许重新诊断
  assert.equal(canTriggerDiagnose({ status: 'done', lastSymptom: '单通' }, true, '').mode, 'need_info')
  assert.equal(canTriggerDiagnose({ status: 'done', lastSymptom: '单通' }, true, '单通').mode, 'same_info')
  assert.equal(canTriggerDiagnose({ status: 'done', lastSymptom: '单通' }, true, '被叫听不到杂音').allowed, true)

  // 上次失败（error）允许直接重试
  assert.equal(canTriggerDiagnose({ status: 'error', error: '500' }, true, '').allowed, true)
  // 首次诊断允许空现象触发
  assert.equal(canTriggerDiagnose({ status: '' }, true, '').allowed, true)
})

test('账号校验与服务端口径一致', () => {
  assert.equal(validatePassword('short', ''), '密码至少 10 个字符')
  assert.equal(validatePassword('administrator', 'administrator'), '密码不能与用户名相同')
  assert.equal(validatePassword('a-very-long-password', 'admin'), '')
  assert.equal(validateUsername('a'), '用户名须为 2 到 32 个字符')
  assert.equal(validateUsername('has space'), '用户名只能包含字母、数字、点、下划线和连字符')
  assert.equal(validateUsername('pm.demo_1'), '')
})
