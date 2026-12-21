<script setup>
// AdminsTab：管理员账号管理（仅超管）：表格、创建项目管理员（初始密码一次性
// 展示）、重置密码（新密码一次性展示）、启停、删除（均需确认）。
import { onMounted, ref } from 'vue'
import { ApiError, adminApi } from '../../adminApi'
import { fmtTime, validatePassword, validateUsername } from '../../adminModel'

const admins = ref([])
const loading = ref(false)
const error = ref('')
const okMsg = ref('')

// 创建表单
const form = ref({ username: '', project: '', password: '' })
const formErrs = ref({})
const creating = ref(false)

// 一次性展示的初始/重置密码
const shown = ref({ username: '', password: '' })

function genPassword() {
  // 12 位随机密码：至少各含大小写/数字/符号，剔除易混淆字符。
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*'
  const n = alphabet.length
  let out = ''
  const rand = () => crypto.getRandomValues(new Uint32Array(1))[0] % n
  for (let i = 0; i < 12; i++) out += alphabet[rand()]
  return out
}

async function load() {
  loading.value = true
  error.value = ''
  okMsg.value = ''
  try {
    const out = await adminApi.admins()
    admins.value = Array.isArray(out.admins) ? out.admins : []
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `加载账号失败：${e.message}`
  } finally {
    loading.value = false
  }
}

async function create() {
  okMsg.value = ''
  const errs = {}
  const uErr = validateUsername(form.value.username.trim())
  if (uErr) errs.username = uErr
  if (!form.value.project.trim()) errs.project = '请输入所属项目'
  const pErr = validatePassword(form.value.password, form.value.username.trim())
  if (pErr) errs.password = pErr
  formErrs.value = errs
  if (Object.keys(errs).length) return
  creating.value = true
  try {
    await adminApi.createAdmin(form.value.username.trim(), form.value.project.trim(), form.value.password)
    shown.value = { username: form.value.username.trim(), password: form.value.password }
    form.value = { username: '', project: '', password: '' }
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `创建失败：${e.message}`
  } finally {
    creating.value = false
  }
}

async function resetPassword(a) {
  if (!window.confirm(`确认重置账号 ${a.username} 的密码？重置后的新密码只显示一次。`)) return
  error.value = ''
  okMsg.value = ''
  try {
    const out = await adminApi.resetAdminPassword(a.id)
    shown.value = { username: a.username, password: out.password || '' }
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `重置失败：${e.message}`
  }
}

async function toggle(a) {
  error.value = ''
  try {
    await adminApi.setAdminDisabled(a.id, !a.disabled)
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `操作失败：${e.message}`
  }
}

async function remove(a) {
  if (!window.confirm(`确认删除账号 ${a.username}（项目 ${a.project || '—'}）？该操作不可恢复。`)) return
  error.value = ''
  try {
    await adminApi.deleteAdmin(a.id)
    await load()
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `删除失败：${e.message}`
  }
}

onMounted(load)
</script>

<template>
  <div class="card">
    <h3>管理员账号<span class="meta" style="margin-left:12px">{{ loading ? '加载中…' : `共 ${admins.length} 个` }}</span></h3>
    <p v-if="error" class="note">{{ error }}</p>

    <div class="adm-create">
      <div class="field">
        <label>用户名（2–32 位，字母/数字/._-）</label>
        <input type="text" v-model="form.username" style="width:180px" />
        <span v-if="formErrs.username" class="st-err">{{ formErrs.username }}</span>
      </div>
      <div class="field">
        <label>所属项目</label>
        <input type="text" v-model="form.project" placeholder="如 demo" style="width:140px" />
        <span v-if="formErrs.project" class="st-err">{{ formErrs.project }}</span>
      </div>
      <div class="field">
        <label>初始密码（≥10 位）</label>
        <input type="text" v-model="form.password" style="width:200px" />
        <span v-if="formErrs.password" class="st-err">{{ formErrs.password }}</span>
      </div>
      <button class="btn btn-ghost btn-sm" @click="form.password = genPassword()">生成密码</button>
      <button class="btn btn-primary btn-sm" :disabled="creating" @click="create">创建账号</button>
    </div>

    <div v-if="shown.username" class="banner">
      账号 <b>{{ shown.username }}</b> 的密码为（仅本次显示，请立即记录）：
      <span class="mono" style="font-size:14px">{{ shown.password }}</span>
    </div>

    <table class="tb" v-if="admins.length">
      <thead>
        <tr>
          <th>用户名</th><th>角色</th><th>项目</th><th>状态</th>
          <th>最近登录</th><th style="width:260px">操作</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="a in admins" :key="a.id">
          <td><b>{{ a.username }}</b></td>
          <td>{{ a.role === 'super' ? '超级管理员' : '项目管理员' }}</td>
          <td>{{ a.project || '—' }}</td>
          <td>
            <span class="pill" :class="a.disabled ? 'pill-problem' : 'pill-ok'">{{ a.disabled ? '停用' : '启用' }}</span>
            <span v-if="a.mustChange" class="pill pill-info" style="margin-left:4px">待改密</span>
          </td>
          <td class="mono">{{ fmtTime(a.lastLoginAt) }}</td>
          <td>
            <button class="btn btn-ghost btn-sm" @click="resetPassword(a)">重置密码</button>
            <button class="btn btn-ghost btn-sm" style="margin-left:4px" @click="toggle(a)">{{ a.disabled ? '启用' : '停用' }}</button>
            <button class="btn btn-ghost btn-sm" style="margin-left:4px" @click="remove(a)">删除</button>
          </td>
        </tr>
      </tbody>
    </table>
    <p v-else-if="!loading" class="empty">暂无账号。</p>
  </div>
</template>

<style scoped>
.adm-create { display: flex; flex-wrap: wrap; gap: 12px; align-items: flex-end; margin-bottom: 14px; }
.st-err { color: var(--danger); font-size: 12px; }
</style>
