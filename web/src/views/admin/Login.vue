<script setup>
// Login：管理台登录页。成功后重新探测会话；must_change_password 时由父组件切到改密页。
import { ref } from 'vue'
import { ApiError, adminApi } from '../../adminApi'

const emit = defineEmits(['logged-in'])

const username = ref('')
const password = ref('')
const busy = ref(false)
const error = ref('')

async function submit() {
  if (busy.value) return
  error.value = ''
  if (!username.value.trim() || !password.value) {
    error.value = '请输入用户名与密码'
    return
  }
  busy.value = true
  try {
    const me = await adminApi.login(username.value.trim(), password.value)
    // 服务端返回 mustChange 时让 AdminRoot 走改密页（重新 me() 统一口径）。
    emit('logged-in', me)
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `登录失败：${e.message}`
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="card login-card">
    <h3>管理台登录</h3>
    <form class="login-form" @submit.prevent="submit">
      <div class="field">
        <label>用户名</label>
        <input type="text" v-model="username" autocomplete="username" placeholder="管理员用户名" />
      </div>
      <div class="field">
        <label>密码</label>
        <input type="password" v-model="password" autocomplete="current-password" placeholder="密码" />
      </div>
      <p v-if="error" class="login-error">{{ error }}</p>
      <button class="btn btn-primary" type="submit" :disabled="busy">{{ busy ? '登录中…' : '登 录' }}</button>
    </form>
  </div>
</template>

<style scoped>
.login-card { max-width: 380px; margin: 48px auto; }
.login-form { display: flex; flex-direction: column; gap: 12px; }
.login-error { margin: 0; color: var(--danger); font-size: 13px; }
</style>
