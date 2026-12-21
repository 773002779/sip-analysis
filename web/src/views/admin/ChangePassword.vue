<script setup>
// ChangePassword：登录后强制/主动修改密码。成功后重新 me()（父组件据此进入管理台）。
import { ref } from 'vue'
import { ApiError, adminApi } from '../../adminApi'
import { validatePassword } from '../../adminModel'

const emit = defineEmits(['changed'])

const oldPassword = ref('')
const newPassword = ref('')
const confirm = ref('')
const busy = ref(false)
const error = ref('')

async function submit() {
  if (busy.value) return
  error.value = ''
  if (!oldPassword.value) {
    error.value = '请输入原密码'
    return
  }
  if (newPassword.value !== confirm.value) {
    error.value = '两次输入的新密码不一致'
    return
  }
  const pwErr = validatePassword(newPassword.value)
  if (pwErr) {
    error.value = pwErr
    return
  }
  busy.value = true
  try {
    await adminApi.changePassword(oldPassword.value, newPassword.value)
    emit('changed')
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `修改失败：${e.message}`
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="card login-card">
    <h3>修改密码</h3>
    <p class="note">首次登录或密码被重置后，需要先设置新密码才能使用管理台。密码至少 10 个字符。</p>
    <form class="login-form" @submit.prevent="submit">
      <div class="field">
        <label>原密码</label>
        <input type="password" v-model="oldPassword" autocomplete="current-password" />
      </div>
      <div class="field">
        <label>新密码</label>
        <input type="password" v-model="newPassword" autocomplete="new-password" />
      </div>
      <div class="field">
        <label>确认新密码</label>
        <input type="password" v-model="confirm" autocomplete="new-password" />
      </div>
      <p v-if="error" class="login-error">{{ error }}</p>
      <button class="btn btn-primary" type="submit" :disabled="busy">{{ busy ? '提交中…' : '确认修改' }}</button>
    </form>
  </div>
</template>

<style scoped>
.login-card { max-width: 420px; margin: 48px auto; }
.login-form { display: flex; flex-direction: column; gap: 12px; }
.login-error { margin: 0; color: var(--danger); font-size: 13px; }
</style>
