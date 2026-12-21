<script setup>
// TopBar：管理台内的当前用户条——用户名、角色徽章（超管/项目管理员·项目名）与退出。
import { computed } from 'vue'
import { ROLE_LABEL } from '../../adminModel'

const props = defineProps({
  me: { type: Object, required: true },
})
const emit = defineEmits(['logout'])

const roleText = computed(() => {
  if (props.me.role === 'super') return '超级管理员'
  return `项目管理员 · ${props.me.project || '?'}`
})
const username = computed(() => props.me.username || '—')
</script>

<template>
  <div class="card admin-topbar">
    <span class="who"><b>{{ username }}</b></span>
    <span class="pill" :class="me.role === 'super' ? 'pill-info' : 'pill-ok'">{{ roleText }}</span>
    <span v-if="ROLE_LABEL[me.role] && me.role !== 'super'" class="meta">{{ ROLE_LABEL[me.role] }}</span>
    <button class="btn btn-ghost btn-sm" style="margin-left: auto" @click="emit('logout')">退出登录</button>
  </div>
</template>

<style scoped>
.admin-topbar { display: flex; align-items: center; gap: 10px; padding: 10px 16px; }
.admin-topbar .who { font-size: 14px; }
</style>
