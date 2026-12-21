<script setup>
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { ADMIN_PATH, callPath, go, parseHash, LIST_PATH } from './router'
import AdminRoot from './views/admin/AdminRoot.vue'
import CallDetail from './views/CallDetail.vue'
import CallList from './views/CallList.vue'

// 路由状态由 location.hash 驱动：浏览器前进/后退、刷新、分享链接都能回到同一页面。
const route = ref(parseHash(window.location.hash))
function onHashChange() {
  route.value = parseHash(window.location.hash)
}
const inAdmin = computed(() => route.value.name === 'admin' || route.value.name === 'login')
onMounted(() => window.addEventListener('hashchange', onHashChange))
onUnmounted(() => window.removeEventListener('hashchange', onHashChange))
</script>

<template>
  <div class="app">
    <header class="topbar">
      <div class="container">
        <h1>SIPTrace 通话追踪</h1>
        <span class="sub">组件级拓扑 · 根因分析 · AI 深度诊断</span>
        <a class="admin-link" :href="inAdmin ? LIST_PATH : ADMIN_PATH">{{ inAdmin ? '← 通话列表' : '管理员' }}</a>
      </div>
    </header>
    <main class="container">
      <CallList v-if="route.name === 'list'" @open="(id) => go(callPath(id))" />
      <CallDetail v-else-if="route.name === 'detail'" :id="route.id" @back="go(LIST_PATH)" />
      <AdminRoot v-else-if="inAdmin" />
    </main>
  </div>
</template>
