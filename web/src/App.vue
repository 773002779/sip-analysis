<script setup>
import { ref } from 'vue'
import CallList from './views/CallList.vue'
import CallDetail from './views/CallDetail.vue'

const view = ref({ name: 'list' })
function openDetail(id) { view.value = { name: 'detail', id } }
function back() { view.value = { name: 'list' } }
</script>

<template>
  <div class="app">
    <header class="topbar">
      <div class="container">
        <h1>SIPTrace 通话追踪</h1>
        <span class="sub">组件级拓扑 · 根因分析 · AI 深度诊断</span>
      </div>
    </header>
    <main class="container">
      <CallList v-if="view.name === 'list'" @open="openDetail" />
      <CallDetail v-else-if="view.name === 'detail'" :id="view.id" @back="back" />
    </main>
  </div>
</template>
