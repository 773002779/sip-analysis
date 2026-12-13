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
    <header><h1>通话追踪</h1></header>
    <CallList v-if="view.name === 'list'" @open="openDetail" />
    <CallDetail v-else-if="view.name === 'detail'" :id="view.id" @back="back" />
  </div>
</template>
