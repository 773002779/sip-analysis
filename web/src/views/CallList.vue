<script setup>
import { onMounted, ref } from 'vue'
import { listCalls } from '../api'
const emit = defineEmits(['open'])
const calls = ref([])
const onlyProblem = ref(false)
async function load() {
  calls.value = await listCalls(onlyProblem.value ? '?problem=1' : '')
}
onMounted(load)
</script>

<template>
  <div>
    <label><input type="checkbox" v-model="onlyProblem" @change="load" /> 只看有问题</label>
    <table>
      <tr>
        <th>Call-ID</th><th>主叫</th><th>被叫</th><th>状态</th>
        <th>开始时间</th><th>问题</th><th>根因</th><th>AI</th>
      </tr>
      <tr v-for="c in calls" :key="c.CallID" :class="{ rowprob: c.HasProblem }" @click="emit('open', c.CallID)">
        <td>{{ c.CallID }}</td><td>{{ c.From }}</td><td>{{ c.To }}</td>
        <td>{{ c.State }}</td>
        <td>{{ new Date(c.StartedAt).toLocaleTimeString() }}</td>
        <td>{{ c.HasProblem ? '⚠' : '' }}</td>
        <td class="rc">{{ c.RootCause || '—' }}</td>
        <td>{{ c.AIStatus || '' }}</td>
      </tr>
    </table>
  </div>
</template>

<style scoped>
table { width: 100%; border-collapse: collapse; }
td, th { border: 1px solid #ccc; padding: 4px 8px; font-size: 13px; }
tr:hover { background: #f0f7ff; cursor: pointer; }
.rowprob td { background: #fff2f2; }
.rc { color: #555; max-width: 360px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
</style>
