<script setup>
import { onMounted, ref } from 'vue'
import { callDetail } from '../api'
const props = defineProps({ id: String })
const emit = defineEmits(['back'])
const data = ref(null)
onMounted(async () => { data.value = await callDetail(props.id) })
</script>

<template>
  <div v-if="data">
    <button @click="emit('back')">← 返回</button>
    <h2>{{ data.call.CallID }}（{{ data.call.From }} → {{ data.call.To }}）</h2>
    <table>
      <tr><th>方向</th><th>Method/Status</th><th>时间</th></tr>
      <tr v-for="(m, i) in data.msgs" :key="i">
        <td>{{ m.IsRequest ? '→ 请求' : '← 响应' }}</td>
        <td>{{ m.Method || m.Status }}</td>
        <td>{{ new Date(m.Ts).toLocaleTimeString() }}</td>
      </tr>
    </table>
    <details v-for="(m, i) in data.msgs" :key="'r' + i">
      <summary>原文 #{{ i + 1 }}</summary>
      <pre>{{ m.Raw }}</pre>
    </details>
  </div>
</template>

<style scoped>
pre { background: #f6f6f6; padding: 8px; overflow-x: auto; font-size: 12px; }
</style>
