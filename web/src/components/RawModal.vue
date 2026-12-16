<script setup>
// RawModal：报文原文弹框（时序表点击行打开）。
// 提供复制（安全上下文用 navigator.clipboard，http 非 localhost 退回
// textarea + execCommand），Esc / 点击遮罩 / 关闭按钮关闭。
import { onBeforeUnmount, onMounted, ref } from 'vue'

const props = defineProps({
  title: { type: String, default: '报文原文' },
  meta: { type: Array, default: () => [] },
  text: { type: String, default: '' },
})
const emit = defineEmits(['close'])
const copied = ref(false)
const copyFailed = ref(false)
let timer = null

async function copy() {
  const t = props.text || ''
  let ok = true
  try {
    if (!navigator.clipboard) throw new Error('no clipboard api')
    await navigator.clipboard.writeText(t)
  } catch {
    // 非安全上下文（http + 非 localhost）没有 clipboard API：退回 textarea 方案。
    try {
      const ta = document.createElement('textarea')
      ta.value = t
      ta.style.position = 'fixed'
      ta.style.opacity = '0'
      document.body.appendChild(ta)
      ta.select()
      ok = document.execCommand('copy')
      document.body.removeChild(ta)
    } catch {
      ok = false
    }
  }
  copied.value = ok
  copyFailed.value = !ok
  clearTimeout(timer)
  timer = setTimeout(() => { copied.value = false; copyFailed.value = false }, 1800)
}

function onKey(e) {
  if (e.key === 'Escape') emit('close')
}
onMounted(() => window.addEventListener('keydown', onKey))
onBeforeUnmount(() => {
  window.removeEventListener('keydown', onKey)
  clearTimeout(timer)
})
</script>

<template>
  <Teleport to="body">
    <div class="modal-mask" @click.self="emit('close')">
      <div class="modal" role="dialog" aria-modal="true">
        <div class="modal-head">
          <strong>{{ title }}</strong>
          <button class="btn btn-ghost btn-sm" @click="emit('close')">关闭 ✕</button>
        </div>
        <p v-if="meta.length" class="meta modal-meta">{{ meta.join(' · ') }}</p>
        <pre class="raw modal-raw">{{ text }}</pre>
        <div class="modal-foot">
          <span class="meta">{{ text.length }} 字符 · 可选中复制或点右侧按钮</span>
          <span style="flex: 1"></span>
          <button class="btn btn-primary btn-sm" @click="copy">
            {{ copied ? '已复制 ✓' : (copyFailed ? '复制失败，请手动选中' : '复制报文') }}
          </button>
        </div>
      </div>
    </div>
  </Teleport>
</template>
