<script setup>
// AdminRoot：管理台外壳。挂载时探测会话（me()）：
//   未登录 → Login；must_change_password → ChangePassword；正常 → 标签页容器。
// setAuthHandlers 注册全局 401/需改密回调：任何管理请求失效时统一切回对应页面。
// TAB_COMPONENTS 随 Task 7/8 继续补齐；skill 在 Task 9 前用占位文案。
import { onMounted, ref, shallowRef } from 'vue'
import { ApiError, adminApi, setAuthHandlers } from '../../adminApi'
import { canSeeTab, tabsFor } from '../../adminModel'
import TopBar from '../../components/admin/TopBar.vue'
import AdminsTab from './AdminsTab.vue'
import AuditTab from './AuditTab.vue'
import ChangePassword from './ChangePassword.vue'
import EnvTab from './EnvTab.vue'
import FeedbackTab from './FeedbackTab.vue'
import KBTab from './KBTab.vue'
import Login from './Login.vue'
import OverviewTab from './OverviewTab.vue'
import RulesTab from './RulesTab.vue'
import SettingsTab from './SettingsTab.vue'

const TAB_COMPONENTS = {
  overview: OverviewTab,
  settings: SettingsTab,
  env: EnvTab,
  admins: AdminsTab,
  feedback: FeedbackTab,
  kb: KBTab,
  rules: RulesTab,
  audit: AuditTab,
}

const state = ref('loading') // loading | login | change | ok
const me = ref(null)
const tab = ref('overview')
const currentTab = shallowRef(null)

function enterConsole(profile) {
  me.value = profile
  state.value = 'ok'
  // 当前标签不可见（登出/切换账号后）回落到概览。
  if (!canSeeTab(me.value, tab.value)) tab.value = 'overview'
  switchTab(tab.value)
}

function switchTab(id) {
  tab.value = id
  currentTab.value = TAB_COMPONENTS[id] || null
}

async function probe() {
  state.value = 'loading'
  try {
    const profile = await adminApi.me()
    if (profile.mustChange) {
      state.value = 'change'
    } else {
      enterConsole(profile)
    }
  } catch (e) {
    // 401（未登录/会话过期）与网络错误都落在登录页；401 由 unauthorized 回调兜底。
    state.value = 'login'
    if (!(e instanceof ApiError && e.status === 401)) {
      me.value = null
    }
  }
}

async function logout() {
  try {
    await adminApi.logout()
  } catch {
    // 会话可能已过期；忽略，直接回登录页。
  }
  me.value = null
  state.value = 'login'
}

onMounted(() => {
  setAuthHandlers({
    unauthorized: () => {
      me.value = null
      state.value = 'login'
    },
    mustChange: () => {
      state.value = 'change'
    },
  })
  probe()
})
</script>

<template>
  <div class="admin-root">
    <p v-if="state === 'loading'" class="empty">正在检查登录状态…</p>
    <Login v-else-if="state === 'login'" @logged-in="probe" />
    <ChangePassword v-else-if="state === 'change'" @changed="probe" />
    <template v-else-if="state === 'ok' && me">
      <TopBar :me="me" @logout="logout" />
      <div class="card admin-tabs">
        <nav class="tabbar">
          <button
            v-for="t in tabsFor(me)"
            :key="t.id"
            class="tab"
            :class="{ active: tab === t.id }"
            type="button"
            @click="switchTab(t.id)"
          >{{ t.label }}</button>
        </nav>
      </div>
      <div v-if="tab === 'skill'" class="card">
        <p class="empty">Skill 管理将在 M7.3 完成后开放。</p>
      </div>
      <component :is="currentTab" v-else-if="currentTab" :me="me" @refresh-me="probe" />
      <div v-else class="card">
        <p class="empty">该标签页即将开放。</p>
      </div>
    </template>
  </div>
</template>

<style scoped>
.admin-tabs { padding: 8px 16px 0; }
.tabbar { display: flex; flex-wrap: wrap; gap: 4px; }
.tabbar .tab {
  border: none; background: transparent; cursor: pointer;
  padding: 10px 14px; font-size: 13.5px; color: var(--text-2);
  border-bottom: 2px solid transparent;
}
.tabbar .tab:hover { color: var(--primary); }
.tabbar .tab.active { color: var(--primary); border-bottom-color: var(--primary); font-weight: 600; }
</style>
