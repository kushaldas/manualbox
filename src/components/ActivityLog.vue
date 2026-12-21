<script setup>
import { computed, ref, watch } from 'vue'
import { useAppStore } from '../stores/appStore'

const store = useAppStore()
const container = ref(null)
const logs = computed(() =>
  store.logFilter === 'all'
    ? store.logs
    : store.logs.filter((entry) => entry.vaultId === store.selectedVaultId)
)

watch(
  () => logs.value.at(-1),
  () => {
    if (container.value) container.value.scrollTop = container.value.scrollHeight
  },
  { flush: 'post' }
)
</script>

<template>
  <section class="log-panel" aria-label="Activity log">
    <div class="log-header">
      <h2>Activity</h2>
      <div class="segmented" role="group" aria-label="Filter activity">
        <button
          type="button"
          :aria-pressed="store.logFilter === 'all'"
          @click="store.logFilter = 'all'"
        >
          All vaults
        </button>
        <button
          type="button"
          :aria-pressed="store.logFilter === 'selected'"
          :disabled="!store.selectedVault"
          @click="store.logFilter = 'selected'"
        >
          Selected vault
        </button>
      </div>
    </div>
    <div
      ref="container"
      class="log-scroll"
      tabindex="0"
      role="log"
      :aria-label="
        store.logFilter === 'selected' && store.selectedVault
          ? 'Activity for ' + store.selectedVault.name
          : 'Activity for all vaults'
      "
    >
      <div v-if="!logs.length" class="log-empty">
        Mounts, saves and access requests will appear here.
      </div>
      <div v-for="entry in logs" :key="entry.id" class="log-line">
        <time class="mono">{{ entry.timestamp }}</time>
        <span class="level" :class="entry.level" :aria-label="entry.level" role="img"></span>
        <strong :title="entry.vaultName">{{ entry.vaultName || 'ManualBox' }}</strong>
        <span>{{ entry.message }}</span>
      </div>
    </div>
  </section>
</template>

<style scoped>
.log-panel {
  flex: 1;
  min-height: 150px;
  display: flex;
  flex-direction: column;
}
.log-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 10px;
}
.log-scroll {
  background: white;
  border: 1px solid var(--color-border);
  border-radius: 9px;
  flex: 1;
  overflow: auto;
  font-size: 13px;
  padding: 0 15px;
}
.log-empty {
  display: grid;
  place-items: center;
  min-height: 100%;
  color: var(--color-text-light);
}
.log-line {
  display: grid;
  grid-template-columns: auto 7px minmax(104px, 18%) 1fr;
  gap: 10px;
  padding: 10px 0;
  overflow-wrap: anywhere;
}
.log-line + .log-line {
  border-top: 1px solid #e8edf2;
}
time {
  font-size: 12px;
  color: var(--color-text-light);
}
strong {
  text-overflow: ellipsis;
  overflow: hidden;
  white-space: nowrap;
}
.level {
  border-radius: 50%;
  height: 7px;
  margin-top: 5px;
  background: var(--color-primary);
}
.success {
  background: #16835d;
}
.warning {
  background: var(--color-orange);
}
.error {
  background: var(--color-error);
}
</style>
