<script setup>
import { nextTick, ref, watch } from 'vue'

const props = defineProps({
  logs: {
    type: Array,
    default: () => []
  }
})

const container = ref(null)

watch(
  () => props.logs.length,
  async () => {
    await nextTick()
    if (container.value) {
      container.value.scrollTop = container.value.scrollHeight
    }
  }
)
</script>

<template>
  <section class="log-panel" aria-label="Activity log">
    <div class="log-header">Activity &amp; Access Log</div>
    <div ref="container" class="log-scroll">
      <div v-if="logs.length === 0" class="log-empty">
        Ready. Mount your encrypted vault to monitor and approve file access requests.
      </div>
      <div v-for="(entry, idx) in logs" :key="idx" class="log-line">
        <span class="log-time mono">{{ entry.timestamp }}</span>
        <span class="log-dot" :class="`dot--${entry.level}`"></span>
        <span class="log-msg" :class="`msg--${entry.level}`">{{ entry.message }}</span>
      </div>
    </div>
  </section>
</template>

<style scoped>
.log-panel {
  flex: 1;
  min-height: 120px;
  display: flex;
  flex-direction: column;
  background: var(--color-surface);
  border: 1px solid var(--color-border);
  border-radius: var(--card-radius);
  overflow: hidden;
}

.log-header {
  padding: 8px 14px;
  font-size: 12px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--color-text-light);
  background: #f1f5f9;
  border-bottom: 1px solid var(--color-border);
}

.log-scroll {
  flex: 1;
  overflow-y: auto;
  padding: 10px 14px;
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-size: 13px;
}

.log-empty {
  color: var(--color-text-light);
  font-style: italic;
}

.log-line {
  display: flex;
  align-items: baseline;
  gap: 8px;
}

.log-time {
  color: var(--color-text-light);
  font-size: 12px;
  flex-shrink: 0;
}

.log-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex-shrink: 0;
  transform: translateY(-1px);
}

.dot--info {
  background: var(--color-primary);
}
.dot--success {
  background: var(--color-success);
}
.dot--warning {
  background: var(--color-orange);
}
.dot--error {
  background: var(--color-error);
}

.log-msg {
  word-break: break-word;
}
.msg--error {
  color: var(--color-error);
  font-weight: 500;
}
.msg--warning {
  color: var(--color-orange);
  font-weight: 500;
}
</style>
