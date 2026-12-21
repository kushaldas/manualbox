<script setup>
import { openUrl } from '@tauri-apps/plugin-opener'

const props = defineProps({
  prereqs: {
    type: Object,
    required: true
  }
})

async function openInstallLink() {
  if (props.prereqs.installUrl) {
    await openUrl(props.prereqs.installUrl)
  }
}
</script>

<template>
  <div v-if="!prereqs.available" class="banner" role="alert">
    <div class="banner-body">
      <strong>{{ prereqs.backendName }} required:</strong>
      <span>{{ prereqs.message }}</span>
    </div>
    <button
      v-if="prereqs.installUrl"
      type="button"
      class="link-btn"
      @click="openInstallLink"
    >
      Install {{ prereqs.backendName }} →
    </button>
  </div>
</template>

<style scoped>
.banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 14px;
  background: var(--color-warning-bg);
  border: 1px solid var(--color-warning-border);
  border-radius: var(--input-radius);
  font-size: 13px;
  color: #78350f;
}

.banner-body {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.link-btn {
  border: none;
  background: var(--color-orange);
  color: #ffffff;
  font-size: 12px;
  font-weight: 600;
  padding: 6px 12px;
  border-radius: 5px;
  cursor: pointer;
  white-space: nowrap;
}

.link-btn:hover {
  background: var(--color-orange-hover);
}
</style>
