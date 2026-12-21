<script setup>
import { onMounted, onUnmounted, ref } from 'vue'
import { invoke } from '@tauri-apps/api/core'
import manualboxIcon from '../assets/icons/manualbox.svg'
import checkIcon from '../assets/icons/check.png'
import crossIcon from '../assets/icons/cross.png'
import TButton from '../components/TButton.vue'

const prompt = ref(null)
const submitting = ref(false)

async function loadCurrent() {
  prompt.value = await invoke('get_pending_prompt')
}

async function respond(allow) {
  if (!prompt.value || submitting.value) return
  submitting.value = true
  try {
    await invoke('respond_access_prompt', {
      id: prompt.value.id,
      allow
    })
  } finally {
    submitting.value = false
  }
}

function handleKeydown(event) {
  if (!prompt.value) return
  if (event.key === 'Escape') {
    event.preventDefault()
    respond(false)
  } else if (event.key === 'Enter') {
    event.preventDefault()
    respond(true)
  }
}

onMounted(async () => {
  await loadCurrent()
  window.addEventListener('keydown', handleKeydown)
})

onUnmounted(() => {
  window.removeEventListener('keydown', handleKeydown)
})
</script>

<template>
  <div class="prompt-shell">
    <div v-if="prompt" class="prompt-card">
      <div class="prompt-header">
        <img :src="manualboxIcon" alt="ManualBox" class="prompt-icon" />
        <div class="prompt-heading">
          <h1>Allow file access?</h1>
          <span v-if="prompt.queueLen > 1" class="queue-badge">
            1 of {{ prompt.queueLen }} pending
          </span>
        </div>
      </div>

      <p class="prompt-desc">
        The process
        <strong class="process-name" :title="prompt.exePath || ''">
          {{ prompt.processName }}
        </strong>
        <span class="pid-label mono">(PID {{ prompt.pid }})</span>
        is asking to read:
      </p>

      <div class="path-box mono" :title="prompt.displayPath">
        {{ prompt.displayPath }}
      </div>

      <div v-if="prompt.exePath" class="exe-path mono" :title="prompt.exePath">
        Executable: {{ prompt.exePath }}
      </div>

      <div class="prompt-actions">
        <TButton
          text="Allow (Enter)"
          variant="success"
          :disabled="submitting"
          @click="respond(true)"
        >
          <template #icon>
            <img :src="checkIcon" alt="" class="btn-icon" />
          </template>
        </TButton>

        <TButton
          text="Deny (Esc)"
          variant="danger"
          :disabled="submitting"
          @click="respond(false)"
        >
          <template #icon>
            <img :src="crossIcon" alt="" class="btn-icon" />
          </template>
        </TButton>
      </div>
    </div>

    <div v-else class="prompt-empty">Loading access request…</div>
  </div>
</template>

<style scoped>
.prompt-shell {
  width: 100%;
  height: 100vh;
  padding: 18px 20px;
  background: #ffffff;
  display: flex;
  flex-direction: column;
  justify-content: center;
}

.prompt-card {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.prompt-header {
  display: flex;
  align-items: center;
  gap: 12px;
}

.prompt-icon {
  width: 42px;
  height: 42px;
  object-fit: contain;
}

.prompt-heading {
  display: flex;
  align-items: center;
  gap: 10px;
}

.prompt-heading h1 {
  font-size: 19px;
  font-weight: 700;
}

.queue-badge {
  font-size: 12px;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 999px;
  background: var(--color-warning-bg);
  color: var(--color-warning);
  border: 1px solid var(--color-warning-border);
}

.prompt-desc {
  font-size: 15px;
  color: var(--color-text);
}

.process-name {
  color: #aa0000;
}

.pid-label {
  font-size: 13px;
  color: var(--color-text-light);
  margin-left: 4px;
}

.path-box {
  padding: 10px 12px;
  background: #f1f5f9;
  border: 1px solid var(--color-border);
  border-radius: 6px;
  font-size: 14px;
  font-weight: 600;
  color: #111827;
  word-break: break-all;
}

.exe-path {
  font-size: 11px;
  color: var(--color-text-light);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.prompt-actions {
  display: flex;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 6px;
}

.btn-icon {
  width: 16px;
  height: 16px;
  filter: brightness(0) invert(1);
}

.prompt-empty {
  text-align: center;
  color: var(--color-text-light);
}
</style>
