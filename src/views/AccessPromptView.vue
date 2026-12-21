<script setup>
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { invoke } from '@tauri-apps/api/core'
import manualboxIcon from '../assets/icons/manualbox.png'

const prompt = ref(null)
const submitting = ref(false)
const scope = ref('singleTarget')
const ttlSecs = ref(30)
const error = ref('')
const labels = { read: 'Read', create: 'Create', write: 'Write', delete: 'Delete', rename: 'Rename' }
const description = computed(() => {
  const operation = prompt.value.operation
  if (scope.value === 'vaultProcess') {
    if (operation === 'delete') return 'Allows this process to delete any file or folder in this vault.'
    if (operation === 'read') return 'Allows this process to read all files in this vault.'
    return 'Allows this process to create, write, truncate and rename throughout this vault. Deletion requires separate approval.'
  }
  if (operation === 'create') return 'Also allows writing to a newly created file for the remaining time.'
  if (operation === 'write') return 'Includes changes to file size, including truncation.'
  if (operation === 'rename') return 'Only this move. Replacing another file requires delete approval.'
  return 'Only this operation on the item shown above.'
})

async function respond(allow) {
  if (!prompt.value || submitting.value) return
  submitting.value = true
  try {
    await invoke('respond_access_prompt', {
      id: prompt.value.id, allow,
      ttlSecs: allow ? ttlSecs.value : null,
      scope: allow ? scope.value : null
    })
  } catch {
    error.value = 'Could not send the decision. Close this window to deny.'
    submitting.value = false
  }
}

// Let each focused control handle Enter, especially the Deny button.
function handleKeydown(event) {
  if (event.key === 'Escape') {
    event.preventDefault()
    respond(false)
  }
}

onMounted(async () => {
  window.addEventListener('keydown', handleKeydown)
  try {
    const data = await invoke('get_pending_prompt')
    if (!Object.hasOwn(labels, data.operation)) throw new Error()
    ttlSecs.value = data.defaultTtlSecs
    prompt.value = data
  } catch {
    error.value = 'Invalid request. Close this window to deny.'
  }
})
onUnmounted(() => window.removeEventListener('keydown', handleKeydown))
</script>

<template>
  <main>
    <template v-if="prompt">
      <header>
        <img :src="manualboxIcon" alt="" width="24" height="24">
        <strong :class="prompt.operation">{{ labels[prompt.operation] }}</strong>
        <b :title="prompt.vaultName">{{ prompt.vaultName }}</b>
        <small v-if="prompt.queueLen > 1">1 of {{ prompt.queueLen }}</small>
      </header>
      <section>
        <p><bdi>{{ prompt.processName }}</bdi> (PID {{ prompt.pid }})</p>
        <p class="mono">{{ prompt.exePath }}</p>
        <div class="paths mono">
          <div>{{ prompt.displayPath }}</div>
          <div v-if="prompt.targetPath">To {{ prompt.targetPath }}</div>
        </div>
      </section>
      <div class="choices">
        <label>Duration
          <select v-model="ttlSecs">
            <option :value="prompt.defaultTtlSecs">Default ({{ prompt.defaultTtlSecs }}s)</option>
            <option :value="600">10 minutes</option>
            <option :value="3600">1 hour</option>
          </select>
        </label>
        <label>Scope
          <select v-model="scope">
            <option value="singleTarget">This item only</option>
            <option value="vaultProcess">All files in this vault for this process</option>
          </select>
        </label>
      </div>
      <p class="hint">{{ description }}</p>
      <footer>
        <button :disabled="submitting" @click="respond(false)">Deny (Esc)</button>
        <button class="allow" :disabled="submitting" @click="respond(true)">Allow</button>
      </footer>
    </template>
    <p v-if="error" role="alert">{{ error }}</p>
  </main>
</template>

<style scoped>
main { height: 100%; padding: 16px 20px; display: flex; flex-direction: column; gap: 10px; overflow: auto; font-size: 14px; }
header, footer, .choices { display: flex; gap: 10px; align-items: center; }
header b { overflow: hidden; white-space: nowrap; text-overflow: ellipsis; }
header small { margin-left: auto; flex-shrink: 0; }
strong { padding: 3px 9px; color: var(--color-primary-active); border-radius: 6px; background: #e2efff; }
.delete { color: #a12020; background: #ffdfdf; }
.write, .rename { color: var(--color-warning); background: var(--color-warning-bg); }
.create { color: var(--color-success); background: var(--color-success-bg); }
section { overflow: auto; overflow-wrap: anywhere; min-height: 100px; flex: 1; }
.mono { font-size: 13px; white-space: pre-wrap; unicode-bidi: plaintext; }
.paths { margin-top: 6px; background: white; border: 1px solid var(--color-border); border-radius: 6px; padding: 8px; }
.paths div + div { margin-top: 6px; }
label { flex: 1; min-width: 0; }
label + label { flex: 1.7; }
select, button { font-size: 14px; border: 1px solid var(--color-border); color: inherit; background: white; border-radius: 6px; padding: 7px; }
select { width: 100%; margin-top: 4px; }
.hint { color: var(--color-text-light); font-size: 13px; min-height: 38px; }
footer { justify-content: flex-end; }
button { min-width: 110px; cursor: pointer; font-weight: 600; }
.allow { background: var(--color-primary-active); color: white; }
button:focus-visible { outline: 2px solid var(--color-primary); outline-offset: 2px; }
</style>
