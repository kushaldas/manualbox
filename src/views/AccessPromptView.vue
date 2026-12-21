<script setup>
import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue'
import { invoke } from '@tauri-apps/api/core'
import manualboxIcon from '../assets/icons/manualbox.png'

const prompt = ref(null)
const heading = ref(null)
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
    await nextTick()
    heading.value?.focus()
  } catch {
    error.value = 'Invalid request. Close this window to deny.'
  }
})
onUnmounted(() => window.removeEventListener('keydown', handleKeydown))
</script>

<template>
  <main aria-label="File access request" :aria-busy="submitting || (!prompt && !error)">
    <template v-if="prompt">
      <header>
        <img :src="manualboxIcon" alt="" width="24" height="24">
        <h1 ref="heading" tabindex="-1">
          <strong :class="prompt.operation">{{ labels[prompt.operation] }}</strong>
          <span class="sr-only">request for vault</span>
          <b :title="prompt.vaultName">{{ prompt.vaultName }}</b>
        </h1>
        <small v-if="prompt.queueLen > 1">1 of {{ prompt.queueLen }}</small>
      </header>
      <section tabindex="0" aria-label="Request details">
        <p>
          <span class="sr-only">Process </span><bdi>{{ prompt.processName }}</bdi> (PID {{ prompt.pid }})
        </p>
        <p v-if="prompt.exePath" class="mono"><span class="sr-only">Executable </span>{{ prompt.exePath }}</p>
        <div class="paths mono">
          <div><span class="sr-only">{{ prompt.targetPath ? 'From' : 'Path' }}&nbsp;</span>{{ prompt.displayPath }}</div>
          <div v-if="prompt.targetPath">To {{ prompt.targetPath }}</div>
        </div>
      </section>
      <div class="choices">
        <div>
          <label for="duration">Duration</label>
          <select id="duration" v-model="ttlSecs" :disabled="submitting">
            <option :value="prompt.defaultTtlSecs">Default ({{ prompt.defaultTtlSecs }}s)</option>
            <option :value="600">10 minutes</option>
            <option :value="3600">1 hour</option>
          </select>
        </div>
        <div>
          <label for="scope">Scope</label>
          <select id="scope" v-model="scope" :disabled="submitting" aria-describedby="scope-description">
            <option value="singleTarget">This item only</option>
            <option value="vaultProcess">All files in this vault for this process</option>
          </select>
        </div>
      </div>
      <p class="hint" role="status"><span id="scope-description">{{ description }}</span></p>
      <footer>
        <button type="button" aria-keyshortcuts="Escape" :disabled="submitting" @click="respond(false)">
          Deny (Esc)
        </button>
        <button
          type="button"
          class="allow"
          aria-describedby="scope-description"
          :disabled="submitting"
          @click="respond(true)"
        >
          Allow
        </button>
      </footer>
    </template>
    <p v-else-if="!error" role="status">Loading request…</p>
    <p v-if="error" role="alert">{{ error }}</p>
  </main>
</template>

<style scoped>
main { height: 100%; padding: 16px 20px; display: flex; flex-direction: column; gap: 10px; overflow: auto; font-size: 14px; }
header, h1, footer, .choices { display: flex; gap: 10px; align-items: center; }
h1 { min-width: 0; font-size: inherit; }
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
.choices > div { flex: 1; min-width: 0; }
.choices > div + div { flex: 1.7; }
select, button { font-size: 14px; border: 1px solid var(--color-border); color: inherit; background: white; border-radius: 6px; padding: 7px; }
select { width: 100%; margin-top: 4px; border-color: var(--color-input-border); }
.hint { color: var(--color-text-light); font-size: 13px; min-height: 38px; }
footer { justify-content: flex-end; }
button { min-width: 110px; cursor: pointer; font-weight: 600; }
.allow { background: var(--color-primary-active); color: white; }
</style>
