<script setup>
import { computed, ref, watch } from 'vue'
import { open } from '@tauri-apps/plugin-dialog'
import { useAppStore } from '../stores/appStore'
import MountPathPicker from './MountPathPicker.vue'
import VaultDialog from './VaultDialog.vue'

const store = useAppStore()
const emit = defineEmits(['close'])
const existing = ref(false)
const name = ref('')
const customPath = ref(null)
const customMount = ref(null)
const mountMode = ref(store.info.defaultMountMode)
const busy = ref(false)
const error = ref('')
const inspection = ref(null)
// Suggest storage and mount paths as the user types. A manual choice, including
// clearing a field, takes precedence over any further changes to the name.
const slug = computed(
  () =>
    name.value
      .trim()
      .toLowerCase()
      .replace(/[^\p{L}\p{N}]+/gu, '-')
      .replace(/^-|-$/g, '') || 'vault'
)
const path = computed({
  get() {
    if (customPath.value !== null) return customPath.value
    if (existing.value) return ''
    const separator = store.info.platform === 'windows' ? '\\' : '/'
    return store.info.suggestedVaultRoot + separator + slug.value
  },
  set(value) {
    customPath.value = value
  }
})
const mountPath = computed({
  get() {
    if (customMount.value !== null) return customMount.value
    if (mountMode.value === 'driveLetter') {
      const used = new Set(store.vaults.map((v) => v.mountPath.toUpperCase()))
      const drives = store.availableDrives.filter((drive) => !used.has(drive))
      return drives.includes('M:') ? 'M:' : drives[0] || ''
    }
    return store.info.defaultMountPath + '-' + slug.value
  },
  set(value) {
    customMount.value = value
  }
})

const hints = {
  missing: 'New directory',
  emptyDirectory: 'Empty directory',
  mbx1: 'MBX1 file · Upgrades with a backup on first unlock',
  mbx2: 'MBX2 directory',
  recoveryRequired: 'An interrupted upgrade needs recovery on unlock.',
  unavailable: 'Cannot access this path. Check its location and permissions.',
  unknown: 'Unrecognized vault or nonempty directory.',
  legacy: 'Export this v0.x vault with scripts/export_legacy_vault.py first.'
}
const acceptable = computed(() =>
  existing.value
    ? ['mbx1', 'mbx2', 'recoveryRequired', 'legacy'].includes(inspection.value?.status)
    : ['missing', 'emptyDirectory'].includes(inspection.value?.status)
)
const valid = computed(
  () => acceptable.value && name.value.trim() && mountPath.value.trim() && !busy.value
)

watch(existing, () => {
  customPath.value = null
  error.value = ''
})

// Ignore stale inspections, including a delayed answer after closing the dialog.
watch(
  path,
  (value, _, onCleanup) => {
    inspection.value = null
    if (!value.trim()) return
    let active = true
    const timer = setTimeout(async () => {
      try {
        const result = await store.inspectVaultPath(value.trim())
        if (active) inspection.value = result
      } catch (err) {
        if (active) inspection.value = { status: 'unavailable', error: String(err) }
      }
    }, 180)
    onCleanup(() => {
      active = false
      clearTimeout(timer)
    })
  },
  { immediate: true, flush: 'sync' }
)

async function browse(directory) {
  try {
    const selected = await open({
      directory,
      multiple: false,
      title: directory ? 'Select vault directory' : 'Select MBX1 file'
    })
    if (selected) path.value = selected
  } catch (err) {
    error.value = String(err)
  }
}

async function submit() {
  if (!valid.value) return
  busy.value = true
  try {
    await store.addVault({
      name: name.value.trim(),
      vaultPath: path.value.trim(),
      mountPath: mountPath.value.trim(),
      mountMode: mountMode.value,
      existing: existing.value
    })
    emit('close')
  } catch (err) {
    error.value = String(err)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <VaultDialog title="Add Vault" :busy="busy" @close="$emit('close')">
    <form class="stack" @submit.prevent="submit">
      <div class="segmented" role="group" aria-label="Vault type">
        <button type="button" :aria-pressed="!existing" :disabled="busy" @click="existing = false">
          New vault
        </button>
        <button type="button" :aria-pressed="existing" :disabled="busy" @click="existing = true">
          Existing vault
        </button>
      </div>
      <div>
        <label class="field-label" for="vault-name">Vault name</label>
        <input
          id="vault-name"
          v-model="name"
          class="control"
          required
          autofocus
          :disabled="busy"
          placeholder="Personal"
        />
      </div>
      <div>
        <label for="storage-path" class="field-label">{{
          existing ? 'Vault directory or MBX1 file' : 'Vault directory'
        }}</label>
        <div class="line">
          <input
            id="storage-path"
            :aria-describedby="path.trim() ? 'path-status' : undefined"
            :aria-invalid="!!inspection && !acceptable"
            :aria-busy="!!path.trim() && !inspection"
            v-model="path"
            class="control mono"
            required
            :disabled="busy"
            placeholder="Path to vault"
          />
          <button
            type="button"
            class="btn"
            aria-label="Folder… Select vault directory"
            :disabled="busy"
            @click="browse(true)"
          >
            Folder…
          </button>
          <button
            v-if="existing"
            type="button"
            class="btn"
            aria-label="File… Select MBX1 file"
            :disabled="busy"
            @click="browse(false)"
          >
            File…
          </button>
        </div>
        <p
          v-if="path.trim()"
          role="status"
          class="inspection"
          :class="{ ok: acceptable, invalid: inspection && !acceptable }"
        >
          <span id="path-status">
            {{ inspection ? inspection.error || hints[inspection.status] : 'Checking path…' }}
            <span v-if="inspection && !acceptable">{{
              existing ? 'Choose an existing vault.' : 'Choose a new or empty directory.'
            }}</span>
          </span>
        </p>
      </div>
      <MountPathPicker
        v-model="mountPath"
        v-model:mount-mode="mountMode"
        :platform="store.info.platform"
        :available-drives="store.availableDrives"
        :disabled="busy"
        @refresh-drives="store.refreshDrives"
      />
      <p v-if="inspection?.status === 'legacy'" class="hint">
        This legacy format cannot be mounted directly.
      </p>
      <p v-else class="hint">
        {{
          existing
            ? 'Unlock the vault after adding it.'
            : 'Set a passphrase or generate a key after adding the vault.'
        }}
      </p>
      <p v-if="error" class="notice error" role="alert">{{ error }}</p>
      <div class="actions">
        <button type="button" class="btn" :disabled="busy" @click="$emit('close')">Cancel</button>
        <button class="btn primary" :disabled="!valid">Add Vault</button>
      </div>
    </form>
  </VaultDialog>
</template>

<style scoped>
.inspection {
  display: inline-block;
  color: var(--color-text-light);
  font-size: 13px;
  margin-top: 6px;
  padding: 3px 6px;
  border-radius: 4px;
}
.ok {
  color: #155c49;
  background: #e5f6ef;
}
.invalid {
  color: #8c3f0b;
  background: #fff3da;
}
</style>
