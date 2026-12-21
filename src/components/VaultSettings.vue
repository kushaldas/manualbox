<script setup>
import { computed, ref } from 'vue'
import { useAppStore } from '../stores/appStore'
import VaultDialog from './VaultDialog.vue'
import MountPathPicker from './MountPathPicker.vue'

const props = defineProps({ vault: { type: Object, required: true } })
const emit = defineEmits(['close'])
const store = useAppStore()
const name = ref(props.vault.name)
const mountPath = ref(props.vault.mountPath)
const mountMode = ref(props.vault.mountMode)
const ttl = ref(props.vault.defaultTtlSecs)
const trap = ref(props.vault.trapMutations)
const removing = ref(false)
const error = ref('')
const busy = computed(() => store.isBusy(props.vault))
const valid = computed(
  () =>
    !busy.value &&
    name.value.trim() &&
    mountPath.value.trim() &&
    Number.isInteger(ttl.value) &&
    ttl.value >= 1 &&
    ttl.value <= 86400
)

async function save() {
  if (!valid.value) return
  try {
    await store.updateVault(props.vault.id, {
      name: name.value.trim(),
      mountMode: mountMode.value,
      mountPath: mountPath.value.trim(),
      defaultTtlSecs: ttl.value,
      trapMutations: trap.value
    })
    emit('close')
  } catch (err) {
    error.value = String(err)
  }
}

async function remove() {
  if (busy.value || props.vault.mounted) return
  try {
    await store.removeVault(props.vault.id)
    emit('close')
  } catch (err) {
    error.value = String(err)
  }
}
</script>

<template>
  <VaultDialog
    :title="removing ? 'Remove from List?' : 'Vault Settings'"
    :busy="busy"
    @close="$emit('close')"
  >
    <div v-if="removing" class="stack">
      <p>
        Remove <strong>{{ vault.name }}</strong> from ManualBox? All vault files will stay at
        <span class="mono">{{ vault.vaultPath }}</span>.
      </p>
      <p v-if="error" class="notice error" role="alert">{{ error }}</p>
      <div class="actions">
        <button type="button" class="btn" :disabled="busy" @click="removing = false">Cancel</button>
        <button type="button" class="btn danger" :disabled="busy || vault.mounted" @click="remove">
          Remove from List
        </button>
      </div>
    </div>

    <form v-else class="stack" @submit.prevent="save">
      <label class="field-label"
        >Vault name
        <input v-model="name" class="control" required autofocus :disabled="busy" />
      </label>
      <MountPathPicker
        v-model="mountPath"
        v-model:mount-mode="mountMode"
        :platform="store.info.platform"
        :available-drives="store.availableDrives"
        :disabled="busy || vault.mounted"
        @refresh-drives="store.refreshDrives"
      />
      <p v-if="vault.mounted" class="hint">
        Unmount this vault to change its mount target or remove it from the list.
      </p>
      <label class="field-label"
        >Default approval duration in seconds (1–86400)
        <input
          v-model.number="ttl"
          class="control"
          type="number"
          min="1"
          max="86400"
          step="1"
          required
          :disabled="busy"
        />
      </label>
      <label class="check">
        <input v-model="trap" type="checkbox" :disabled="busy" />
        Ask before creating, writing, renaming or deleting files and folders
      </label>
      <p class="hint">
        Read requests always need approval. Changes to permissions, timestamps and extended
        attributes alone do not trigger a prompt.
      </p>
      <p v-if="!trap" class="notice warning">
        Apps can change or delete files in this vault without asking.
      </p>
      <p v-if="error" class="notice error" role="alert">{{ error }}</p>
      <div class="actions">
        <button
          type="button"
          class="btn remove"
          :disabled="busy || vault.mounted"
          @click="removing = true"
        >
          Remove from List
        </button>
        <button type="button" class="btn" :disabled="busy" @click="$emit('close')">Cancel</button>
        <button class="btn primary" :disabled="!valid">Save Settings</button>
      </div>
    </form>
  </VaultDialog>
</template>

<style scoped>
.remove {
  color: var(--color-error);
  margin-right: auto;
}
</style>
