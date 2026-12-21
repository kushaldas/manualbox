<script setup>
import { computed, ref, watch } from 'vue'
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
const cancelRemoval = ref(null)
const removeButton = ref(null)
const error = ref('')
const busy = computed(() => store.isBusy(props.vault))
const validDuration = computed(
  () => Number.isInteger(ttl.value) && ttl.value >= 1 && ttl.value <= 86400
)
const valid = computed(
  () => !busy.value && name.value.trim() && mountPath.value.trim() && validDuration.value
)

watch(
  removing,
  (confirming) => {
    const target = confirming ? cancelRemoval : removeButton
    target.value?.focus()
  },
  { flush: 'post' }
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
      <p id="removal-details">
        Remove <strong>{{ vault.name }}</strong> from ManualBox? All vault files will stay at
        <span class="mono">{{ vault.vaultPath }}</span>.
      </p>
      <p v-if="error" class="notice error" role="alert">{{ error }}</p>
      <div class="actions">
        <button
          ref="cancelRemoval"
          type="button"
          class="btn"
          aria-describedby="removal-details"
          :disabled="busy"
          @click="removing = false"
        >
          Cancel
        </button>
        <button
          type="button"
          class="btn danger"
          aria-describedby="removal-details"
          :disabled="busy || vault.mounted"
          @click="remove"
        >
          Remove from List
        </button>
      </div>
    </div>

    <form v-else class="stack" @submit.prevent="save">
      <div>
        <label for="vault-name" class="field-label">Vault name</label>
        <input id="vault-name" v-model="name" class="control" required autofocus :disabled="busy" />
      </div>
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
      <div>
        <label for="approval-duration" class="field-label">
          Default approval duration in seconds (1–86400)
        </label>
        <input
          id="approval-duration"
          v-model.number="ttl"
          :aria-invalid="!validDuration"
          class="control"
          type="number"
          min="1"
          max="86400"
          step="1"
          required
          :disabled="busy"
        />
      </div>
      <label class="check" for="mutation-approval">
        <input
          id="mutation-approval"
          v-model="trap"
          type="checkbox"
          :disabled="busy"
          :aria-describedby="trap ? 'approval-hint' : 'approval-hint approval-warning'"
        />
        Ask before creating, writing, renaming or deleting files and folders
      </label>
      <p id="approval-hint" class="hint">
        Read requests always need approval. Changes to permissions, timestamps and extended
        attributes alone do not trigger a prompt.
      </p>
      <p v-if="!trap" class="notice warning" role="alert">
        <span id="approval-warning">
          Apps can change or delete files in this vault without asking.
        </span>
      </p>
      <p v-if="error" class="notice error" role="alert">{{ error }}</p>
      <div class="actions">
        <button
          ref="removeButton"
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
