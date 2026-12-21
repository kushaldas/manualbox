<script setup>
import { computed, onBeforeUnmount, ref } from 'vue'
import { useAppStore } from '../stores/appStore'
import VaultDialog from './VaultDialog.vue'
import KeyInput from './KeyInput.vue'
import LockWarning from './LockWarning.vue'
import VaultSetupCard from './VaultSetupCard.vue'

const props = defineProps({ vault: { type: Object, required: true } })
const emit = defineEmits(['close'])
const store = useAppStore()
const current = ref('')
const next = ref({})
const owner = ref(null)
const error = ref('')
const busy = computed(() => store.isBusy(props.vault))
const valid = computed(() => current.value && next.value.valid && !busy.value)

onBeforeUnmount(() => {
  current.value = ''
  next.value = {}
})

async function submit(forceTakeover) {
  if (!valid.value || forceTakeover !== Boolean(owner.value)) return
  error.value = ''
  try {
    await store.changeSecret(props.vault.id, {
      currentSecret: current.value,
      newAuthMode: next.value.authMode,
      newSecret: next.value.secret,
      forceTakeover
    })
    emit('close')
  } catch (err) {
    if (err?.kind === 'foreignHostLock') owner.value = err
    else {
      owner.value = null
      current.value = ''
      error.value = String(err)
    }
  }
}
</script>

<template>
  <VaultDialog title="Change Passphrase / Key" :busy="busy" @close="$emit('close')">
    <form class="stack" @submit.prevent="submit(false)">
      <p>
        Update <strong>{{ vault.name }}</strong>. Backups and copies of the old index still work with their original
        credentials.
      </p>
      <KeyInput
        v-model="current"
        autofocus
        :disabled="busy || !!owner"
        input-id="current-secret"
        :label="vault.authMode === 'key' ? 'Current key' : 'Current passphrase'"
        :monospace="vault.authMode === 'key'"
      />
      <VaultSetupCard
        :generate-key-fn="store.generateNewKey"
        :disabled="busy || !!owner"
        @change="next = $event"
      />
      <p v-if="error" role="alert" class="notice error">{{ error }}</p>
      <LockWarning
        v-if="owner"
        :owner="owner"
        :disabled="!valid"
        @cancel="$emit('close')"
        @takeover="submit(true)"
      />
      <div v-else class="actions">
        <button type="button" class="btn" :disabled="busy" @click="$emit('close')">Cancel</button>
        <button class="btn primary" :disabled="!valid">Save Change</button>
      </div>
    </form>
  </VaultDialog>
</template>
