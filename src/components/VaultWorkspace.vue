<script setup>
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { useAppStore } from '../stores/appStore'
import KeyInput from './KeyInput.vue'
import VaultSetupCard from './VaultSetupCard.vue'
import VaultSettings from './VaultSettings.vue'
import ChangeSecretModal from './ChangeSecretModal.vue'
import LockWarning from './LockWarning.vue'

const props = defineProps({ vault: { type: Object, required: true } })
const store = useAppStore()
const dialog = ref(null)
const secret = ref('')
const unlockInput = ref(null)
const setup = ref({})
const owner = ref(null)
const error = ref('')
const recoveryResult = ref('')
const busy = computed(() => store.isBusy(props.vault))
const creating = computed(() => ['missing', 'emptyDirectory'].includes(props.vault.status))
const canOpen = computed(() => ['mbx1', 'mbx2', 'recoveryRequired'].includes(props.vault.status))
const valid = computed(
  () =>
    !busy.value &&
    store.info.prereqs.available &&
    (creating.value ? setup.value.valid : canOpen.value && Boolean(secret.value))
)
const hints = {
  mbx1: 'Unlocking upgrades this MBX1 file to MBX2. Keep enough free space for both copies. Activity will show where to find the original encrypted backup.',
  recoveryRequired:
    'An upgrade was interrupted. Unlock with the original passphrase or key to recover this vault.',
  legacy:
    'This v0.x vault needs a manual export. Run scripts/export_legacy_vault.py with this vault as the input, then import the exported files into a new vault.',
  unknown:
    'This path contains an unrecognized file or directory. Check that you selected a ManualBox vault.',
  unavailable:
    'Cannot access this vault. Check the drive, folder permissions and sync status, then refresh.'
}

// Registry refreshes replace the entire object. Only a change to the actual
// session or credential type should discard a form in progress.
function clearSecret() {
  dialog.value = null
  owner.value = null
  secret.value = ''
}

async function cancelTakeover() {
  clearSecret()
  await nextTick()
  unlockInput.value?.focus()
}

function changeCredential() {
  recoveryResult.value = ''
  dialog.value = 'secret'
}

onBeforeUnmount(() => {
  clearSecret()
  setup.value = {}
})

watch(
  [
    () => props.vault.mounted,
    () => props.vault.status,
    () => props.vault.authMode,
    () => props.vault.credentialRecovery
  ],
  () => {
    clearSecret()
    error.value = ''
    recoveryResult.value = ''
    setup.value = {}
  }
)

async function retryCredentialChange() {
  await act(async () => {
    recoveryResult.value = await store.retryCredentialChange(props.vault.id)
  })
}

async function act(action) {
  error.value = ''
  try {
    await action()
  } catch (err) {
    if (err?.kind === 'foreignHostLock') owner.value = err
    else {
      owner.value = null
      secret.value = ''
      error.value = String(err)
    }
  }
}

function mount(forceTakeover) {
  // Only the explicit warning button can retry with a foreign lock. The
  // original form stays disabled until the user cancels or confirms.
  if (!valid.value || forceTakeover !== Boolean(owner.value)) return
  const { id } = props.vault
  if (creating.value) {
    const { authMode, secret } = setup.value
    act(() => store.createAndMount(id, { authMode, secret }))
  } else {
    act(() => store.mountVault(id, secret.value, forceTakeover))
  }
}
</script>

<template>
  <header class="workspace-header">
    <div>
      <h1 id="vault-title" tabindex="-1">{{ vault.name }}</h1>
      <p class="mono">{{ vault.vaultPath }}</p>
    </div>
    <button
      class="btn"
      :disabled="busy || !!owner || !!vault.credentialRecovery"
      @click="dialog = 'settings'"
    >
      Settings
    </button>
  </header>

  <section class="vault-panel stack" aria-labelledby="vault-title" :aria-busy="busy">
    <div class="status-row">
      <div>
        <span class="marker" :class="{ mounted: vault.mounted }"></span>
        <strong aria-live="polite">{{
          busy ? 'Working…' : vault.mounted ? 'Mounted' : creating ? 'Set up vault' : 'Unmounted'
        }}</strong>
        <span v-if="vault.status === 'mbx2'" class="format mono">MBX2</span>
      </div>
      <div class="mount-target">
        {{ vault.mounted ? 'Mounted at' : 'Mount target' }}
        <span class="mono">{{ vault.mountPath }}</span>
      </div>
    </div>
    <p
      v-if="!vault.mounted && !vault.credentialRecovery && hints[vault.status]"
      id="vault-hint"
      class="notice warning"
      aria-live="polite"
    >
      {{ hints[vault.status] }}
    </p>
    <p v-if="(error || vault.error) && !vault.credentialRecovery" class="notice error" role="alert">
      {{ error || vault.error }}
    </p>
    <p v-if="recoveryResult" class="notice" role="status">{{ recoveryResult }}</p>

    <div v-if="vault.credentialRecovery" class="stack">
      <p class="notice warning" role="alert">
        {{ error || vault.credentialRecovery }}
        ManualBox is keeping the vault locked. Keep both credentials, check the storage volume
        and retry recovery.
      </p>
      <button class="btn primary" :disabled="busy" @click="retryCredentialChange">
        Retry Credential Recovery
      </button>
    </div>
    <div v-else-if="vault.mounted" class="actions">
      <button class="btn" :disabled="busy" @click="act(() => store.saveVaultNow(vault.id))">
        Save Now
      </button>
      <button class="btn primary" :disabled="busy" @click="act(() => store.unmountVault(vault.id))">
        Unmount
      </button>
    </div>
    <form
      v-else-if="creating"
      class="stack"
      aria-label="Set up vault"
      @submit.prevent="mount(false)"
    >
      <VaultSetupCard
        :key="vault.status"
        :generate-key-fn="store.generateNewKey"
        :disabled="busy"
        @change="setup = $event"
      />
      <div class="actions">
        <button class="btn primary" :disabled="!valid">Create &amp; Mount</button>
      </div>
    </form>
    <form
      v-else-if="canOpen"
      class="unlock"
      aria-label="Unlock vault"
      @submit.prevent="mount(false)"
    >
      <KeyInput
        ref="unlockInput"
        v-model="secret"
        :described-by="hints[vault.status] ? 'vault-hint' : undefined"
        :monospace="vault.authMode === 'key'"
        :disabled="busy || !!owner"
        :label="
          vault.authMode === 'key'
            ? 'Vault key'
            : vault.authMode === 'passphrase'
              ? 'Vault passphrase'
              : 'Passphrase or key'
        "
        :placeholder="
          vault.authMode === 'key' ? 'Paste your 256-bit key' : 'Enter your passphrase or key'
        "
      />
      <button class="btn primary" :disabled="!valid || !!owner">Unlock &amp; Mount</button>
    </form>
    <button v-else class="btn" :disabled="busy" @click="store.refresh">Refresh Vault</button>
    <LockWarning
      v-if="owner"
      :owner="owner"
      :disabled="!valid"
      @cancel="cancelTakeover"
      @takeover="mount(true)"
    />

    <div class="policy">
      <span
        >Prompt for
        <strong>{{ vault.trapMutations ? 'reads and changes' : 'reads only' }}</strong> ·
        {{ vault.defaultTtlSecs }}s default</span
      >
      <button
        v-if="vault.status === 'mbx2' && !vault.credentialRecovery"
        class="link"
        :disabled="busy || !!owner"
        @click="changeCredential"
      >
        Change Passphrase / Key
      </button>
    </div>
  </section>
  <VaultSettings v-if="dialog === 'settings'" :vault="vault" @close="dialog = null" />
  <ChangeSecretModal v-if="dialog === 'secret'" :vault="vault" @close="clearSecret" />
</template>

<style scoped>
.workspace-header,
.policy,
.status-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
}
.workspace-header {
  overflow-wrap: anywhere;
}
.workspace-header .mono,
.mount-target,
.policy {
  color: var(--color-text-light);
  font-size: 13px;
}
.workspace-header .mono {
  margin-top: 4px;
}
.vault-panel {
  background: white;
  padding: 18px 20px 14px;
  border: 1px solid var(--color-border);
  border-radius: 10px;
}
.status-row,
.policy {
  flex-wrap: wrap;
}
.marker {
  width: 9px;
  height: 9px;
  display: inline-block;
  background: #8998a7;
  border-radius: 50%;
  margin: 0 8px 1px 0;
}
.marker.mounted {
  background: #14835d;
  box-shadow: 0 0 0 4px #e2f5ee;
}
.format {
  margin-left: 9px;
  font-size: 12px;
  color: var(--color-text-light);
}
.mount-target {
  overflow-wrap: anywhere;
}
.mount-target .mono {
  margin-left: 4px;
  color: var(--color-text);
}
.unlock {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  align-items: end;
  gap: 12px;
}
.policy {
  border-top: 1px solid #e6ecf1;
  padding-top: 12px;
}
.link {
  border: none;
  background: transparent;
  cursor: pointer;
  font-size: 13px;
  font-weight: 600;
  color: var(--color-primary);
}
.link:hover {
  text-decoration: underline;
}
</style>
