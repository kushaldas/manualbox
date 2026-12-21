<script setup>
import { computed, onMounted, ref } from 'vue'
import { useAppStore } from '../stores/appStore'
import manualboxIcon from '../assets/icons/manualbox.png'
import TButton from '../components/TButton.vue'
import MountPathPicker from '../components/MountPathPicker.vue'
import KeyInput from '../components/KeyInput.vue'
import VaultSetupCard from '../components/VaultSetupCard.vue'
import PrereqBanner from '../components/PrereqBanner.vue'
import ActivityLog from '../components/ActivityLog.vue'

const store = useAppStore()

const mountPath = ref('')
const mountMode = ref('directory')
const unlockSecret = ref('')
const setupState = ref({
  authMode: 'passphrase',
  secret: '',
  valid: false,
  validationHint: ''
})

onMounted(async () => {
  await store.init()
  mountMode.value = store.defaultMountMode || 'directory'
  mountPath.value = store.mountPath || store.defaultMountPath || ''
})

const canMountExisting = computed(
  () =>
    store.prereqs.available &&
    store.vaultStatus === 'ready' &&
    unlockSecret.value.trim().length > 0 &&
    !store.busy
)

const canCreateNew = computed(
  () =>
    store.prereqs.available &&
    store.vaultStatus === 'missing' &&
    setupState.value.valid &&
    !store.busy
)

function onSetupChange(next) {
  setupState.value = next
}

async function handleMount() {
  if (!canMountExisting.value) return
  try {
    const mountedAt = await store.mountVault({
      mountPath: mountPath.value,
      mountMode: mountMode.value,
      secret: unlockSecret.value
    })
    mountPath.value = mountedAt
    unlockSecret.value = ''
  } catch {
    // Error displayed in store.errorMessage
  }
}

async function handleCreateAndMount() {
  if (!canCreateNew.value) return
  try {
    const mountedAt = await store.createAndMount({
      mountPath: mountPath.value,
      mountMode: mountMode.value,
      authMode: setupState.value.authMode,
      secret: setupState.value.secret
    })
    mountPath.value = mountedAt
  } catch {
    // Error displayed in store.errorMessage
  }
}

async function handleUnmount() {
  try {
    await store.unmountVault()
  } catch {
    // Error displayed in store.errorMessage
  }
}

async function handleSaveNow() {
  try {
    await store.saveVaultNow()
  } catch {
    // Error displayed in store.errorMessage
  }
}
</script>

<template>
  <div class="main-shell">
    <header class="top-bar">
      <div class="brand">
        <img :src="manualboxIcon" alt="ManualBox" class="brand-icon" />
        <div>
          <h1 class="brand-title">
            ManualBox
            <span v-if="store.version" class="version-badge">v{{ store.version }}</span>
          </h1>
          <div class="vault-path mono" :title="store.storagePath">
            Vault: {{ store.storagePath }}
          </div>
        </div>
      </div>

      <div class="status-pill" :class="store.mounted ? 'pill--mounted' : 'pill--unmounted'">
        <span class="pill-dot"></span>
        <span>{{ store.mounted ? `Mounted at ${store.mountPath}` : 'Unmounted' }}</span>
      </div>
    </header>

    <PrereqBanner :prereqs="store.prereqs" />

    <div v-if="store.vaultStatus === 'legacy'" class="legacy-banner" role="alert">
      <strong>Legacy v0.x vault detected:</strong>
      Your existing <code class="mono">{{ store.storagePath }}</code> uses the old Python
      Fernet/pickle format. Export your files first using
      <code class="mono">python3 scripts/export_legacy_vault.py --output ./exported</code>, move
      the old file aside, then create a new ManualBox vault here.
    </div>

    <section class="control-card">
      <MountPathPicker
        v-model="mountPath"
        v-model:mount-mode="mountMode"
        :platform="store.platform"
        :available-drives="store.availableDrives"
        :default-path="store.defaultMountPath"
        :disabled="store.mounted || store.busy"
        @refresh-drives="store.refreshDrives()"
      />

      <template v-if="!store.mounted">
        <VaultSetupCard
          v-if="store.vaultStatus === 'missing'"
          :generate-key-fn="store.generateNewKey"
          :disabled="store.busy"
          @change="onSetupChange"
        />

        <KeyInput
          v-else-if="store.vaultStatus === 'ready'"
          v-model="unlockSecret"
          :label="
            store.vaultAuthMode === 'key'
              ? 'Vault Key'
              : store.vaultAuthMode === 'passphrase'
                ? 'Vault Passphrase'
                : 'Passphrase or Key'
          "
          :placeholder="
            store.vaultAuthMode === 'key'
              ? 'Paste your 256-bit ManualBox key'
              : 'Enter your vault passphrase'
          "
          :monospace="store.vaultAuthMode === 'key'"
          :disabled="store.busy"
          @enter="handleMount"
        />
      </template>

      <div v-if="store.errorMessage" class="error-box" role="alert">
        {{ store.errorMessage }}
      </div>
      <div
        v-else-if="!store.mounted && store.vaultStatus === 'missing' && setupState.validationHint"
        class="hint-text"
      >
        {{ setupState.validationHint }}
      </div>

      <div class="actions-row">
        <template v-if="!store.mounted">
          <TButton
            v-if="store.vaultStatus === 'missing'"
            :text="store.busy ? 'Creating…' : 'Create & Mount'"
            variant="primary"
            :disabled="!canCreateNew"
            @click="handleCreateAndMount"
          />
          <TButton
            v-else
            :text="store.busy ? 'Unlocking…' : 'Mount'"
            variant="primary"
            :disabled="!canMountExisting"
            @click="handleMount"
          />
        </template>

        <template v-else>
          <TButton
            :text="store.busy ? 'Unmounting…' : 'Unmount'"
            variant="orange"
            :disabled="store.busy"
            @click="handleUnmount"
          />
          <TButton
            text="Save Now"
            variant="secondary"
            :disabled="store.busy"
            @click="handleSaveNow"
          />
          <span class="auto-save-note">
            Writes are auto-saved and encrypted automatically. Closing this window minimizes to
            tray.
          </span>
        </template>
      </div>
    </section>

    <ActivityLog :logs="store.logs" />
  </div>
</template>

<style scoped>
.main-shell {
  display: flex;
  flex-direction: column;
  height: 100vh;
  padding: 18px 22px;
  gap: 14px;
}

.top-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}

.brand {
  display: flex;
  align-items: center;
  gap: 12px;
}

.brand-icon {
  width: 46px;
  height: 46px;
  object-fit: contain;
}

.brand-title {
  font-size: var(--font-size-large);
  font-weight: 700;
  display: flex;
  align-items: center;
  gap: 8px;
}

.version-badge {
  font-size: 12px;
  font-weight: 600;
  color: var(--color-primary);
  background: #e6f0fc;
  padding: 2px 8px;
  border-radius: 999px;
}

.vault-path {
  font-size: 12px;
  color: var(--color-text-light);
}

.status-pill {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 6px 14px;
  border-radius: 999px;
  font-size: 13px;
  font-weight: 600;
  max-width: 360px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.pill--mounted {
  background: var(--color-success-bg);
  color: var(--color-success);
  border: 1px solid #a5d6a7;
}

.pill--unmounted {
  background: #eef2f6;
  color: var(--color-text-light);
  border: 1px solid var(--color-border);
}

.pill-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: currentColor;
  flex-shrink: 0;
}

.legacy-banner {
  padding: 12px 14px;
  background: #fff5f5;
  border: 1px solid #feb2b2;
  border-radius: 8px;
  font-size: 13px;
  color: #822727;
}

.control-card {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 16px;
  background: var(--color-surface);
  border: 1px solid var(--color-border);
  border-radius: var(--card-radius);
}

.error-box {
  padding: 9px 12px;
  border-radius: 6px;
  background: #fff5f5;
  border: 1px solid #feb2b2;
  color: var(--color-error);
  font-size: 13px;
  font-weight: 500;
}

.hint-text {
  font-size: 13px;
  color: var(--color-text-light);
}

.actions-row {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.auto-save-note {
  font-size: 12px;
  color: var(--color-text-light);
  margin-left: 4px;
}
</style>
