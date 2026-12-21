<script setup>
import { onMounted, onUnmounted, ref, watch } from 'vue'
import { useAppStore } from '../stores/appStore'
import ActivityLog from '../components/ActivityLog.vue'
import AddVaultModal from '../components/AddVaultModal.vue'
import PrereqBanner from '../components/PrereqBanner.vue'
import VaultSidebar from '../components/VaultSidebar.vue'
import VaultWorkspace from '../components/VaultWorkspace.vue'
import '../styles/workspace.css'

const store = useAppStore()
const adding = ref(false)
const bulkError = ref('')
const workspace = ref(null)

// Wait for Add Vault to close before focusing the new workspace. Refreshes
// that replace the same vault's snapshot must leave keyboard focus alone.
let displayedVaultId
watch(
  [() => (store.info ? store.selectedVaultId : undefined), adding],
  ([id, modalOpen]) => {
    if (modalOpen || id === displayedVaultId) return
    displayedVaultId = id
    workspace.value.querySelector('h1')?.focus()
  },
  { flush: 'post' }
)

let listeners
onMounted(() => {
  listeners = store.init()
})
onUnmounted(async () => {
  const stop = await listeners
  stop?.()
})

function refresh() {
  bulkError.value = ''
  store.refresh()
}

async function runAll(action) {
  bulkError.value = ''
  try {
    await action()
  } catch (err) {
    bulkError.value = String(err)
  }
}
</script>

<template>
  <div class="main-shell">
    <VaultSidebar
      v-if="store.info"
      @add="adding = true"
      @save-all="runAll(store.saveAll)"
      @unmount-all="runAll(store.unmountAll)"
    />
    <main ref="workspace" aria-label="Vault workspace" :aria-busy="!store.info && !store.error">
      <div v-if="store.error || bulkError" role="alert" class="notice error">
        {{ store.error || bulkError }}
        <button class="btn" @click="refresh">Refresh</button>
      </div>
      <template v-if="store.info">
        <PrereqBanner :prereqs="store.info.prereqs" />
        <!-- Selecting a different registry entry discards all local credentials,
             key acknowledgements and pending takeover confirmations. -->
        <VaultWorkspace
          v-if="store.selectedVault"
          :key="`${store.selectedVault.id}:${store.formGeneration}`"
          :vault="store.selectedVault"
        />
        <section v-else class="stack">
          <h1 tabindex="-1">No vaults</h1>
          <p>Use Add Vault to open an existing vault or create a new one.</p>
        </section>
        <ActivityLog />
        <AddVaultModal v-if="adding" @close="adding = false" />
      </template>
      <p v-else-if="!store.error" role="status">Loading vaults…</p>
    </main>
  </div>
</template>
