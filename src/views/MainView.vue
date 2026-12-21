<script setup>
import { onMounted, onUnmounted, ref } from 'vue'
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
    <main>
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
          <h1>No vaults</h1>
          <p>Use Add Vault to open an existing vault or create a new one.</p>
        </section>
        <ActivityLog />
        <AddVaultModal v-if="adding" @close="adding = false" />
      </template>
      <p v-else-if="!store.error">Loading vaults…</p>
    </main>
  </div>
</template>
