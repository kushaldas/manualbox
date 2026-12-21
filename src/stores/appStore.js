import { computed, ref } from 'vue'
import { defineStore } from 'pinia'
import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'

/**
 * Rust owns the vault registry, session lifetimes and activity history.
 * The UI chooses a registry ID and submits commands against that specific ID.
 * Each form owns its secrets and any foreign-lock confirmation. The shared store
 * tracks pending work so switching vaults keeps other sessions usable.
 */
export const useAppStore = defineStore('app', () => {
  const info = ref(null)
  const vaults = computed(() => info.value?.vaults || [])
  const selectedVaultId = ref(null)
  const selectedVault = computed(() => vaults.value.find((v) => v.id === selectedVaultId.value))
  const logs = ref([])
  const logFilter = ref('all')
  const error = ref('')
  const pending = ref({})
  const formGeneration = ref(0)
  const bulkPending = ref(false)
  const availableDrives = ref([])
  let latestRequest = 0

  // The log array buffers events while the first get_app_info is in flight.
  // A snapshot can overlap those events, and concurrent emitters can
  // deliver an older entry late. Use Rust's insertion order in both cases.
  function mergeLogs(entries) {
    const byId = new Map(logs.value.map((entry) => [entry.id, entry]))
    for (const entry of entries) byId.set(entry.id, entry)
    logs.value = [...byId.values()].sort((a, b) => a.id - b.id).slice(-500)
  }

  async function refresh() {
    // Events, tray commands and form submissions can cause overlapping refreshes.
    const request = ++latestRequest
    try {
      const result = await invoke('get_app_info')
      if (request !== latestRequest) return
      const { logs: history, availableDrives: drives, ...snapshot } = result
      if (!info.value) mergeLogs(history)
      info.value = snapshot
      availableDrives.value = drives
      if (!selectedVault.value) selectedVaultId.value = vaults.value[0]?.id ?? null
      if (!selectedVaultId.value) logFilter.value = 'all'
      error.value = ''
    } catch (err) {
      if (request === latestRequest) error.value = String(err)
    }
  }

  async function init() {
    const unlisten = []
    try {
      unlisten.push(
        await listen('log-entry', ({ payload }) => {
          const last = logs.value.at(-1)
          if (last && payload.id <= last.id) {
            mergeLogs([payload])
            return
          }
          logs.value.push(payload)
          if (logs.value.length > 500) logs.value.shift()
        })
      )
      unlisten.push(
        await listen('mount-state-changed', ({ payload }) => {
          // Local commands always refresh on completion. Tray actions need an
          // explicit refresh even when they concern a different vault.
          if (!pending.value[payload.vaultId] && !bulkPending.value) refresh()
        })
      )
      // Hiding the native window keeps the WebView alive. Remount the
      // workspace to release the forms and any pending takeover response.
      unlisten.push(await listen('clear-secrets', () => formGeneration.value++))
      await refresh()
    } catch (err) {
      error.value = String(err)
    }
    return () => unlisten.forEach((stop) => stop())
  }

  async function refreshDrives() {
    try {
      availableDrives.value = await invoke('list_drive_letters')
    } catch (err) {
      error.value = String(err)
    }
  }

  async function addVault(config) {
    const id = await invoke('add_vault', config)
    await refresh()
    selectedVaultId.value = id
  }

  function isBusy(vault) {
    return bulkPending.value || vault.busy || Boolean(pending.value[vault.id])
  }

  // Keep command arguments out of reactive state. Always re-read the session
  // after attempting a command instead of assuming it succeeded atomically.
  async function run(vaultId, command, fields = {}) {
    const vault = vaults.value.find((v) => v.id === vaultId)
    if (!vault || isBusy(vault)) throw new Error('Vault is unavailable or busy.')
    pending.value[vaultId] = command
    try {
      await invoke(command, { vaultId, ...fields })
    } finally {
      // Creation and migration can succeed even if attaching the mount failed.
      await refresh()
      delete pending.value[vaultId]
    }
  }

  async function runAll(command) {
    if (bulkPending.value) return
    bulkPending.value = true
    try {
      await invoke(command)
    } finally {
      await refresh()
      bulkPending.value = false
    }
  }

  return {
    info,
    vaults,
    formGeneration,
    selectedVaultId,
    selectedVault,
    logs,
    logFilter,
    error,
    availableDrives,
    pending,
    bulkPending,
    isBusy,
    init,
    refresh,
    refreshDrives,
    addVault,
    generateNewKey: () => invoke('generate_new_key'),
    inspectVaultPath: (path) => invoke('inspect_vault_path', { path }),
    updateVault: (id, fields) => run(id, 'update_vault', fields),
    removeVault: (id) => run(id, 'remove_vault'),
    createAndMount: (id, fields) => run(id, 'create_and_mount_vault', fields),
    mountVault: (id, secret, forceTakeover) => run(id, 'mount_vault', { secret, forceTakeover }),
    changeSecret: (id, fields) => run(id, 'change_vault_secret', fields),
    unmountVault: (id) => run(id, 'unmount_vault'),
    saveVaultNow: (id) => run(id, 'save_vault_now'),
    saveAll: () => runAll('save_all_vaults'),
    unmountAll: () => runAll('unmount_all_vaults')
  }
})
