import { defineStore } from 'pinia'
import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'

let listenersBound = false

export const useAppStore = defineStore('app', {
  state: () => ({
    version: '',
    platform: '',
    defaultMountMode: 'directory',
    defaultMountPath: '',
    storagePath: '',
    vaultStatus: 'missing', // 'missing' | 'ready' | 'legacy' | 'unknown'
    vaultAuthMode: null, // 'passphrase' | 'key' | null
    prereqs: {
      available: true,
      backendName: '',
      message: '',
      installUrl: null
    },
    availableDrives: [],
    mounted: false,
    mountPath: '',
    logs: [],
    busy: false,
    errorMessage: ''
  }),

  actions: {
    async init() {
      await this.loadAppInfo()
      if (!listenersBound) {
        listenersBound = true
        await listen('log-entry', (event) => {
          this.logs.push(event.payload)
          if (this.logs.length > 500) {
            this.logs.splice(0, this.logs.length - 500)
          }
        })
        await listen('mount-state-changed', async (event) => {
          this.mounted = Boolean(event.payload.mounted)
          if (event.payload.mountPath) {
            this.mountPath = event.payload.mountPath
          }
          await this.loadAppInfo()
        })
      }
    },

    async loadAppInfo() {
      const info = await invoke('get_app_info')
      this.version = info.version
      this.platform = info.platform
      this.defaultMountMode = info.defaultMountMode
      this.defaultMountPath = info.defaultMountPath
      this.storagePath = info.storagePath
      this.vaultStatus = info.vaultStatus
      this.vaultAuthMode = info.vaultAuthMode
      this.prereqs = info.prereqs
      this.availableDrives = info.availableDrives || []
      this.mounted = info.mounted
      this.mountPath = info.mountPath || this.mountPath || info.defaultMountPath
      this.logs = info.logs || []
    },

    async refreshDrives() {
      this.availableDrives = await invoke('list_drive_letters')
    },

    async generateNewKey() {
      return await invoke('generate_new_key')
    },

    async createAndMount({ mountPath, mountMode, authMode, secret }) {
      this.busy = true
      this.errorMessage = ''
      try {
        const mountedAt = await invoke('create_and_mount_vault', {
          mountPath,
          mountMode,
          authMode,
          secret
        })
        this.mounted = true
        this.mountPath = mountedAt
        this.vaultStatus = 'ready'
        this.vaultAuthMode = authMode
        return mountedAt
      } catch (err) {
        this.errorMessage = String(err)
        throw err
      } finally {
        this.busy = false
      }
    },

    async mountVault({ mountPath, mountMode, secret }) {
      this.busy = true
      this.errorMessage = ''
      try {
        const mountedAt = await invoke('mount_vault', {
          mountPath,
          mountMode,
          secret
        })
        this.mounted = true
        this.mountPath = mountedAt
        return mountedAt
      } catch (err) {
        this.errorMessage = String(err)
        throw err
      } finally {
        this.busy = false
      }
    },

    async unmountVault() {
      this.busy = true
      this.errorMessage = ''
      try {
        await invoke('unmount_vault')
        this.mounted = false
        await this.loadAppInfo()
      } catch (err) {
        this.errorMessage = String(err)
        throw err
      } finally {
        this.busy = false
      }
    },

    async saveVaultNow() {
      this.busy = true
      this.errorMessage = ''
      try {
        await invoke('save_vault_now')
      } catch (err) {
        this.errorMessage = String(err)
        throw err
      } finally {
        this.busy = false
      }
    }
  }
})
