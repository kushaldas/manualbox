<script setup>
import { computed } from 'vue'
import { useAppStore } from '../stores/appStore'
import logo from '../assets/icons/manualbox.svg'

defineEmits(['add', 'save-all', 'unmount-all'])
const store = useAppStore()
const mounted = computed(() => store.vaults.filter((v) => v.mounted).length)
const canRunAll = computed(() => mounted.value > 0 && !store.vaults.some(store.isBusy))
</script>

<template>
  <aside class="sidebar" aria-label="Vault management">
    <div class="brand"><img :src="logo" width="38" height="38" alt="" /> ManualBox</div>
    <button class="add" @click="$emit('add')"><span aria-hidden="true">+</span> Add Vault</button>
    <div class="nav-title">
      Vaults <span>{{ store.vaults.length }}</span>
    </div>
    <nav aria-label="Vaults">
      <button
        v-for="vault in store.vaults"
        :key="vault.id"
        class="vault"
        :aria-current="store.selectedVaultId === vault.id ? 'true' : null"
        :title="vault.name + ' · ' + vault.mountPath"
        @click="store.selectedVaultId = vault.id"
      >
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          stroke-width="1.7"
          aria-hidden="true"
          :class="{ mounted: vault.mounted }"
        >
          <rect x="4" y="10" width="16" height="12" rx="3" />
          <path :d="vault.mounted ? 'M7 10V7a5 5 0 0 1 10 0' : 'M7 10V7a5 5 0 0 1 10 0v3'" />
          <path d="M12 14v4" />
        </svg>
        <span class="summary">
          <strong>{{ vault.name }}</strong>
          <span class="mono">{{ vault.mountPath }}</span>
          <span class="status" :class="{ mounted: vault.mounted }">
            {{ store.isBusy(vault) ? 'Working…' : vault.mounted ? 'Mounted' : 'Unmounted' }}
            <span v-if="vault.credentialRecovery" class="badge">Recovery needed</span>
            <span v-else-if="vault.status === 'mbx1'" class="badge">MBX1 upgrade</span>
            <span
              v-else-if="
                vault.error || ['unknown', 'unavailable', 'recoveryRequired'].includes(vault.status)
              "
              class="badge"
              >Check vault</span
            >
          </span>
        </span>
      </button>
    </nav>
    <footer>
      <span role="status">{{ mounted }} of {{ store.vaults.length }} mounted</span>
      <div v-if="mounted" class="line">
        <button :disabled="!canRunAll" @click="$emit('save-all')">Save All</button>
        <button :disabled="!canRunAll" @click="$emit('unmount-all')">Unmount All</button>
      </div>
      <span v-else class="version mono">v{{ store.info.version }}</span>
    </footer>
  </aside>
</template>

<style scoped>
.sidebar {
  display: flex;
  flex-direction: column;
  min-height: 0;
  background: #142b40;
  color: #f7fbff;
  padding: 22px 14px 18px;
}
.brand {
  display: flex;
  align-items: center;
  gap: 9px;
  margin: 0 6px 23px;
  font-size: 21px;
  font-weight: 700;
  letter-spacing: -0.5px;
}
button {
  background: transparent;
  color: inherit;
  border-radius: 7px;
  border: 1px solid #53697c;
  cursor: pointer;
  font-weight: 600;
  font-size: 14px;
}
button:hover:enabled {
  background: #233f57;
}
button:focus-visible {
  outline: 2px solid #79ddc4;
  outline-offset: -2px;
}
.add {
  display: flex;
  gap: 8px;
  align-items: center;
  justify-content: center;
  min-height: 39px;
  background: #1d384f;
}
.add span {
  font-size: 21px;
  font-weight: 400;
  line-height: 1;
}
.nav-title,
footer {
  display: flex;
  justify-content: space-between;
  align-items: center;
  color: #b6c8d8;
}
.nav-title {
  margin: 28px 10px 8px;
  text-transform: uppercase;
  letter-spacing: 1.4px;
  font-size: 11px;
  font-weight: 700;
}
nav {
  flex: 1;
  overflow: auto;
}
.vault {
  display: flex;
  width: 100%;
  gap: 10px;
  margin-bottom: 5px;
  padding: 11px 9px;
  text-align: left;
  border-color: transparent;
  font-weight: 400;
}
.vault[aria-current] {
  background: #25465e;
  border-color: #42637a;
  box-shadow: inset 3px 0 #77ddc2;
}
.vault svg {
  margin-top: 2px;
  width: 18px;
  height: 18px;
  flex-shrink: 0;
  color: #d3e2ef;
}
.summary {
  display: grid;
  min-width: 0;
  gap: 3px;
}
.summary strong,
.summary > .mono {
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}
.summary > .mono {
  font-size: 12px;
  color: #c2d5e5;
}
.status {
  display: flex;
  gap: 5px;
  flex-wrap: wrap;
  font-size: 11px;
  color: #d8e6f4;
}
.vault .mounted {
  color: #88ebca;
}
.badge {
  color: #ffda98;
}
footer {
  padding: 14px 3px 0;
  border-top: 1px solid #40576b;
  flex-wrap: wrap;
  gap: 10px;
  font-size: 12px;
}
footer .line {
  width: 100%;
}
footer button {
  flex-grow: 1;
  padding: 8px 4px;
  font-size: 12px;
}
.version {
  color: #b3c5d5;
}
</style>
