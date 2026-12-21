<script setup>
import { onMounted, ref, watch } from 'vue'
import KeyInput from './KeyInput.vue'

const props = defineProps({
  generateKeyFn: {
    type: Function,
    required: true
  },
  disabled: {
    type: Boolean,
    default: false
  }
})

const emit = defineEmits(['change'])

const authMode = ref('passphrase') // 'passphrase' | 'key'
const passphrase = ref('')
const confirmPassphrase = ref('')
const generatedKey = ref('')
const keySavedAck = ref(false)
const copied = ref(false)

async function regenerate() {
  generatedKey.value = await props.generateKeyFn()
  keySavedAck.value = false
  copied.value = false
  emitState()
}

async function copyKey() {
  if (!generatedKey.value) return
  try {
    await navigator.clipboard.writeText(generatedKey.value)
    copied.value = true
    setTimeout(() => {
      copied.value = false
    }, 2000)
  } catch {
    copied.value = false
  }
}

function emitState() {
  if (authMode.value === 'passphrase') {
    const valid =
      passphrase.value.length >= 8 && passphrase.value === confirmPassphrase.value
    const validationHint =
      passphrase.value.length > 0 && passphrase.value.length < 8
        ? 'Passphrase must be at least 8 characters.'
        : confirmPassphrase.value.length > 0 && passphrase.value !== confirmPassphrase.value
          ? 'Passphrases do not match.'
          : ''
    emit('change', {
      authMode: 'passphrase',
      secret: passphrase.value,
      valid,
      validationHint
    })
  } else {
    const valid = Boolean(generatedKey.value) && keySavedAck.value
    emit('change', {
      authMode: 'key',
      secret: generatedKey.value,
      valid,
      validationHint: keySavedAck.value
        ? ''
        : 'Copy and store your generated key, then confirm below.'
    })
  }
}

watch([authMode, passphrase, confirmPassphrase, generatedKey, keySavedAck], async () => {
  if (authMode.value === 'key' && !generatedKey.value) {
    await regenerate()
    return
  }
  emitState()
})

onMounted(() => {
  emitState()
})
</script>

<template>
  <div class="setup-card">
    <div class="setup-header">
      <div>
        <div class="setup-title">First-Time Vault Setup</div>
        <div class="setup-sub">
          No encrypted vault exists yet. Choose how to protect your new ManualBox vault:
        </div>
      </div>
      <div class="auth-tabs">
        <button
          type="button"
          class="tab-btn"
          :class="{ active: authMode === 'passphrase' }"
          :disabled="disabled"
          @click="authMode = 'passphrase'"
        >
          Passphrase
        </button>
        <button
          type="button"
          class="tab-btn"
          :class="{ active: authMode === 'key' }"
          :disabled="disabled"
          @click="authMode = 'key'"
        >
          Generated Key
        </button>
      </div>
    </div>

    <div v-if="authMode === 'passphrase'" class="passphrase-grid">
      <KeyInput
        v-model="passphrase"
        input-id="new-passphrase"
        label="New Passphrase (min. 8 characters)"
        placeholder="Choose a strong passphrase"
        :disabled="disabled"
      />
      <KeyInput
        v-model="confirmPassphrase"
        input-id="confirm-passphrase"
        label="Confirm Passphrase"
        placeholder="Re-enter your passphrase"
        :disabled="disabled"
      />
    </div>

    <div v-else class="key-box">
      <label class="field-label">Generated 256-bit Key</label>
      <div class="key-row">
        <input
          type="text"
          class="key-display mono"
          :value="generatedKey"
          readonly
        />
        <button type="button" class="small-btn" :disabled="disabled" @click="copyKey">
          {{ copied ? 'Copied!' : 'Copy' }}
        </button>
        <button type="button" class="small-btn" :disabled="disabled" @click="regenerate">
          Regenerate
        </button>
      </div>
      <label class="ack-row">
        <input v-model="keySavedAck" type="checkbox" :disabled="disabled" />
        <span>I have saved this key securely (it cannot be recovered if lost).</span>
      </label>
    </div>
  </div>
</template>

<style scoped>
.setup-card {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 14px;
  background: #f0f6ff;
  border: 1px solid #bfd7f8;
  border-radius: 8px;
}

.setup-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}

.setup-title {
  font-weight: 700;
  font-size: 15px;
  color: var(--color-text);
}

.setup-sub {
  font-size: 13px;
  color: var(--color-text-light);
}

.auth-tabs {
  display: inline-flex;
  border: 1px solid var(--color-border);
  border-radius: 6px;
  overflow: hidden;
  flex-shrink: 0;
}

.tab-btn {
  border: none;
  background: #ffffff;
  color: var(--color-text-light);
  padding: 6px 12px;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
}

.tab-btn.active {
  background: var(--color-primary);
  color: #ffffff;
}

.passphrase-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
}

.key-box {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.field-label {
  font-size: 13px;
  font-weight: 600;
}

.key-row {
  display: flex;
  gap: 8px;
}

.key-display {
  flex: 1;
  height: 38px;
  padding: 0 10px;
  border: 1px solid var(--color-border);
  border-radius: 6px;
  background: #ffffff;
  font-size: 13px;
}

.small-btn {
  height: 38px;
  padding: 0 12px;
  border: 1px solid var(--color-border);
  border-radius: 6px;
  background: #ffffff;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
}

.small-btn:hover:not(:disabled) {
  background: #eef2f6;
}

.ack-row {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
  cursor: pointer;
}
</style>
