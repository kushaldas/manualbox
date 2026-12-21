<script setup>
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import KeyInput from './KeyInput.vue'

const props = defineProps({
  generateKeyFn: { type: Function, required: true },
  disabled: Boolean
})
const emit = defineEmits(['change'])

const authMode = ref('passphrase')
const passphrase = ref('')
const confirmPassphrase = ref('')
const generatedKey = ref('')
const keySavedAck = ref(false)
const generating = ref(false)
const copied = ref(false)
const error = ref('')
// Match Rust's chars().count() for passphrases containing non-BMP characters.
const tooShort = computed(() => Array.from(passphrase.value).length < 8)
const mismatch = computed(
  () => Boolean(confirmPassphrase.value) && confirmPassphrase.value !== passphrase.value
)

// A late IPC result must not restore a key after leaving this form.
let generation = 0
const keyField = ref(null)
onBeforeUnmount(() => {
  generation++
  if (keyField.value) keyField.value.value = ''
  passphrase.value = confirmPassphrase.value = generatedKey.value = ''
})

async function regenerate() {
  const request = ++generation
  keySavedAck.value = false
  copied.value = false
  generatedKey.value = ''
  generating.value = true
  error.value = ''
  try {
    const value = await props.generateKeyFn()
    if (request === generation) generatedKey.value = value
  } catch (err) {
    error.value = String(err)
  } finally {
    generating.value = false
  }
}

async function copyKey() {
  try {
    await navigator.clipboard.writeText(generatedKey.value)
    copied.value = true
    error.value = ''
    setTimeout(() => {
      copied.value = false
    }, 2000)
  } catch {
    error.value = 'Select and copy the key manually.'
  }
}

watch(authMode, (mode) => {
  generation++
  passphrase.value = confirmPassphrase.value = generatedKey.value = ''
  keySavedAck.value = false
  error.value = ''
  if (mode === 'key') regenerate()
})

watch(
  [authMode, passphrase, confirmPassphrase, generatedKey, keySavedAck],
  () => {
    const keyMode = authMode.value === 'key'
    const secret = keyMode ? generatedKey.value : passphrase.value
    const valid = keyMode
      ? Boolean(secret) && keySavedAck.value
      : !tooShort.value && secret === confirmPassphrase.value
    emit('change', { authMode: authMode.value, secret, valid })
  },
  { immediate: true }
)
</script>

<template>
  <div class="stack" :aria-busy="generating">
    <div class="segmented" role="group" aria-label="New credential">
      <button
        type="button"
        :aria-pressed="authMode === 'passphrase'"
        :disabled="disabled || generating"
        @click="authMode = 'passphrase'"
      >
        Passphrase
      </button>
      <button
        type="button"
        :aria-pressed="authMode === 'key'"
        :disabled="disabled || generating"
        @click="authMode = 'key'"
      >
        Generated Key
      </button>
    </div>

    <template v-if="authMode === 'passphrase'">
      <div class="passphrase-grid">
        <KeyInput
          v-model="passphrase"
          input-id="new-passphrase"
          label="New passphrase"
          placeholder="At least 8 characters"
          described-by="passphrase-length"
          :invalid="!!passphrase && tooShort"
          :disabled="disabled"
        />
        <KeyInput
          v-model="confirmPassphrase"
          input-id="confirm-passphrase"
          label="Confirm passphrase"
          placeholder="Enter it again"
          :described-by="mismatch ? 'passphrase-mismatch' : undefined"
          :invalid="mismatch"
          :disabled="disabled"
        />
      </div>
      <p id="passphrase-length" :class="passphrase && tooShort ? 'hint' : 'sr-only'">
        Use at least 8 characters.
      </p>
      <p :class="mismatch ? 'hint' : 'sr-only'" role="status">
        <span v-if="mismatch" id="passphrase-mismatch">Passphrases do not match.</span>
      </p>
    </template>

    <template v-else>
      <label class="field-label" for="generated-key">Generated 256-bit key</label>
      <div class="line key-row">
        <input
          ref="keyField"
          id="generated-key"
          autocomplete="off"
          spellcheck="false"
          class="control mono"
          type="text"
          :value="generatedKey"
          aria-describedby="clipboard-warning"
          readonly
          @focus="$event.target.select()"
        />
        <div class="line">
          <button
            type="button"
            class="btn"
            :disabled="disabled || !generatedKey"
            aria-describedby="clipboard-warning"
            @click="copyKey"
          >
            {{ copied ? 'Copied' : 'Copy' }}
          </button>
          <button type="button" class="btn" :disabled="disabled || generating" @click="regenerate">
            Regenerate
          </button>
        </div>
      </div>
      <p id="clipboard-warning" class="hint">
        Copying may leave the key in your clipboard history.
      </p>
      <p class="sr-only" role="status">{{ copied ? 'Key copied.' : '' }}</p>
      <label class="check">
        <input
          v-model="keySavedAck"
          type="checkbox"
          required
          :disabled="disabled || !generatedKey"
        />
        I saved this key securely. It cannot be recovered if lost.
      </label>
    </template>
    <p v-if="error" class="notice error" role="alert">{{ error }}</p>
  </div>
</template>

<style scoped>
.key-row {
  flex-wrap: wrap;
}
.key-row > input {
  flex: 1 0 calc(43ch + 30px);
  font-size: 13px;
}
.passphrase-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}
</style>
