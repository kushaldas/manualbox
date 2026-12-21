<script setup>
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import eyeVisible from '../assets/icons/eye_visible.svg'
import eyeHidden from '../assets/icons/eye_hidden.svg'

const props = defineProps({
  modelValue: {
    type: String,
    default: ''
  },
  label: {
    type: String,
    default: 'Passphrase or Key'
  },
  placeholder: {
    type: String,
    default: 'Enter your passphrase or generated key'
  },
  disabled: {
    type: Boolean,
    default: false
  },
  inputId: {
    type: String,
    default: 'secret-input'
  },
  monospace: {
    type: Boolean,
    default: false
  },
  describedBy: String,
  invalid: Boolean,
  autofocus: Boolean
})

defineEmits(['update:modelValue'])

const visible = ref(false)
const input = ref(null)
defineExpose({ focus: () => input.value?.focus() })

function mask() {
  visible.value = false
}

function onFocusOut(event) {
  if (!event.currentTarget.contains(event.relatedTarget)) mask()
}

function toggleVisibility(event) {
  // Some WebViews activate a button without focusing it. Keep the toggle
  // inside the focus boundary so leaving the field always masks it again.
  event.currentTarget.focus()
  visible.value = !visible.value
}

watch(() => props.disabled, mask)
onMounted(() => window.addEventListener('blur', mask))
onBeforeUnmount(() => {
  window.removeEventListener('blur', mask)
  if (input.value) input.value.value = ''
})
</script>

<template>
  <div class="field">
    <label :for="inputId" class="field-label">{{ label }}</label>
    <div class="input-wrapper" @focusout="onFocusOut">
      <input
        ref="input"
        :id="inputId"
        :type="visible ? 'text' : 'password'"
        :value="modelValue"
        :placeholder="placeholder"
        :disabled="disabled"
        :autofocus="autofocus"
        :aria-describedby="describedBy"
        :aria-invalid="invalid || undefined"
        required
        :class="['text-input', { mono: monospace }]"
        autocomplete="off"
        spellcheck="false"
        autocapitalize="off"
        autocorrect="off"
        @input="$emit('update:modelValue', $event.target.value)"
      />
      <button
        type="button"
        class="eye-btn"
        :disabled="disabled"
        :aria-label="`Show value for ${label}`"
        :aria-controls="inputId"
        :aria-pressed="visible"
        :title="visible ? 'Hide' : 'Show'"
        @mousedown.prevent
        @click="toggleVisibility"
      >
        <img :src="visible ? eyeHidden : eyeVisible" alt="" class="eye-icon" />
      </button>
    </div>
  </div>
</template>

<style scoped>
.field {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.field-label {
  font-size: var(--font-size-small);
  font-weight: 600;
  color: var(--color-text);
}

.input-wrapper {
  position: relative;
  display: flex;
  align-items: center;
}

.text-input {
  width: 100%;
  height: 40px;
  padding: 0 42px 0 12px;
  border: 1px solid var(--color-input-border);
  border-radius: var(--input-radius);
  background: #ffffff;
  color: var(--color-text);
}

.text-input:disabled {
  background: #f1f5f9;
  color: var(--color-text-light);
}

.eye-btn {
  position: absolute;
  right: 6px;
  width: 30px;
  height: 30px;
  border: none;
  background: transparent;
  cursor: pointer;
  display: flex;
  align-items: center;
  justify-content: center;
  border-radius: 4px;
}

.eye-btn:hover:not(:disabled) {
  background: #f1f5f9;
}

.eye-icon {
  width: 20px;
  height: 20px;
}
</style>
