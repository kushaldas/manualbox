<script setup>
import { onBeforeUnmount, onMounted, ref } from 'vue'

defineProps({ title: { type: String, required: true }, busy: Boolean })
defineEmits(['close'])
const dialog = ref(null)
// Native modal focus handling also keeps the sidebar inert during confirmation.
onMounted(() => dialog.value.showModal())
onBeforeUnmount(() => dialog.value.close())
</script>

<template>
  <dialog
    ref="dialog"
    class="vault-dialog"
    aria-labelledby="dialog-title"
    aria-modal="true"
    :aria-busy="busy"
    @cancel.prevent="!busy && $emit('close')"
  >
    <header>
      <h2 id="dialog-title">{{ title }}</h2>
      <button
        type="button"
        class="close"
        aria-label="Close dialog"
        :disabled="busy"
        @click="$emit('close')"
      >
        ×
      </button>
    </header>
    <slot />
  </dialog>
</template>

<style scoped>
.vault-dialog {
  width: min(520px, 94vw);
  max-height: 94vh;
  margin: auto;
  padding: 22px 24px;
  border: none;
  border-radius: 12px;
  color: inherit;
  box-shadow: 0 24px 70px #102d4340;
  overflow-wrap: anywhere;
}
.vault-dialog::backdrop {
  background: #10263873;
}
header {
  display: flex;
  justify-content: space-between;
  align-items: start;
  gap: 12px;
  margin-bottom: 16px;
}
.close {
  background: transparent;
  border: none;
  color: var(--color-text-light);
  font-size: 24px;
  padding: 0 4px;
  line-height: 1;
  cursor: pointer;
}
</style>
