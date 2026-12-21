<script setup>
defineProps({
  text: {
    type: String,
    required: true
  },
  type: {
    type: String,
    default: 'button'
  },
  variant: {
    type: String,
    default: 'primary',
    validator: (value) => ['primary', 'orange', 'danger', 'success', 'secondary'].includes(value)
  },
  disabled: {
    type: Boolean,
    default: false
  },
  compact: {
    type: Boolean,
    default: false
  }
})

defineEmits(['click'])
</script>

<template>
  <button
    :type="type"
    class="t-button"
    :class="[
      `t-button--${variant}`,
      { 't-button--disabled': disabled, 't-button--compact': compact }
    ]"
    :disabled="disabled"
    @click="$emit('click', $event)"
  >
    <slot name="icon"></slot>
    <span>{{ text }}</span>
  </button>
</template>

<style scoped>
.t-button {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  min-width: 120px;
  height: 42px;
  padding: 0 18px;
  border: none;
  border-radius: var(--button-radius);
  font-size: 15px;
  font-weight: 600;
  color: #ffffff;
  cursor: pointer;
  transition: background-color 0.15s ease, opacity 0.15s ease;
}

.t-button--compact {
  min-width: auto;
  height: 36px;
  padding: 0 12px;
  font-size: 14px;
}

.t-button--primary {
  background-color: var(--color-primary);
}
.t-button--primary:hover:not(:disabled) {
  background-color: var(--color-primary-hover);
}
.t-button--primary:active:not(:disabled) {
  background-color: var(--color-primary-active);
}

.t-button--orange {
  background-color: var(--color-orange);
}
.t-button--orange:hover:not(:disabled) {
  background-color: var(--color-orange-hover);
}
.t-button--orange:active:not(:disabled) {
  background-color: var(--color-orange-active);
}

.t-button--danger {
  background-color: var(--color-error);
}
.t-button--danger:hover:not(:disabled) {
  background-color: var(--color-error-hover);
}

.t-button--success {
  background-color: var(--color-success);
}
.t-button--success:hover:not(:disabled) {
  background-color: var(--color-success-hover);
}

.t-button--secondary {
  background-color: #eef2f6;
  color: var(--color-text);
  border: 1px solid var(--color-border);
}
.t-button--secondary:hover:not(:disabled) {
  background-color: #e2e8f0;
}

.t-button--disabled {
  opacity: 0.55;
  cursor: not-allowed;
}

.t-button:focus-visible {
  outline: 3px solid var(--color-primary);
  outline-offset: 2px;
}
</style>
