<script setup>
import { onMounted, ref } from 'vue'

defineProps({ owner: { type: Object, required: true }, disabled: Boolean })
defineEmits(['cancel', 'takeover'])
const cancel = ref(null)
onMounted(() => cancel.value.focus())
</script>

<template>
  <div class="notice warning">
    <div role="alert">
      <strong>Another computer may be using this vault.</strong>
      <p id="lock-warning">
        {{ owner.hostname }} recorded a lock at {{ owner.startedAt }} (PID {{ owner.pid }}). Unmount
        there and let syncing finish first. Opening both copies can cause data loss.
      </p>
    </div>
    <div class="actions">
      <button
        ref="cancel"
        type="button"
        class="btn"
        :disabled="disabled"
        aria-describedby="lock-warning"
        @click="$emit('cancel')"
      >
        Cancel
      </button>
      <button
        type="button"
        class="btn danger"
        :disabled="disabled"
        aria-describedby="lock-warning"
        @click="$emit('takeover')"
      >
        Take Over Lock
      </button>
    </div>
  </div>
</template>
