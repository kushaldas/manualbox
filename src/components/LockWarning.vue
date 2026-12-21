<script setup>
defineProps({ owner: { type: Object, required: true }, disabled: Boolean })
defineEmits(['cancel', 'takeover'])
</script>

<template>
  <div class="notice warning" role="alert">
    <strong>Another computer may be using this vault.</strong>
    <p>
      {{ owner.hostname }} recorded a lock at {{ owner.startedAt }} (PID {{ owner.pid }}). Unmount
      there and let syncing finish first. Opening both copies can cause data loss.
    </p>
    <div class="actions">
      <button type="button" class="btn" :disabled="disabled" @click="$emit('cancel')">
        Cancel
      </button>
      <button type="button" class="btn danger" :disabled="disabled" @click="$emit('takeover')">
        Take Over Lock
      </button>
    </div>
  </div>
</template>
