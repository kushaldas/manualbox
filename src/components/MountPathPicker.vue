<script setup>
import { ref } from 'vue'
import { open } from '@tauri-apps/plugin-dialog'

const props = defineProps({
  modelValue: {
    type: String,
    default: ''
  },
  mountMode: {
    type: String,
    default: 'directory'
  },
  platform: {
    type: String,
    default: 'linux'
  },
  availableDrives: {
    type: Array,
    default: () => []
  },
  defaultPath: {
    type: String,
    default: ''
  },
  disabled: {
    type: Boolean,
    default: false
  }
})

const emit = defineEmits(['update:modelValue', 'update:mountMode', 'refresh-drives'])
const browseError = ref('')

async function browseDirectory() {
  browseError.value = ''
  try {
    const selected = await open({
      directory: true,
      multiple: false,
      title: 'Select an empty folder for mounting'
    })
    if (selected) emit('update:modelValue', selected)
  } catch (err) {
    browseError.value = String(err)
  }
}

function switchWindowsMode(mode) {
  if (mode === props.mountMode) return
  browseError.value = ''
  emit('update:mountMode', mode)
  if (mode === 'driveLetter') {
    const fallback = props.availableDrives[0] || ''
    emit('update:modelValue', fallback)
  } else {
    emit('update:modelValue', '')
  }
}
</script>

<template>
  <div class="mount-picker">
    <div class="label-row">
      <label class="field-label" for="mount-path-input">
        {{ platform === 'windows' ? 'Mount Target' : 'Mount Directory' }}
      </label>
      <div v-if="platform === 'windows'" class="mode-toggle" role="group" aria-label="Mount type">
        <button
          type="button"
          class="mode-btn"
          :aria-pressed="mountMode === 'driveLetter'"
          :disabled="disabled"
          @click="switchWindowsMode('driveLetter')"
        >
          Drive Letter
        </button>
        <button
          type="button"
          class="mode-btn"
          :aria-pressed="mountMode === 'directory'"
          :disabled="disabled"
          @click="switchWindowsMode('directory')"
        >
          Folder
        </button>
      </div>
    </div>

    <div v-if="platform === 'windows' && mountMode === 'driveLetter'" class="row">
      <select
        id="mount-path-input"
        class="select-input mono"
        required
        :value="modelValue"
        :disabled="disabled"
        @change="$emit('update:modelValue', $event.target.value)"
      >
        <option
          v-if="modelValue && !availableDrives.includes(modelValue)"
          :value="modelValue"
          disabled
        >
          {{ modelValue }} {{ disabled ? '' : '(unavailable)' }}
        </option>
        <option v-if="!modelValue" value="" disabled>Choose a free drive</option>
        <option v-for="drive in availableDrives" :key="drive" :value="drive">
          {{ drive }}
        </option>
      </select>
      <button
        type="button"
        class="browse-btn"
        aria-label="Refresh available drives"
        :disabled="disabled"
        @click="$emit('refresh-drives')"
      >
        Refresh
      </button>
    </div>

    <div v-else class="row">
      <input
        id="mount-path-input"
        type="text"
        required
        class="text-input mono"
        :value="modelValue"
        :placeholder="
          platform === 'windows'
            ? 'e.g. C:\\Users\\you\\secured (empty or new folder)'
            : defaultPath || 'Path to an empty directory'
        "
        :disabled="disabled"
        @input="$emit('update:modelValue', $event.target.value)"
      />
      <button
        type="button"
        class="browse-btn"
        aria-label="Browse… Select mount directory"
        :disabled="disabled"
        @click="browseDirectory"
      >
        Browse…
      </button>
    </div>
    <p v-if="browseError" class="notice error" role="alert">{{ browseError }}</p>
  </div>
</template>

<style scoped>
.mount-picker {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.label-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.field-label {
  font-size: var(--font-size-small);
  font-weight: 600;
  color: var(--color-text);
}

.mode-toggle {
  display: inline-flex;
  border: 1px solid var(--color-border);
  border-radius: 6px;
  overflow: hidden;
}

.mode-btn {
  border: none;
  background: #ffffff;
  color: var(--color-text-light);
  padding: 3px 10px;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}

.mode-btn[aria-pressed='true'] {
  background: var(--color-primary);
  color: #ffffff;
}

.mode-btn:focus-visible {
  outline-offset: -3px;
}
.mode-btn[aria-pressed='true']:focus-visible {
  outline-color: white;
}

.row {
  display: flex;
  gap: 8px;
}

.text-input,
.select-input {
  flex: 1;
  min-width: 0;
  height: 40px;
  padding: 0 12px;
  border: 1px solid var(--color-input-border);
  border-radius: var(--input-radius);
  background: #ffffff;
  color: var(--color-text);
}

.text-input:disabled,
.select-input:disabled {
  background: #f1f5f9;
  color: var(--color-text-light);
}

.browse-btn {
  height: 40px;
  padding: 0 14px;
  border: 1px solid var(--color-border);
  border-radius: var(--input-radius);
  background: #eef2f6;
  color: var(--color-text);
  font-weight: 600;
  font-size: 14px;
  cursor: pointer;
  white-space: nowrap;
}

.browse-btn:hover:not(:disabled) {
  background: #e2e8f0;
}

.browse-btn:disabled {
  opacity: 0.55;
  cursor: not-allowed;
}
</style>
