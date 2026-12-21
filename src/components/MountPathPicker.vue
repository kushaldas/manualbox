<script setup>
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

async function browseDirectory() {
  const selected = await open({
    directory: true,
    multiple: false,
    title:
      props.platform === 'windows'
        ? 'Select an empty folder (or parent folder) for mounting'
        : 'Select an empty directory as mount path'
  })
  if (typeof selected === 'string' && selected) {
    emit('update:modelValue', selected)
  }
}

function switchWindowsMode(mode) {
  emit('update:mountMode', mode)
  if (mode === 'driveLetter') {
    const fallback = props.availableDrives[0] || 'M:'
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
      <div v-if="platform === 'windows'" class="mode-toggle">
        <button
          type="button"
          class="mode-btn"
          :class="{ active: mountMode === 'driveLetter' }"
          :disabled="disabled"
          @click="switchWindowsMode('driveLetter')"
        >
          Drive Letter
        </button>
        <button
          type="button"
          class="mode-btn"
          :class="{ active: mountMode === 'directory' }"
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
        :value="modelValue"
        :disabled="disabled"
        @change="$emit('update:modelValue', $event.target.value)"
      >
        <option v-for="drive in availableDrives" :key="drive" :value="drive">
          {{ drive }}
        </option>
      </select>
      <button
        type="button"
        class="browse-btn"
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
        class="text-input mono"
        :value="modelValue"
        :placeholder="
          platform === 'windows'
            ? 'e.g. C:\\Users\\you\\secured (empty or new folder)'
            : defaultPath || '~/secured (leave empty for default)'
        "
        :disabled="disabled"
        @input="$emit('update:modelValue', $event.target.value)"
      />
      <button type="button" class="browse-btn" :disabled="disabled" @click="browseDirectory">
        Browse…
      </button>
    </div>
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

.mode-btn.active {
  background: var(--color-primary);
  color: #ffffff;
}

.row {
  display: flex;
  gap: 8px;
}

.text-input,
.select-input {
  flex: 1;
  height: 40px;
  padding: 0 12px;
  border: 1px solid var(--color-border);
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
