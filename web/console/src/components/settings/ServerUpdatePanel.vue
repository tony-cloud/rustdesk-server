<!--
=========================================================
Administrator panel for signed server self-updates and rollback.
Talks to `/api/admin/server/update` (hbbs + co-located hbbr / rustdesk-utils).
-->
<template>
  <div class="space-y-6">
    <p v-if="loadError" class="break-words rounded-md bg-red-50 p-3 text-sm text-red-700" role="alert">
      {{ loadError }}
    </p>
    <template v-else-if="status">
      <p
        v-if="!status.install_writable"
        class="rounded-md bg-amber-50 p-3 text-sm text-amber-800"
        role="alert"
      >
        {{ t('settings.serverUpdate.notWritable') }}
      </p>

      <div v-if="reconnecting" class="rounded-md bg-indigo-50 p-3 text-sm text-indigo-800" role="status">
        {{ t('settings.serverUpdate.reconnecting') }}
      </div>

      <p
        v-if="notice"
        class="rounded-md p-3 text-sm"
        :class="noticeError ? 'bg-red-50 text-red-700' : 'bg-green-50 text-green-800'"
        role="status"
      >
        {{ notice }}
      </p>

      <!-- Current status summary -->
      <dl class="grid grid-cols-1 gap-x-6 gap-y-3 rounded-lg border border-gray-200 p-4 text-sm sm:grid-cols-2 lg:grid-cols-3">
        <div class="min-w-0">
          <dt class="text-xs font-medium text-gray-500">{{ t('settings.serverUpdate.currentVersion') }}</dt>
          <dd class="mt-0.5 break-all font-mono text-xs text-gray-900">{{ status.current_version }}</dd>
        </div>
        <div class="min-w-0">
          <dt class="text-xs font-medium text-gray-500">{{ t('settings.serverUpdate.availableVersion') }}</dt>
          <dd class="mt-0.5 break-all font-mono text-xs text-gray-900">{{ status.available_version || '—' }}</dd>
        </div>
        <div class="min-w-0">
          <dt class="text-xs font-medium text-gray-500">{{ t('settings.serverUpdate.status') }}</dt>
          <dd class="mt-0.5 font-medium text-gray-900">{{ stateLabel(status.state) }}</dd>
        </div>
        <div class="min-w-0">
          <dt class="text-xs font-medium text-gray-500">{{ t('settings.serverUpdate.serverPlatform') }}</dt>
          <dd class="mt-0.5 font-mono text-xs text-gray-900">{{ serverPlatform(status) }}</dd>
        </div>
        <div class="min-w-0">
          <dt class="text-xs font-medium text-gray-500">{{ t('settings.serverUpdate.updateTarget') }}</dt>
          <dd class="mt-0.5 text-xs text-gray-900">
            {{ status.update_target === null ? t('settings.serverUpdate.unsupported') : status.update_target || t('common.unknown') }}
          </dd>
        </div>
        <div class="min-w-0">
          <dt class="text-xs font-medium text-gray-500">{{ t('settings.serverUpdate.updatePackage') }}</dt>
          <dd class="mt-0.5 break-all font-mono text-xs text-gray-900">{{ status.update_package || '—' }}</dd>
        </div>
        <div class="min-w-0">
          <dt class="text-xs font-medium text-gray-500">{{ t('settings.serverUpdate.managedBinaries') }}</dt>
          <dd class="mt-0.5 break-all font-mono text-xs text-gray-700">{{ status.managed_binaries.join(', ') }}</dd>
        </div>
        <div class="min-w-0">
          <dt class="text-xs font-medium text-gray-500">{{ t('settings.serverUpdate.lastNextCheck') }}</dt>
          <dd class="mt-0.5 text-gray-700">{{ formatDate(status.last_check) }} / {{ formatDate(status.next_check) }}</dd>
        </div>
        <div class="min-w-0">
          <dt class="text-xs font-medium text-gray-500">{{ t('settings.serverUpdate.rollbackVersion') }}</dt>
          <dd class="mt-0.5 break-all font-mono text-xs text-gray-900">{{ status.rollback_version || '—' }}</dd>
        </div>
        <div v-if="status.last_rollback">
          <dt class="text-xs font-medium text-gray-500">{{ t('settings.serverUpdate.lastRollback') }}</dt>
          <dd class="mt-0.5 text-gray-700">{{ status.last_rollback }}: {{ status.rolled_back_version || '' }}</dd>
        </div>
        <div v-if="status.error_code">
          <dt class="text-xs font-medium text-gray-500">{{ t('settings.serverUpdate.errorCode') }}</dt>
          <dd class="mt-0.5 font-mono text-red-700">{{ status.error_code }}</dd>
        </div>
      </dl>

      <!-- Settings form -->
      <div class="rounded-lg border border-gray-200 p-4">
        <h3 class="mb-3 text-sm font-semibold text-gray-800">{{ t('settings.serverUpdate.settingsTitle') }}</h3>
        <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <label class="block text-sm">
            <span class="font-medium text-gray-700">{{ t('settings.serverUpdate.channel') }}</span>
            <select
              v-model="form.channel"
              :disabled="isBusy"
              class="mt-1 block w-full rounded-md border-gray-300 text-sm shadow-sm focus:border-indigo-500 focus:ring-indigo-500"
            >
              <option value="stable">{{ t('settings.serverUpdate.channelStable') }}</option>
              <option value="dev">{{ t('settings.serverUpdate.channelDev') }}</option>
            </select>
          </label>
          <label class="block text-sm">
            <span class="font-medium text-gray-700">{{ t('settings.serverUpdate.interval') }}</span>
            <input
              v-model.number="form.check_interval_seconds"
              type="number"
              min="60"
              max="604800"
              :disabled="isBusy"
              class="mt-1 block w-full rounded-md border-gray-300 text-sm shadow-sm focus:border-indigo-500 focus:ring-indigo-500"
            />
          </label>
          <label class="flex items-center gap-2 text-sm text-gray-700">
            <input
              v-model="form.auto_update"
              type="checkbox"
              :disabled="isBusy"
              class="rounded border-gray-300 text-indigo-600 focus:ring-indigo-500"
            />
            <span>{{ t('settings.serverUpdate.autoUpdate') }}</span>
          </label>
          <label class="flex items-center gap-2 text-sm text-gray-700">
            <input
              v-model="form.use_mirror"
              type="checkbox"
              :disabled="isBusy"
              class="rounded border-gray-300 text-indigo-600 focus:ring-indigo-500"
            />
            <span>{{ t('settings.serverUpdate.useMirror') }}</span>
          </label>
        </div>
        <div class="mt-4 flex flex-wrap gap-3">
          <button
            type="button"
            :disabled="isBusy || saving"
            @click="saveSettings"
            class="rounded-md bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-500 disabled:opacity-40"
          >
            {{ t('settings.serverUpdate.saveSettings') }}
          </button>
          <button
            type="button"
            :disabled="isBusy"
            @click="checkNow"
            class="rounded-md border border-indigo-600 px-4 py-2 text-sm font-medium text-indigo-600 hover:bg-indigo-50 disabled:opacity-40"
          >
            {{ t('settings.serverUpdate.checkNow') }}
          </button>
          <button
            type="button"
            :disabled="isBusy || !status.available_version || !status.install_writable"
            @click="installChecked"
            class="rounded-md bg-emerald-600 px-4 py-2 text-sm font-medium text-white hover:bg-emerald-500 disabled:opacity-40"
          >
            {{ t('settings.serverUpdate.installChecked') }}
          </button>
          <button
            type="button"
            :disabled="isBusy"
            @click="loadStatus"
            class="rounded-md border border-gray-300 px-4 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-40"
          >
            {{ t('settings.reload') }}
          </button>
        </div>
      </div>

      <!-- Signed ZIP upload (dev channel only) -->
      <div class="rounded-lg border border-gray-200 p-4">
        <h3 class="text-sm font-semibold text-gray-800">{{ t('settings.serverUpdate.uploadTitle') }}</h3>
        <p class="mt-1 text-xs text-gray-500">{{ t('settings.serverUpdate.uploadHint') }}</p>
        <div class="mt-3 flex flex-wrap items-center gap-3">
          <input
            ref="fileInput"
            type="file"
            accept=".zip,application/zip"
            :disabled="isBusy || status.channel !== 'dev' || !status.install_writable"
            @change="onFileSelected"
            class="text-sm text-gray-700 file:mr-3 file:rounded-md file:border-0 file:bg-indigo-50 file:px-3 file:py-1.5 file:text-sm file:font-medium file:text-indigo-700 hover:file:bg-indigo-100 disabled:opacity-40"
          />
          <button
            type="button"
            :disabled="isBusy || status.channel !== 'dev' || !selectedFile || !status.install_writable"
            @click="uploadZip"
            class="rounded-md bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-500 disabled:opacity-40"
          >
            {{ t('settings.serverUpdate.uploadAction') }}
          </button>
        </div>
      </div>

      <!-- Manual rollback -->
      <div v-if="status.rollback_version" class="rounded-lg border border-red-200 bg-red-50/40 p-4">
        <h3 class="text-sm font-semibold text-red-800">{{ t('settings.serverUpdate.rollbackTitle') }}</h3>
        <p class="mt-1 text-xs text-red-700">
          {{ t('settings.serverUpdate.rollbackHint', { from: status.current_version, to: status.rollback_version }) }}
        </p>
        <div class="mt-3 flex flex-wrap items-end gap-3">
          <label class="block text-sm">
            <span class="font-medium text-gray-700">{{ t('userSettings.currentPassword') }}</span>
            <input
              v-model="rollbackPassword"
              type="password"
              autocomplete="current-password"
              :disabled="isBusy"
              class="mt-1 block w-64 rounded-md border-gray-300 text-sm shadow-sm focus:border-red-500 focus:ring-red-500"
            />
          </label>
          <button
            type="button"
            :disabled="isBusy"
            @click="triggerRollback"
            class="rounded-md bg-red-600 px-4 py-2 text-sm font-medium text-white hover:bg-red-500 disabled:opacity-40"
          >
            {{ t('settings.serverUpdate.rollbackAction') }}
          </button>
        </div>
      </div>
    </template>
    <p v-else class="text-sm text-gray-500">{{ t('common.loading') }}</p>
  </div>
</template>

<script setup lang="ts">
import axios from 'axios'
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { t } from '@/i18n'
import { useUserStore } from '@/stores/sctgDeskStore'
import { basePath } from '@/utilities/api'
import { apiRequest } from '@/utilities/http'

interface UpdateStatus {
  channel: 'stable' | 'dev'
  use_mirror: boolean
  auto_update: boolean
  check_interval_seconds: number
  current_version: string
  server_os?: string
  server_arch?: string
  update_target?: string | null
  update_package?: string | null
  available_version?: string
  state: string
  last_check?: string
  next_check?: string
  error_code?: string
  rollback_version?: string
  last_rollback?: string
  rolled_back_version?: string
  managed_binaries: string[]
  install_writable: boolean
  supervised: boolean
}

const API = '/api/admin/server/update'
const BUSY_STATES = new Set(['checking', 'installing', 'restarting'])

const status = ref<UpdateStatus | null>(null)
const loadError = ref('')
const notice = ref('')
const noticeError = ref(false)
const saving = ref(false)
const reconnecting = ref(false)
const selectedFile = ref<File | null>(null)
const fileInput = ref<HTMLInputElement | null>(null)
const rollbackPassword = ref('')
let pollTimer: ReturnType<typeof setTimeout> | null = null
let unmounted = false

const form = reactive({
  channel: 'stable' as 'stable' | 'dev',
  use_mirror: false,
  auto_update: false,
  check_interval_seconds: 86400,
})

const isBusy = computed(() => {
  if (reconnecting.value) return true
  return status.value ? BUSY_STATES.has(status.value.state) : false
})

function serverPlatform(data: UpdateStatus): string {
  return [data.server_os, data.server_arch].filter(Boolean).join(' / ') || t('common.unknown')
}

function stateLabel(state: string): string {
  const key = `settings.serverUpdate.states.${state}`
  const translated = t(key)
  return translated === key ? state : translated
}

function formatDate(iso?: string): string {
  if (!iso) return '—'
  const date = new Date(iso)
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString()
}

function syncForm(data: UpdateStatus): void {
  form.channel = data.channel === 'dev' ? 'dev' : 'stable'
  form.use_mirror = data.use_mirror
  form.auto_update = data.auto_update
  form.check_interval_seconds = data.check_interval_seconds
}

function stopPoll(): void {
  if (pollTimer !== null) {
    clearTimeout(pollTimer)
    pollTimer = null
  }
}

function schedulePoll(): void {
  if (unmounted) return
  stopPoll()
  pollTimer = setTimeout(async () => {
    pollTimer = null
    try {
      const resp = await apiRequest<UpdateStatus>('get', API, { accept: [401, 403, 503] })
      if (unmounted) return
      if (resp.status === 200) {
        status.value = resp.data
        reconnecting.value = false
        if (BUSY_STATES.has(resp.data.state)) {
          schedulePoll()
        }
      } else if (resp.status === 401 || resp.status === 403) {
        stopPoll()
        reconnecting.value = false
        loadError.value = t('settings.loadFailed')
      } else {
        reconnecting.value = true
        schedulePoll()
      }
    } catch {
      if (unmounted) return
      reconnecting.value = true
      schedulePoll()
    }
  }, 2000)
}

async function loadStatus(): Promise<void> {
  loadError.value = ''
  try {
    const resp = await apiRequest<UpdateStatus>('get', API, { accept: [401, 403, 503] })
    if (resp.status === 503) {
      loadError.value = resp.data?.update_target === null
        ? t('settings.serverUpdate.unsupported')
        : t('settings.serverUpdate.unavailable')
      if (resp.data?.server_arch) {
        const platform = [serverPlatform(resp.data), resp.data.update_target, resp.data.update_package]
        loadError.value += ` (${platform.filter(Boolean).join(' · ')})`
      }
      return
    }
    if (resp.status !== 200) {
      loadError.value = t('settings.loadFailed')
      return
    }
    status.value = resp.data
    syncForm(resp.data)
    if (BUSY_STATES.has(resp.data.state)) {
      schedulePoll()
    }
  } catch {
    loadError.value = t('settings.loadFailed')
  }
}

function extractErrorCode(data: any): string {
  return typeof data?.code === 'string' ? data.code : 'request_failed'
}

async function saveSettings(): Promise<void> {
  saving.value = true
  notice.value = ''
  noticeError.value = false
  try {
    const resp = await apiRequest<UpdateStatus>('put', API, {
      data: {
        channel: form.channel,
        use_mirror: form.use_mirror,
        auto_update: form.auto_update,
        check_interval_seconds: Number(form.check_interval_seconds),
      },
      accept: [400, 409, 500, 503],
    })
    if (resp.status === 200) {
      status.value = resp.data
      syncForm(resp.data)
      notice.value = t('settings.serverUpdate.settingsSaved')
    } else {
      noticeError.value = true
      notice.value = t('settings.serverUpdate.actionFailed', { code: extractErrorCode(resp.data) })
    }
  } catch {
    noticeError.value = true
    notice.value = t('settings.saveFailed')
  } finally {
    saving.value = false
  }
}

async function checkNow(): Promise<void> {
  notice.value = ''
  noticeError.value = false
  try {
    const resp = await apiRequest<UpdateStatus>('post', `${API}/check`, { accept: [409, 503] })
    if (resp.status === 202) {
      status.value = resp.data
      notice.value = t('settings.serverUpdate.checkStarted')
      schedulePoll()
    } else {
      noticeError.value = true
      notice.value = t('settings.serverUpdate.actionFailed', { code: extractErrorCode(resp.data) })
    }
  } catch {
    noticeError.value = true
    notice.value = t('settings.serverUpdate.actionFailed', { code: 'request_failed' })
  }
}

async function installChecked(): Promise<void> {
  const version = status.value?.available_version
  if (!version) return
  if (!window.confirm(t('settings.serverUpdate.confirmInstall', { version }))) return
  notice.value = ''
  noticeError.value = false
  try {
    const resp = await apiRequest<UpdateStatus>('post', `${API}/install`, {
      data: { version },
      accept: [400, 409, 503],
    })
    if (resp.status === 202) {
      status.value = resp.data
      notice.value = t('settings.serverUpdate.installStarted', { version })
      schedulePoll()
    } else {
      noticeError.value = true
      notice.value = t('settings.serverUpdate.actionFailed', { code: extractErrorCode(resp.data) })
    }
  } catch {
    noticeError.value = true
    notice.value = t('settings.serverUpdate.actionFailed', { code: 'request_failed' })
  }
}

function onFileSelected(event: Event): void {
  const target = event.target as HTMLInputElement
  selectedFile.value = target.files?.[0] ?? null
}

async function uploadZip(): Promise<void> {
  if (!selectedFile.value) return
  if (!window.confirm(t('settings.serverUpdate.confirmUpload'))) return
  notice.value = ''
  noticeError.value = false
  try {
    const configuration = useUserStore().api_configuration
    const resp = await axios.post<UpdateStatus>(
      `${configuration?.basePath || basePath}${API}/upload`,
      selectedFile.value,
      {
        headers: {
          Authorization: `Bearer ${configuration?.accessToken}`,
          'Content-Type': 'application/zip',
        },
        timeout: 300000,
        validateStatus: (s) => (s >= 200 && s < 300) || [400, 409, 413, 500, 503].includes(s),
      },
    )
    if (resp.status === 202) {
      status.value = resp.data
      selectedFile.value = null
      if (fileInput.value) fileInput.value.value = ''
      notice.value = t('settings.serverUpdate.uploadStarted')
      schedulePoll()
    } else {
      noticeError.value = true
      notice.value = t('settings.serverUpdate.actionFailed', { code: extractErrorCode(resp.data) })
    }
  } catch {
    noticeError.value = true
    notice.value = t('settings.serverUpdate.actionFailed', { code: 'upload_failed' })
  }
}

async function triggerRollback(): Promise<void> {
  const current = status.value?.current_version
  const target = status.value?.rollback_version
  if (!current || !target) return
  if (!window.confirm(t('settings.serverUpdate.confirmRollback', { from: current, to: target }))) return
  notice.value = ''
  noticeError.value = false
  try {
    const resp = await apiRequest<UpdateStatus>('post', `${API}/rollback`, {
      data: {
        current_password: rollbackPassword.value,
        current_version: current,
        rollback_version: target,
      },
      accept: [400, 403, 409, 500, 503],
    })
    rollbackPassword.value = ''
    if (resp.status === 202) {
      status.value = resp.data
      notice.value = t('settings.serverUpdate.rollbackStarted', { version: target })
      schedulePoll()
    } else {
      noticeError.value = true
      notice.value = t('settings.serverUpdate.actionFailed', { code: extractErrorCode(resp.data) })
    }
  } catch {
    noticeError.value = true
    notice.value = t('settings.serverUpdate.actionFailed', { code: 'rollback_failed' })
  }
}

onMounted(loadStatus)
onUnmounted(() => {
  unmounted = true
  stopPoll()
})
</script>
