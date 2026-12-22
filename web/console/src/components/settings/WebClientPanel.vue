<template>
  <div class="space-y-5">
    <div>
      <h3 class="text-base font-semibold text-slate-900">{{ t('settings.webClient.title') }}</h3>
      <p class="mt-1 text-sm text-slate-500">{{ t('settings.webClient.intro') }}</p>
    </div>

    <div class="grid gap-4 sm:grid-cols-2">
      <div class="rounded-lg border border-slate-200 bg-slate-50/70 p-4">
        <div class="text-xs font-medium uppercase tracking-wide text-slate-500">
          {{ t('settings.webClient.statusLabel') }}
        </div>
        <div class="mt-2 flex items-center gap-2">
          <span
            class="inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium"
            :class="status?.active_url ? 'bg-emerald-50 text-emerald-700 ring-1 ring-inset ring-emerald-600/20' : 'bg-slate-100 text-slate-600 ring-1 ring-inset ring-slate-500/20'"
          >
            <span class="h-1.5 w-1.5 rounded-full" :class="status?.active_url ? 'bg-emerald-500' : 'bg-slate-400'" />
            {{ status?.external_url ? t('settings.webClient.modeExternal') : status?.hosted ? t('settings.webClient.modeHosted') : t('settings.webClient.modeMissing') }}
          </span>
        </div>
        <dl v-if="status" class="mt-3 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm">
          <dt class="text-slate-500">{{ t('settings.webClient.baseline') }}</dt>
          <dd>{{ status.baseline_version || t('settings.webClient.unknown') }}</dd>
          <template v-if="status.hosted">
            <dt class="text-slate-500">{{ t('settings.webClient.hostedVersion') }}</dt>
            <dd class="break-all">
              {{ status.hosted_build?.version || t('settings.webClient.unknown') }}
              <span v-if="status.hosted_build?.build_id" class="font-mono text-xs text-slate-500">
                ({{ status.hosted_build.build_id }})
              </span>
            </dd>
          </template>
        </dl>
        <p
          v-if="status?.hosted && status.hosted_build && status.baseline_version"
          class="mt-1 text-xs font-medium"
          :class="status.hosted_build.matches_baseline ? 'text-emerald-700' : 'text-amber-700'"
        >
          {{ status.hosted_build.matches_baseline ? t('settings.webClient.match') : t('settings.webClient.mismatch') }}
        </p>
        <div v-if="status?.active_url" class="mt-2 text-xs text-slate-600 break-all">
          <a :href="status.active_url" target="_blank" rel="noopener" class="font-medium text-indigo-600 hover:underline">
            {{ status.active_url }}
          </a>
        </div>
      </div>

      <div class="rounded-lg border border-slate-200 bg-slate-50/70 p-4">
        <div class="text-xs font-medium uppercase tracking-wide text-slate-500">
          {{ t('settings.webClient.keyLabel') }}
        </div>
        <p class="mt-2 text-sm text-slate-700">
          {{ status?.has_public_key ? t('settings.webClient.keyReady') : t('settings.webClient.keyMissing') }}
        </p>
      </div>
    </div>

    <div class="rounded-lg border border-slate-200 p-4 space-y-3">
      <div class="text-sm font-medium text-slate-900">{{ t('settings.webClient.uploadTitle') }}</div>
      <p class="text-xs text-slate-500">{{ t('settings.webClient.uploadHelp') }}</p>
      <div class="flex flex-wrap items-center gap-3">
        <input
          ref="fileInput"
          type="file"
          accept=".tar.gz,.tgz,application/gzip"
          @change="onFileSelected"
          class="block text-sm text-slate-600 file:mr-3 file:rounded-lg file:border-0 file:bg-indigo-50 file:px-3 file:py-2 file:text-sm file:font-medium file:text-indigo-700 hover:file:bg-indigo-100"
        />
        <button
          type="button"
          :disabled="uploading || !selectedFile"
          @click="uploadBundle"
          class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white shadow-2xs hover:bg-indigo-700 disabled:opacity-50"
        >
          {{ uploading ? t('settings.webClient.uploading') : t('settings.webClient.uploadButton') }}
        </button>
        <button
          v-if="status?.hosted"
          type="button"
          :disabled="uploading"
          @click="removeBundle"
          class="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-sm font-medium text-rose-700 hover:bg-rose-100 disabled:opacity-50"
        >
          {{ t('settings.webClient.removeButton') }}
        </button>
      </div>
      <p v-if="notice" class="text-sm text-emerald-700">{{ notice }}</p>
      <p v-if="errorMsg" class="text-sm text-rose-600">{{ errorMsg }}</p>
    </div>
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { t } from '@/i18n'
import { useUserStore } from '@/stores/sctgDeskStore'
import { useProfileStore } from '@/stores/profileStore'
import { basePath } from '@/utilities/api'

interface WebClientStatus {
  baseline_version: string
  hosted_build: {
    version: string
    build_id: string | null
    matches_baseline: boolean
  } | null
  hosted: boolean
  external_url: string | null
  active_url: string | null
  has_public_key: boolean
}

const userStore = useUserStore()
const status = ref<WebClientStatus | null>(null)
const selectedFile = ref<File | null>(null)
const fileInput = ref<HTMLInputElement | null>(null)
const uploading = ref(false)
const notice = ref('')
const errorMsg = ref('')

function apiBase(): string {
  return userStore.api_configuration?.basePath || basePath
}

function authHeaders(): Record<string, string> {
  const token = userStore.api_configuration?.accessToken
  return token ? { Authorization: `Bearer ${token}` } : {}
}

async function loadStatus() {
  errorMsg.value = ''
  try {
    const res = await fetch(`${apiBase()}/api/admin/webclient/status`, { headers: authHeaders(), cache: 'no-store' })
    if (!res.ok) throw new Error(`${res.status}`)
    status.value = await res.json()
  } catch {
    status.value = null
    errorMsg.value = t('settings.loadFailed')
  }
}

function onFileSelected(ev: Event) {
  const input = ev.target as HTMLInputElement
  selectedFile.value = input.files?.[0] ?? null
  notice.value = ''
  errorMsg.value = ''
}

async function uploadBundle() {
  if (!selectedFile.value) return
  uploading.value = true
  notice.value = ''
  errorMsg.value = ''
  try {
    const buf = await selectedFile.value.arrayBuffer()
    const res = await fetch(`${apiBase()}/api/admin/webclient/upload`, {
      method: 'POST',
      headers: {
        ...authHeaders(),
        'Content-Type': 'application/gzip',
      },
      body: buf,
    })
    const body = await res.json().catch(() => ({}))
    if (!res.ok) {
      errorMsg.value = body.error || t('settings.webClient.uploadFailed')
      return
    }
    notice.value = t('settings.webClient.uploadOk', { count: body.files ?? 0 })
    useProfileStore().webClientUrl = body.active_url || null
    selectedFile.value = null
    if (fileInput.value) fileInput.value.value = ''
    await loadStatus()
  } catch {
    errorMsg.value = t('settings.webClient.uploadFailed')
  } finally {
    uploading.value = false
  }
}

async function removeBundle() {
  uploading.value = true
  notice.value = ''
  errorMsg.value = ''
  try {
    const res = await fetch(`${apiBase()}/api/admin/webclient`, {
      method: 'DELETE',
      headers: authHeaders(),
    })
    if (!res.ok) {
      errorMsg.value = t('settings.webClient.removeFailed')
      return
    }
    const body = await res.json().catch(() => ({}))
    useProfileStore().webClientUrl = body.active_url || null
    notice.value = t('settings.webClient.removeOk')
    await loadStatus()
  } catch {
    errorMsg.value = t('settings.webClient.removeFailed')
  } finally {
    uploading.value = false
  }
}

onMounted(loadStatus)
</script>
