<template>
  <div class="space-y-5 max-w-2xl">
    <div>
      <h3 class="text-base font-semibold text-slate-900">{{ t('settings.ipgeo.title') }}</h3>
      <p class="mt-1 text-sm text-slate-500">{{ t('settings.ipgeo.intro') }}</p>
    </div>

    <div v-if="loading" class="text-sm text-slate-500">{{ t('common.loading') }}</div>
    <div v-else class="space-y-4 rounded-xl border border-slate-200 bg-slate-50/60 p-4">
      <div class="flex items-start justify-between gap-4">
        <div>
          <label for="iplocate-enabled" class="text-sm font-medium text-slate-800">
            {{ t('settings.ipgeo.enabledLabel') }}
          </label>
          <p class="mt-0.5 text-xs text-slate-500">
            {{ t('settings.ipgeo.enabledHelp', { hours: status.cache_ttl_hours }) }}
          </p>
        </div>
        <input
          id="iplocate-enabled"
          v-model="enabled"
          type="checkbox"
          class="mt-1 h-4 w-4 rounded border-slate-300 text-indigo-600 focus:ring-indigo-500"
        />
      </div>

      <div class="border-t border-slate-200 pt-4 space-y-2">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <label for="iplocate-api-key" class="block text-sm font-medium text-slate-700">
            {{ t('settings.ipgeo.apiKeyLabel') }}
          </label>
          <span
            :class="status.has_api_key
              ? 'bg-emerald-50 text-emerald-700 ring-emerald-600/20'
              : 'bg-slate-100 text-slate-600 ring-slate-500/20'"
            class="inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset"
          >
            {{ apiKeyStatusText }}
          </span>
        </div>
        <input
          id="iplocate-api-key"
          v-model="apiKeyInput"
          type="password"
          autocomplete="off"
          :placeholder="status.has_api_key ? t('settings.ipgeo.apiKeyPlaceholderReplace') : t('settings.ipgeo.apiKeyPlaceholder')"
          class="block w-full rounded-lg border-slate-300 text-sm shadow-2xs focus:border-indigo-500 focus:ring-indigo-500"
        />
        <p class="text-xs text-slate-500">{{ t('settings.ipgeo.apiKeyHelp') }}</p>
      </div>

      <div class="border-t border-slate-200 pt-4 flex flex-wrap items-center justify-between gap-3">
        <div class="text-xs text-slate-600">
          {{ t('settings.ipgeo.cacheStats', { count: status.cached_entries, hours: status.cache_ttl_hours }) }}
        </div>
        <div class="flex flex-wrap items-center gap-2">
          <button
            v-if="status.api_key_source === 'database'"
            type="button"
            :disabled="saving"
            @click="clearApiKey"
            class="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            {{ t('settings.ipgeo.clearKey') }}
          </button>
          <button
            type="button"
            :disabled="saving || status.cached_entries === 0"
            @click="clearCache"
            class="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            {{ t('settings.ipgeo.clearCache') }}
          </button>
          <button
            type="button"
            :disabled="saving"
            @click="save"
            class="rounded-lg bg-indigo-600 px-4 py-1.5 text-sm font-medium text-white shadow-2xs hover:bg-indigo-700 disabled:opacity-50"
          >
            {{ saving ? t('settings.session.saving') : t('common.save') }}
          </button>
        </div>
      </div>

      <p v-if="notice" role="status" class="text-sm text-emerald-700">{{ notice }}</p>
      <p v-if="errorMsg" role="alert" class="text-sm text-rose-600">{{ errorMsg }}</p>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { t } from '@/i18n'
import { apiRequest } from '@/utilities/http'
import { clearClientIpGeoCache } from '@/utilities/ip'

interface IpLocateSettingsStatus {
  enabled: boolean
  has_api_key: boolean
  api_key_source: string
  cache_ttl_hours: number
  cached_entries: number
}

const loading = ref(true)
const saving = ref(false)
const enabled = ref(true)
const apiKeyInput = ref('')
const status = ref<IpLocateSettingsStatus>({
  enabled: true,
  has_api_key: false,
  api_key_source: 'none',
  cache_ttl_hours: 24,
  cached_entries: 0,
})
const notice = ref('')
const errorMsg = ref('')

const apiKeyStatusText = computed(() => {
  if (status.value.api_key_source === 'database') return t('settings.ipgeo.keySourceDatabase')
  if (status.value.api_key_source === 'env') return t('settings.ipgeo.keySourceEnv')
  return t('settings.ipgeo.keySourceNone')
})

async function load() {
  loading.value = true
  errorMsg.value = ''
  try {
    const res = await apiRequest<IpLocateSettingsStatus>('get', '/api/settings/iplocate')
    status.value = res.data
    enabled.value = res.data.enabled
  } catch {
    errorMsg.value = t('settings.loadFailed')
  } finally {
    loading.value = false
  }
}

async function save() {
  notice.value = ''
  errorMsg.value = ''
  saving.value = true
  try {
    const payload: Record<string, unknown> = { enabled: enabled.value }
    if (apiKeyInput.value.trim()) {
      payload.api_key = apiKeyInput.value.trim()
    }
    const res = await apiRequest<IpLocateSettingsStatus>('put', '/api/settings/iplocate', {
      data: payload,
    })
    status.value = res.data
    enabled.value = res.data.enabled
    apiKeyInput.value = ''
    notice.value = t('settings.ipgeo.savedOk')
  } catch (err: any) {
    errorMsg.value = err?.response?.data?.error || t('settings.saveFailed')
  } finally {
    saving.value = false
  }
}

async function clearApiKey() {
  notice.value = ''
  errorMsg.value = ''
  saving.value = true
  try {
    const res = await apiRequest<IpLocateSettingsStatus>('put', '/api/settings/iplocate', {
      data: { clear_api_key: true },
    })
    status.value = res.data
    apiKeyInput.value = ''
    notice.value = t('settings.ipgeo.keyCleared')
  } catch (err: any) {
    errorMsg.value = err?.response?.data?.error || t('settings.saveFailed')
  } finally {
    saving.value = false
  }
}

async function clearCache() {
  notice.value = ''
  errorMsg.value = ''
  saving.value = true
  try {
    const res = await apiRequest<IpLocateSettingsStatus>('put', '/api/settings/iplocate', {
      data: { clear_cache: true },
    })
    status.value = res.data
    clearClientIpGeoCache()
    notice.value = t('settings.ipgeo.cacheCleared')
  } catch (err: any) {
    errorMsg.value = err?.response?.data?.error || t('settings.saveFailed')
  } finally {
    saving.value = false
  }
}

onMounted(load)
</script>
