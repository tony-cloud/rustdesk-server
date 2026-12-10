<template>
  <div class="space-y-5 max-w-2xl">
    <div>
      <h3 class="text-base font-semibold text-slate-900">{{ t('settings.session.title') }}</h3>
      <p class="mt-1 text-sm text-slate-500">{{ t('settings.session.intro') }}</p>
    </div>

    <div v-if="loading" class="text-sm text-slate-500">{{ t('common.loading') }}</div>
    <div v-else class="space-y-4 rounded-xl border border-slate-200 bg-slate-50/60 p-4">
      <div>
        <div class="text-xs font-medium uppercase tracking-wide text-slate-500">
          {{ t('settings.session.presetsLabel') }}
        </div>
        <div class="mt-2 flex flex-wrap gap-2">
          <button
            v-for="preset in PRESETS"
            :key="preset.hours"
            type="button"
            @click="lifetimeHours = preset.hours"
            :class="lifetimeHours === preset.hours
              ? 'border-indigo-600 bg-indigo-600 text-white'
              : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'"
            class="rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors"
          >
            {{ t(preset.labelKey) }}
          </button>
        </div>
      </div>

      <div class="grid gap-3 sm:grid-cols-2 sm:items-end">
        <div>
          <label for="session-lifetime-hours" class="block text-sm font-medium text-slate-700">
            {{ t('settings.session.hoursLabel') }}
          </label>
          <input
            id="session-lifetime-hours"
            v-model.number="lifetimeHours"
            type="number"
            :min="minHours"
            :max="maxHours"
            step="1"
            class="mt-1 block w-full rounded-lg border-slate-300 text-sm shadow-2xs focus:border-indigo-500 focus:ring-indigo-500"
          />
          <p class="mt-1 text-xs text-slate-500">
            {{ t('settings.session.hoursHelp', { min: minHours, max: maxHours, days: formattedDays }) }}
          </p>
        </div>
        <div class="flex items-center gap-2">
          <button
            type="button"
            :disabled="saving"
            @click="save"
            class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white shadow-2xs hover:bg-indigo-700 disabled:opacity-50"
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

interface SessionSettings {
  lifetime_hours: number
  min_hours: number
  max_hours: number
}

const PRESETS = [
  { hours: 1, labelKey: 'settings.session.preset1h' },
  { hours: 8, labelKey: 'settings.session.preset8h' },
  { hours: 24, labelKey: 'settings.session.preset1d' },
  { hours: 24 * 7, labelKey: 'settings.session.preset7d' },
  { hours: 24 * 30, labelKey: 'settings.session.preset30d' },
  { hours: 24 * 90, labelKey: 'settings.session.preset90d' },
  { hours: 24 * 365, labelKey: 'settings.session.preset365d' },
]

const loading = ref(true)
const saving = ref(false)
const lifetimeHours = ref(24 * 90)
const minHours = ref(1)
const maxHours = ref(24 * 365)
const notice = ref('')
const errorMsg = ref('')

const formattedDays = computed(() => {
  const h = Number(lifetimeHours.value)
  if (!Number.isFinite(h) || h <= 0) return '0'
  return (h / 24).toFixed(h % 24 === 0 ? 0 : 1)
})

async function load() {
  loading.value = true
  errorMsg.value = ''
  try {
    const res = await apiRequest<SessionSettings>('get', '/api/settings/session')
    lifetimeHours.value = res.data.lifetime_hours
    minHours.value = res.data.min_hours
    maxHours.value = res.data.max_hours
  } catch {
    errorMsg.value = t('settings.loadFailed')
  } finally {
    loading.value = false
  }
}

async function save() {
  notice.value = ''
  errorMsg.value = ''
  const hours = Math.round(Number(lifetimeHours.value))
  if (!Number.isFinite(hours) || hours < minHours.value || hours > maxHours.value) {
    errorMsg.value = t('settings.session.rangeError', { min: minHours.value, max: maxHours.value })
    return
  }
  saving.value = true
  try {
    const res = await apiRequest<SessionSettings>('put', '/api/settings/session', {
      data: { lifetime_hours: hours },
    })
    lifetimeHours.value = res.data.lifetime_hours
    notice.value = t('settings.session.savedOk')
  } catch (err: any) {
    errorMsg.value = err?.response?.data?.error || t('settings.saveFailed')
  } finally {
    saving.value = false
  }
}

onMounted(load)
</script>
