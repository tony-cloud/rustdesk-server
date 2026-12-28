<template>
  <div class="max-w-2xl space-y-5">
    <div>
      <h3 class="text-base font-semibold text-slate-900">{{ t('settings.enrollment.title') }}</h3>
      <p class="mt-1 text-sm text-slate-600">{{ t('settings.enrollment.intro') }}</p>
    </div>
    <p v-if="loading" role="status" class="text-sm text-slate-500">{{ t('common.loading') }}</p>
    <form v-else-if="settings" class="space-y-4 rounded-xl border border-slate-200 bg-slate-50/60 p-4" @submit.prevent="save">
      <label class="flex items-center gap-2 text-sm font-medium text-slate-800">
        <input v-model="settings.auto_approve_verified" type="checkbox" :disabled="saving"
          class="rounded border-slate-300 text-indigo-600 focus:ring-indigo-500" @change="notice = ''" />
        {{ t('settings.enrollment.autoApprove') }}
      </label>
      <p class="text-sm text-amber-800">{{ t('settings.enrollment.trust') }}</p>
      <p class="text-sm text-slate-600">{{ t('settings.enrollment.password') }}</p>
      <button type="submit" :disabled="saving"
        class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white shadow-2xs hover:bg-indigo-700 disabled:opacity-50">
        {{ saving ? t('settings.session.saving') : t('common.save') }}
      </button>
    </form>
    <button v-else type="button" class="text-sm font-medium text-indigo-700" @click="load">{{ t('policy.retry') }}</button>
    <p v-if="notice" role="status" class="text-sm text-emerald-700">{{ notice }}</p>
    <p v-if="error" role="alert" class="text-sm text-rose-600">{{ error }}</p>
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { t } from '@/i18n'
import { PolicyRequestError, request, showError, type EnrollmentSettings } from '@/components/policy/policy'

const settings = ref<EnrollmentSettings | null>(null)
const loading = ref(true)
const saving = ref(false)
const notice = ref('')
const error = ref('')

async function load() {
  loading.value = true
  error.value = ''
  try {
    settings.value = await request<EnrollmentSettings>('get', '/enrollment-settings')
  } catch (reason) {
    settings.value = null
    error.value = showError(reason)
  } finally {
    loading.value = false
  }
}

async function save() {
  if (!settings.value || saving.value) return
  saving.value = true
  notice.value = ''
  error.value = ''
  try {
    settings.value = await request<EnrollmentSettings>('put', '/enrollment-settings', {
      auto_approve_verified: settings.value.auto_approve_verified,
      base_revision: settings.value.revision,
    })
    notice.value = t('settings.savedOk')
  } catch (reason) {
    if (reason instanceof PolicyRequestError && reason.conflict) {
      await load()
      if (settings.value) error.value = t('settings.enrollment.conflict')
    } else {
      error.value = showError(reason)
    }
  } finally {
    saving.value = false
  }
}

onMounted(load)
</script>
