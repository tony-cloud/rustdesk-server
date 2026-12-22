<template>
  <div class="mx-auto max-w-4xl space-y-6 text-sm">
    <section class="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs sm:p-6">
      <h2 class="text-base font-semibold">{{ t('branding.personal') }}</h2>
      <p class="mb-4 mt-1 text-slate-600">{{ t('branding.personalHint') }}</p>
      <form @submit.prevent="savePersonal(personal)">
        <AccentField v-model="personal" :label="t('branding.personal')" @update:model-value="personalStatus = ''">
          <button type="submit" class="rounded-lg bg-indigo-600 px-4 py-2 font-medium text-white disabled:opacity-50"
            :disabled="!validColor(personal)">{{ t('common.save') }}</button>
          <button type="button" class="px-2 py-2 font-medium text-indigo-600 hover:underline"
            @click="savePersonal('')">{{ t('branding.inherit') }}</button>
        </AccentField>
        <p v-if="personalStatus" role="status" class="mt-2 text-slate-600">{{ t(personalStatus) }}</p>
      </form>
    </section>

    <section v-if="canManage" class="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs sm:p-6">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <h2 class="text-base font-semibold">{{ t('branding.tenant') }}</h2>
        <select v-if="profile.isSystemAdmin" v-model="target" :disabled="saving" :aria-label="t('tenants.name')"
          class="max-w-full rounded-lg border-slate-300 text-sm">
          <option :value="profile.teamGuid">{{ profile.teamName }}</option>
          <option v-for="team in teams" :key="team.guid" :value="team.guid">{{ team.name }}</option>
        </select>
        <span v-else class="rounded-md bg-slate-100 px-2 py-1 font-medium text-slate-700">{{ profile.teamName }}</span>
      </div>
      <p class="mb-5 mt-2 text-slate-600">{{ t('branding.tenantHint') }}</p>
      <p v-if="teamsFailed" role="alert" class="mb-4 text-red-700">{{ t('tenants.failed') }}</p>
      <p v-if="loading || branding.loading">{{ t('common.loading') }}</p>
      <p v-else-if="!draft" role="alert" class="text-red-700">{{ t('branding.loadFailed') }}</p>
      <form v-else @submit.prevent="saveTenant">
        <fieldset :disabled="saving" class="min-w-0 space-y-5">
          <div class="grid gap-5 sm:grid-cols-2">
            <label class="block font-medium">{{ t('branding.webTitle') }}
              <input v-model="draft.web_title" type="text" :placeholder="DEFAULT_TITLE"
                class="mt-1.5 block w-full rounded-lg border-slate-300 text-sm font-normal" />
            </label>
            <label class="block font-medium">{{ t('branding.clientTitle') }}
              <input v-model="draft.client_title" type="text" :placeholder="DEFAULT_TITLE"
                class="mt-1.5 block w-full rounded-lg border-slate-300 text-sm font-normal" />
            </label>
          </div>
          <p v-if="!titlesValid" role="alert" class="text-red-700">{{ t('branding.titleError') }}</p>
          <div>
            <h3 class="mb-2 font-medium">{{ t('branding.color') }}</h3>
            <AccentField v-model="draft.accent_color" :label="t('branding.color')">
              <button type="button" class="px-2 py-2 font-medium text-indigo-600 hover:underline"
                @click="draft.accent_color = DEFAULT_COLOR">{{ t('branding.resetColor') }}</button>
            </AccentField>
          </div>
          <LogoCropper :key="cropKey" @editing="cropping = $event" @change="draft.logo_png = $event" />
          <div class="overflow-hidden rounded-lg border border-slate-200" :style="palette(draft.accent_color)">
            <div class="flex items-center justify-between gap-3 bg-slate-50 px-4 py-2 text-xs font-medium text-slate-600">
              {{ t('branding.preview') }}
              <span class="rounded-md bg-[var(--brand)] px-3 py-1 text-[color:var(--brand-on)]">{{ t('common.save') }}</span>
            </div>
            <div class="flex flex-wrap items-center gap-5 border-t-4 border-[var(--brand)] p-4">
              <img :src="logoUrl(draft.logo_png === undefined ? savedLogo : draft.logo_png)"
                class="aspect-[4/1] w-44 max-w-full object-contain" :alt="t('branding.logo')" />
              <dl class="grid min-w-0 flex-1 gap-2 sm:grid-cols-2">
                <div class="min-w-0">
                  <dt class="text-xs text-slate-500">{{ t('branding.webTitle') }}</dt>
                  <dd class="break-all font-semibold">{{ draft.web_title.trim() || DEFAULT_TITLE }}</dd>
                </div>
                <div class="min-w-0">
                  <dt class="text-xs text-slate-500">{{ t('branding.clientTitle') }}</dt>
                  <dd class="break-all font-semibold">{{ draft.client_title.trim() || DEFAULT_TITLE }}</dd>
                </div>
              </dl>
            </div>
          </div>
          <div class="flex flex-wrap items-center gap-3">
            <button type="submit" :disabled="cropping || saving || !titlesValid || !validColor(draft.accent_color)"
              class="rounded-lg bg-indigo-600 px-4 py-2 font-medium text-white disabled:opacity-50">
              {{ t('branding.saveTenant') }}
            </button>
            <button type="button" class="py-2 font-medium text-indigo-600 hover:underline"
              @click="reset">{{ t('branding.reset') }}</button>
            <p v-if="status" role="status" :class="status === 'common.saved' ? 'text-emerald-700' : 'text-red-700'">
              {{ t(status) }}
            </p>
          </div>
        </fieldset>
      </form>
    </section>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { t } from '@/i18n'
import { useUserStore } from '@/stores/sctgDeskStore'
import { useProfileStore } from '@/stores/profileStore'
import { useBrandingStore } from '@/stores/brandingStore'
import { apiRequest } from '@/utilities/http'
import {
  type Branding, type BrandUpdate, DEFAULT_COLOR, DEFAULT_TITLE, logoUrl, palette,
  requestBranding, validColor, validTitle,
} from '@/utilities/branding'
import LogoCropper from './LogoCropper.vue'
import AccentField from './AccentField.vue'

const user = useUserStore()
const profile = useProfileStore()
const branding = useBrandingStore()
const personal = ref(branding.accent)
const personalStatus = ref('')
watch(() => branding.accent, value => { personal.value = value })

function savePersonal(color: string) {
  personalStatus.value = branding.setPersonal(color.toUpperCase()) ? 'common.saved' : 'branding.sessionOnly'
  personal.value = branding.accent
}

type Team = { guid: string, name: string }
const canManage = computed(() => profile.loaded && profile.isAdminOrTenantAdmin && !!branding.scope)
const teams = ref<Team[]>([])
const teamsFailed = ref(false)
const target = ref(profile.teamGuid)
const loading = ref(false)
const saving = ref(false)
const cropping = ref(false)
const cropKey = ref(0)
const draft = ref<BrandUpdate>()
const savedLogo = ref<string | null>(null)
const status = ref('')
const titlesValid = computed(() => !!draft.value && validTitle(draft.value.web_title) && validTitle(draft.value.client_title))

onMounted(async () => {
  if (!canManage.value || !profile.isSystemAdmin) return
  try {
    const response = await apiRequest<{ data: Team[] }>('get', '/api/admin/tenants')
    teams.value = response.data.data.filter(team => team.guid !== profile.teamGuid)
  } catch {
    teamsFailed.value = true
  }
})

function populate(brand: Branding) {
  const { web_title, client_title, accent_color, logo_png } = brand
  savedLogo.value = logo_png
  draft.value = { web_title, client_title, accent_color }
}

function reset() {
  status.value = ''
  cropping.value = false
  cropKey.value++
  draft.value = { web_title: DEFAULT_TITLE, client_title: DEFAULT_TITLE, accent_color: DEFAULT_COLOR, logo_png: null }
}

watch([target, canManage, () => branding.loading], async ([team, allowed, pending], _, onCleanup) => {
  let current = true
  onCleanup(() => { current = false })
  draft.value = undefined
  status.value = ''
  cropping.value = loading.value = false
  if (!allowed || pending || !team) return
  if (team === profile.teamGuid) {
    if (branding.brand) populate(branding.brand)
    return
  }
  if (!profile.isSystemAdmin) return
  loading.value = true
  try {
    const result = await requestBranding(team)
    if (current) populate(result)
  } catch {
    // Keep the editor unavailable until the selected tenant has loaded.
  } finally {
    if (current) loading.value = false
  }
}, { immediate: true })

watch(draft, () => { status.value = '' }, { deep: true, flush: 'sync' })

async function saveTenant() {
  const data = draft.value
  const team = target.value
  const token = user.api_configuration?.accessToken
  const scope = branding.scope
  const own = team === profile.teamGuid
  if (!canManage.value || (!own && !profile.isSystemAdmin) || !team || !data || cropping.value ||
      saving.value || !titlesValid.value || !validColor(data.accent_color)) return
  saving.value = true
  status.value = ''
  try {
    const result = await requestBranding(own ? null : team, {
      ...data, web_title: data.web_title.trim(), client_title: data.client_title.trim(),
    })
    if (scope !== branding.scope || token !== user.api_configuration?.accessToken || team !== target.value) return
    if (result.tenant_guid !== team) throw new Error('Tenant changed')
    if (own) branding.brand = result
    populate(result)
    status.value = 'common.saved'
  } catch {
    status.value = 'branding.saveFailed'
  } finally {
    saving.value = false
  }
}
</script>
