<!--
=========================================================
* © 2024-2026 Ronan LE MEILLAT for SCTG Development
=========================================================
The time zone stays in this browser. The server stores the avatar, password and language with the account.
-->
<template>
  <div class="space-y-6 max-w-4xl">
    <!-- Avatar -->
    <section class="rounded-xl border border-slate-200/80 bg-white p-6 shadow-2xs">
      <h2 class="text-base font-semibold text-slate-900">{{ t('userSettings.avatarTitle') }}</h2>
      <div class="mt-4 flex flex-wrap items-center gap-6">
        <img :src="profile.avatarUrl" alt="" class="h-24 w-24 rounded-full object-cover ring-1 ring-gray-200" />
        <div>
          <p class="max-w-md text-sm text-gray-600">{{ t('userSettings.avatarHelp', { size: AVATAR_SIZE }) }}</p>
          <div class="mt-3 flex flex-wrap gap-3">
            <input ref="fileInput" type="file" accept="image/png,image/jpeg,image/webp,image/gif" class="hidden"
              @change="onFile" />
            <button type="button" @click="fileInput?.click()"
              class="rounded-md bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-500">{{ t('userSettings.avatarChoose') }}</button>
            <button v-if="profile.avatar" type="button" @click="removeAvatar()"
              class="rounded-md border border-gray-300 px-4 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50">{{ t('userSettings.avatarRemove') }}</button>
          </div>
          <p v-if="avatarMessage" role="status" class="mt-2 text-sm" :class="avatarFailed ? 'text-red-700' : 'text-green-700'">{{ avatarMessage }}</p>
        </div>
      </div>
    </section>

    <!-- Connected OAuth2 Accounts -->
    <section class="rounded-xl border border-slate-200/80 bg-white p-6 shadow-2xs">
      <div class="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 class="text-base font-semibold text-slate-900">{{ t('userSettings.oauthTitle') }}</h2>
          <p class="mt-1 text-sm text-slate-500">{{ t('userSettings.oauthHelp') }}</p>
        </div>
      </div>

      <div v-if="oauthLoading" class="mt-4 text-sm text-slate-500">{{ t('common.loading') }}</div>
      <div v-else class="mt-4 space-y-4">
        <div v-if="oauthIdentities.length > 0" class="divide-y divide-slate-100 rounded-lg border border-slate-200">
          <div
            v-for="item in oauthIdentities"
            :key="item.issuer + '|' + item.subject"
            class="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
          >
            <div class="min-w-0">
              <div class="truncate text-sm font-medium text-slate-900">{{ formatIssuer(item.issuer) }}</div>
              <div class="truncate text-xs text-slate-500 font-mono">{{ item.subject }}</div>
            </div>
            <button
              type="button"
              :disabled="oauthBusy"
              @click="unlinkIdentity(item)"
              class="rounded-lg border border-rose-200 bg-rose-50 px-3 py-1.5 text-xs font-medium text-rose-700 hover:bg-rose-100 disabled:opacity-50"
            >
              {{ t('userSettings.oauthUnlink') }}
            </button>
          </div>
        </div>
        <p v-else class="text-sm text-slate-500">{{ t('userSettings.oauthNone') }}</p>

        <div v-if="oauthProviders.length > 0" class="flex flex-wrap items-center gap-2 pt-1">
          <button
            v-for="op in oauthProviders"
            :key="op"
            type="button"
            :disabled="oauthBusy"
            @click="startBindProvider(op)"
            class="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-sm font-medium text-white shadow-2xs hover:bg-indigo-700 disabled:opacity-50"
          >
            {{ t('userSettings.oauthBindButton', { op }) }}
          </button>
        </div>
        <p v-else class="text-xs text-slate-400">{{ t('userSettings.oauthNoProviders') }}</p>

        <p
          v-if="oauthMessage"
          role="status"
          class="text-sm"
          :class="oauthError ? 'text-rose-600' : 'text-emerald-700'"
        >
          {{ oauthMessage }}
        </p>
      </div>
    </section>

    <!-- Password -->
    <section class="rounded-xl border border-slate-200/80 bg-white p-6 shadow-2xs">
      <h2 class="text-base font-semibold text-slate-900">{{ t('userSettings.passwordTitle') }}</h2>
      <form class="mt-4 grid max-w-md gap-4" @submit.prevent="changePassword()">
        <div>
          <label for="pw-current" class="block text-sm font-medium text-gray-900">{{ t('userSettings.currentPassword') }}</label>
          <input id="pw-current" v-model="currentPassword" type="password" autocomplete="current-password"
            class="mt-1 block w-full rounded-md border-0 py-1.5 text-gray-900 shadow-sm ring-1 ring-inset ring-gray-300 sm:text-sm" />
        </div>
        <div>
          <label for="pw-new" class="block text-sm font-medium text-gray-900">{{ t('userSettings.newPassword') }}</label>
          <input id="pw-new" v-model="newPassword" type="password" autocomplete="new-password" minlength="8"
            class="mt-1 block w-full rounded-md border-0 py-1.5 text-gray-900 shadow-sm ring-1 ring-inset ring-gray-300 sm:text-sm" />
          <p class="mt-1 text-xs text-gray-500">{{ t('userSettings.passwordHelp') }}</p>
        </div>
        <div>
          <label for="pw-confirm" class="block text-sm font-medium text-gray-900">{{ t('userSettings.confirmPassword') }}</label>
          <input id="pw-confirm" v-model="confirmPassword" type="password" autocomplete="new-password"
            class="mt-1 block w-full rounded-md border-0 py-1.5 text-gray-900 shadow-sm ring-1 ring-inset ring-gray-300 sm:text-sm" />
        </div>
        <div>
          <button type="submit"
            class="rounded-md bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-500">{{ t('userSettings.passwordChange') }}</button>
          <p v-if="passwordMessage" role="status" class="mt-2 text-sm text-red-700">{{ passwordMessage }}</p>
        </div>
      </form>
    </section>

    <section class="rounded-xl border border-slate-200/80 bg-white p-6 shadow-2xs">
      <h2 class="text-base font-semibold text-slate-900">{{ t('userSettings.sessionsTitle') }}</h2>
      <p class="mt-2 text-sm text-gray-600">{{ t('userSettings.sessionsHelp') }}</p>
      <button type="button" :disabled="signingOut" @click="confirmSignOut = true"
        class="mt-4 rounded-md border border-red-600 px-4 py-2 text-sm font-medium text-red-700 hover:bg-red-50 disabled:opacity-50">
        {{ t('userSettings.signOutAll') }}
      </button>
      <p v-if="signOutFailed" role="alert" class="mt-2 text-sm text-red-700">{{ t('userSettings.signOutFailed') }}</p>
      <Modal v-if="confirmSignOut" :title="t('userSettings.signOutAll')" :okLabel="t('userSettings.signOutAll')"
        @modalOk="signOutAll" @modalCancel="confirmSignOut = false">
        <p class="text-sm text-gray-700">{{ t('userSettings.sessionsHelp') }}</p>
      </Modal>
    </section>

    <!-- Language -->
    <section class="rounded-xl border border-slate-200/80 bg-white p-6 shadow-2xs">
      <h2 class="text-base font-semibold text-slate-900">{{ t('userSettings.languageTitle') }}</h2>
      <p class="mt-2 text-sm text-gray-600">{{ t('userSettings.languageHelp') }}</p>
      <label for="user-language" class="sr-only">{{ t('userSettings.languageTitle') }}</label>
      <select id="user-language" :value="locale" @change="changeLanguage(($event.target as HTMLSelectElement).value)"
        class="mt-3 block w-60 rounded-md border-0 py-1.5 text-gray-900 shadow-sm ring-1 ring-inset ring-gray-300 sm:text-sm">
        <option v-for="l in LOCALES" :key="l.code" :value="l.code">{{ l.label }}</option>
      </select>
      <p v-if="languageMessage" role="status" class="mt-2 text-sm" :class="languageFailed ? 'text-red-700' : 'text-green-700'">{{ languageMessage }}</p>
    </section>

    <section class="rounded-xl border border-slate-200/80 bg-white p-6 shadow-2xs">
      <label for="user-time-zone" class="block text-base font-semibold text-slate-900">{{ t('userSettings.timeZoneTitle') }}</label>
      <p id="time-zone-help" class="mt-2 text-sm text-gray-600">{{ t('userSettings.timeZoneHelp') }}</p>
      <input id="user-time-zone" list="time-zones" v-model.trim="timeZone" autocomplete="off" spellcheck="false"
        :placeholder="t('userSettings.browserTimeZone', { zone: browserTimeZone })"
        aria-describedby="time-zone-help" :aria-invalid="invalidZone"
        @change="invalidZone = !profile.saveTimeZone(timeZone)"
        class="mt-3 block w-full max-w-sm rounded-md border-0 py-1.5 text-gray-900 shadow-sm ring-1 ring-inset ring-gray-300 sm:text-sm" />
      <datalist id="time-zones">
        <option v-for="zone in timeZones" :key="zone" :value="zone" />
      </datalist>
      <p v-if="invalidZone" role="alert" class="mt-2 text-sm text-red-700">{{ t('userSettings.invalidTimeZone') }}</p>
    </section>
  </div>
</template>

<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { LOCALES, locale, t } from '@/i18n'
import { useProfileStore } from '@/stores/profileStore'
import { apiRequest } from '@/utilities/http'
import Modal from '@/components/Modal.vue'

interface OauthIdentity {
  issuer: string
  subject: string
  created_at?: string
}

const profile = useProfileStore()
const emit = defineEmits<{ (event: 'signed-out'): void }>()
const confirmSignOut = ref(false)
const signingOut = ref(false)
const signOutFailed = ref(false)

const oauthLoading = ref(true)
const oauthBusy = ref(false)
const oauthIdentities = ref<OauthIdentity[]>([])
const oauthProviders = ref<string[]>([])
const oauthMessage = ref('')
const oauthError = ref(false)
let bindPopup: Window | null = null
let bindCancelled = false

/** Side of the stored avatar. Resizing in the browser keeps the upload tiny and the header sharp enough. */
const AVATAR_SIZE = 128
/** Pictures bigger than this are refused before even trying to decode them. */
const MAX_FILE_BYTES = 8 * 1024 * 1024

const fileInput = ref<HTMLInputElement | null>(null)
const avatarMessage = ref('')
const avatarFailed = ref(false)

const currentPassword = ref('')
const newPassword = ref('')
const confirmPassword = ref('')
const passwordMessage = ref('')

const languageMessage = ref('')
const languageFailed = ref(false)
const browserTimeZone = Intl.DateTimeFormat().resolvedOptions().timeZone
const timeZones = ['UTC', ...(Intl.supportedValuesOf?.('timeZone') ?? [])]
const timeZone = ref(profile.timeZone)
const invalidZone = ref(false)

/**
 * Turns a picture file into a small square data URL: centered crop, then scaled to AVATAR_SIZE.
 * WebP is preferred (smaller); browsers that cannot encode it silently give PNG, which is also accepted.
 */
async function toAvatarDataUrl(file: File): Promise<string> {
  const bitmap = await createImageBitmap(file)
  const side = Math.min(bitmap.width, bitmap.height)
  const canvas = document.createElement('canvas')
  canvas.width = canvas.height = AVATAR_SIZE
  const context = canvas.getContext('2d')!
  context.drawImage(bitmap, (bitmap.width - side) / 2, (bitmap.height - side) / 2, side, side, 0, 0, AVATAR_SIZE, AVATAR_SIZE)
  bitmap.close()
  return canvas.toDataURL('image/webp', 0.9)
}

async function onFile(event: Event): Promise<void> {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = '' // so that choosing the same file again fires `change` again
  if (!file) {
    return
  }
  avatarMessage.value = ''
  avatarFailed.value = true
  if (!file.type.startsWith('image/') || file.size > MAX_FILE_BYTES) {
    avatarMessage.value = t('userSettings.avatarInvalid')
    return
  }
  try {
    await profile.saveAvatar(await toAvatarDataUrl(file))
    avatarFailed.value = false
    avatarMessage.value = t('userSettings.avatarSaved')
  } catch {
    avatarMessage.value = t('userSettings.avatarFailed')
  }
}

async function removeAvatar(): Promise<void> {
  try {
    await profile.saveAvatar(null)
    avatarFailed.value = false
    avatarMessage.value = t('userSettings.avatarSaved')
  } catch {
    avatarFailed.value = true
    avatarMessage.value = t('userSettings.avatarFailed')
  }
}

/** Checks the form like the server will (length, confirmation), then sends it. */
async function changePassword(): Promise<void> {
  if (newPassword.value.length < 8) {
    passwordMessage.value = t('userSettings.passwordTooShort')
    return
  }
  if (newPassword.value !== confirmPassword.value) {
    passwordMessage.value = t('userSettings.passwordMismatch')
    return
  }
  try {
    await apiRequest('put', '/api/user/password', {
      data: { current_password: currentPassword.value, new_password: newPassword.value },
    })
    currentPassword.value = newPassword.value = confirmPassword.value = ''
    emit('signed-out')
  } catch (error: any) {
    // 400/403 = the current password is wrong; anything else is a failure we cannot explain better
    const status = error?.response?.status
    passwordMessage.value = status === 400 || status === 403 ? t('userSettings.passwordWrong') : t('userSettings.passwordFailed')
  }
}

async function signOutAll(): Promise<void> {
  confirmSignOut.value = false
  signingOut.value = true
  signOutFailed.value = false
  try {
    // A 401 also means this session has already ended.
    await apiRequest('post', '/api/logout-all', { accept: [401] })
    emit('signed-out')
  } catch {
    signOutFailed.value = true
  } finally {
    signingOut.value = false
  }
}

async function changeLanguage(code: string): Promise<void> {
  languageMessage.value = ''
  try {
    await profile.saveLanguage(code)
    languageFailed.value = false
    languageMessage.value = t('userSettings.languageSaved')
  } catch {
    // the language still changed in this browser (see saveLanguage): only the server copy is missing
    languageFailed.value = true
    languageMessage.value = t('userSettings.languageFailed')
  }
}

function formatIssuer(raw: string): string {
  const parts = raw.split('\n').map((s) => s.trim()).filter(Boolean)
  const display = parts[parts.length - 1] || raw
  try {
    const u = new URL(display)
    return u.hostname
  } catch {
    return display
  }
}

async function loadOauthData(): Promise<void> {
  oauthLoading.value = true
  try {
    const [idRes, optRes] = await Promise.all([
      apiRequest<OauthIdentity[]>('get', '/api/me/oauth-identities'),
      apiRequest<string[]>('get', '/api/login-options').catch(() => ({ data: [] as string[] })),
    ])
    oauthIdentities.value = Array.isArray(idRes.data) ? idRes.data : []
    const ops = Array.isArray(optRes.data) ? optRes.data : []
    oauthProviders.value = ops
      .filter((item) => typeof item === 'string' && item.startsWith('oidc/'))
      .map((item) => item.slice('oidc/'.length))
      .filter(Boolean)
  } catch {
    oauthIdentities.value = []
  } finally {
    oauthLoading.value = false
  }
}

async function startBindProvider(op: string): Promise<void> {
  oauthMessage.value = ''
  oauthError.value = false
  bindPopup?.close()
  bindPopup = window.open('about:blank', '_blank', 'width=560,height=720')
  if (!bindPopup) {
    oauthError.value = true
    oauthMessage.value = t('settings.signInPopup')
    return
  }
  oauthBusy.value = true
  oauthMessage.value = t('settings.signInWaiting', { op })
  try {
    const started = (
      await apiRequest<{ code: string; url: string }>('post', '/api/me/oauth-identities/link', {
        data: { op },
      })
    ).data
    if (!started?.url || !started?.code) {
      throw new Error('no url')
    }
    bindPopup.location.href = started.url
    const until = Date.now() + 2 * 60 * 1000
    let closedPolls = 0
    while (!bindCancelled && Date.now() < until) {
      await new Promise((resolve) => setTimeout(resolve, 1500))
      const statusRes = await apiRequest<{ status?: string; linked?: boolean; error?: string }>(
        'get',
        '/api/me/oauth-identities/link-status',
        { params: { code: started.code } },
      )
        .then((r) => r.data)
        .catch((err) => err?.response?.data ?? null)
      if (statusRes?.error) {
        oauthError.value = true
        oauthMessage.value = String(statusRes.error)
        return
      }
      if (statusRes?.linked || statusRes?.status === 'linked') {
        oauthError.value = false
        oauthMessage.value = t('userSettings.oauthBindOk', { op })
        await loadOauthData()
        return
      }
      if (bindPopup?.closed) {
        closedPolls += 1
        if (closedPolls >= 2) {
          oauthError.value = true
          oauthMessage.value = t('settings.signInFailed')
          return
        }
      }
    }
    if (!bindCancelled) {
      oauthError.value = true
      oauthMessage.value = t('settings.signInTimeout')
    }
  } catch (err: any) {
    oauthError.value = true
    oauthMessage.value = err?.response?.data?.error || t('userSettings.oauthBindFailed')
  } finally {
    bindPopup?.close()
    bindPopup = null
    oauthBusy.value = false
  }
}

async function unlinkIdentity(item: OauthIdentity): Promise<void> {
  if (!window.confirm(t('userSettings.oauthUnlinkConfirm'))) return
  oauthBusy.value = true
  oauthMessage.value = ''
  oauthError.value = false
  try {
    await apiRequest('delete', '/api/me/oauth-identities', {
      data: { issuer: item.issuer, subject: item.subject },
    })
    oauthMessage.value = t('userSettings.oauthUnlinkOk')
    await loadOauthData()
  } catch (err: any) {
    oauthError.value = true
    oauthMessage.value = err?.response?.data?.error || t('userSettings.oauthUnlinkFailed')
  } finally {
    oauthBusy.value = false
  }
}

onMounted(loadOauthData)
onBeforeUnmount(() => {
  bindCancelled = true
  bindPopup?.close()
  bindPopup = null
})
</script>
