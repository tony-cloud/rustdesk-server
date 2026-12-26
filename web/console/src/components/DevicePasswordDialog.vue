<template>
  <Dialog :open="true" class="relative z-50" @close="close">
    <div class="fixed inset-0 bg-black/25" aria-hidden="true" />
    <div class="fixed inset-0 flex items-center justify-center overflow-y-auto p-4">
      <DialogPanel class="w-full max-w-md rounded-2xl bg-white p-6 shadow-xl">
        <DialogTitle class="break-words text-lg font-medium text-slate-900">
          {{ t('devices.passwordTitle', { id: peer.id }) }}
        </DialogTitle>
        <p v-if="error" role="alert" class="mt-3 text-sm text-red-700">{{ t(error) }}</p>
        <template v-else-if="password">
          <p v-if="offeredEpoch" class="mt-3 text-sm text-amber-800">{{ t('policy.passwords.offeredHint') }}</p>
          <p v-else-if="confirmedEpoch !== null" class="mt-3 text-sm text-slate-700">
            {{ t('policy.passwords.lastConfirmed', { epoch: confirmedEpoch }) }}
          </p>
          <p v-if="rotationPending" class="mt-1 text-sm text-amber-800">{{ t('policy.passwords.pendingHint') }}</p>
          <code dir="ltr" class="mt-3 block select-all break-all rounded-lg bg-slate-100 p-3 text-lg">{{ visible ? password : '••••••••' }}</code>
          <div class="mt-3 flex flex-wrap gap-2">
            <button type="button" class="rounded-lg border border-slate-300 px-3 py-2 text-sm hover:bg-slate-50" @click="copyPassword">
              {{ t('common.copy') }}
            </button>
            <button type="button" class="rounded-lg border border-slate-300 px-3 py-2 text-sm hover:bg-slate-50" @click="visible = !visible">
              {{ t(visible ? 'common.hide' : 'common.show') }}
            </button>
          </div>
          <p v-if="copyStatus" role="status" class="mt-2 text-sm" :class="copyStatus === 'common.copied' ? 'text-green-700' : 'text-red-700'">
            {{ t(copyStatus) }}
          </p>
          <p class="mt-2 text-sm text-slate-600">{{ t('devices.passwordHint') }}</p>
        </template>
        <p v-else role="status" class="mt-3 text-sm text-slate-600">{{ t('common.loading') }}</p>
        <button type="button" class="mt-5 rounded-lg bg-indigo-600 px-4 py-2 text-sm text-white hover:bg-indigo-500" @click="close">
          {{ t('common.close') }}
        </button>
      </DialogPanel>
    </div>
  </Dialog>
</template>

<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { Dialog, DialogPanel, DialogTitle } from '@headlessui/vue'
import { t } from '@/i18n'
import { useProfileStore } from '@/stores/profileStore'
import { useUserStore } from '@/stores/sctgDeskStore'
import { basePath } from '@/utilities/api'
import { apiRequest } from '@/utilities/http'

const props = defineProps<{ peer: { id: string; guid: string }; v2?: boolean; offeredEpoch?: number }>()
const emit = defineEmits(['close'])
const user = useUserStore()
const profile = useProfileStore()
const route = useRoute()
const password = ref('')
const visible = ref(false)
const copyStatus = ref('')
const confirmedEpoch = ref<number | null>(null)
const rotationPending = ref(false)
const error = ref('')
let closed = false
let timer: number

function validEpoch(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0
}

async function copyPassword() {
  if (closed || !password.value) return
  try {
    await navigator.clipboard.writeText(password.value)
    if (!closed) copyStatus.value = 'common.copied'
  } catch {
    if (!closed) copyStatus.value = 'devices.passwordCopyFailed'
  }
}

function clear() {
  closed = true
  password.value = ''
  visible.value = false
  copyStatus.value = ''
  window.clearTimeout(timer)
}

function close() {
  clear()
  emit('close')
}

function onStorage(event: StorageEvent) {
  if (event.key === null || event.key === 'sctgdesk.session') close()
}

watch([
  () => route.fullPath, () => props.peer.id, () => props.peer.guid, () => props.offeredEpoch,
  () => user.api_configuration?.accessToken, () => user.user?.name,
  () => profile.role, () => profile.teamGuid, () => profile.loaded,
], close, { flush: 'sync' })

onBeforeUnmount(() => {
  clear()
  document.removeEventListener('visibilitychange', close)
  window.removeEventListener('pagehide', close)
  window.removeEventListener('storage', onStorage)
})

onMounted(async () => {
  if (document.hidden || !profile.loaded || !profile.isAdminOrTenantAdmin || !user.api_configuration?.accessToken) {
    return close()
  }
  document.addEventListener('visibilitychange', close)
  window.addEventListener('pagehide', close)
  window.addEventListener('storage', onStorage)
  timer = window.setTimeout(close, 30_000)
  try {
    const path = props.offeredEpoch ? '/api/policy/v2/passwords/reveal-offered'
      : props.v2 ? '/api/policy/v2/passwords/reveal' : '/api/policy/v1/device-password/reveal'
    const endpoint = new URL(`${user.api_configuration.basePath || basePath}${path}`, document.baseURI)
    if (!window.isSecureContext || window.location.protocol !== 'https:' || endpoint.protocol !== 'https:') {
      error.value = 'devices.passwordHttps'
      return
    }
    const { data } = await apiRequest<{
      peer_id: string
      password: string
      expires_at: number | null
      confirmed_epoch?: number | null
      offered_epoch?: number | null
      rotation_pending?: boolean
    }>(
      'post', path, { data: { peer_guid: props.peer.guid }, redirect: 'error' },
    )
    if (closed) return
    if (data.peer_id !== props.peer.id || typeof data.password !== 'string' || !data.password) {
      error.value = 'devices.passwordFailed'
      return
    }
    let remaining = 30_000
    // The device list uses the v1 endpoint, which also serves upgraded hosts.
    if (props.offeredEpoch) {
      if (data.expires_at !== null || data.rotation_pending !== true ||
          !validEpoch(data.offered_epoch) || data.offered_epoch !== props.offeredEpoch ||
          data.offered_epoch === data.confirmed_epoch ||
          (data.confirmed_epoch !== null && !validEpoch(data.confirmed_epoch))) {
        error.value = 'devices.passwordFailed'
        return
      }
    } else if (data.expires_at === null) {
      if (!validEpoch(data.confirmed_epoch) || typeof data.rotation_pending !== 'boolean') {
        error.value = 'devices.passwordFailed'
        return
      }
      confirmedEpoch.value = data.confirmed_epoch
      rotationPending.value = data.rotation_pending
    } else {
      remaining = data.expires_at * 1000 - Date.now()
      if (!Number.isSafeInteger(data.expires_at) || remaining <= 0) {
        error.value = 'devices.passwordFailed'
        return
      }
    }
    password.value = data.password
    window.clearTimeout(timer)
    timer = window.setTimeout(close, Math.min(remaining, 30_000))
  } catch (err: any) {
    if (closed) return
    const status = err?.response?.status
    error.value = status === 401 ? 'devices.passwordSignIn'
      : status === 403 || status === 404 || status === 503 ? 'devices.passwordUnavailable'
      : 'devices.passwordFailed'
  }
})
</script>
