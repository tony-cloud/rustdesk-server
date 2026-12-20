<!--
=========================================================
* Programmatic API Key management (`tcdk_...` scoped keys).
=========================================================
-->
<template>
  <section class="space-y-5">
    <div class="flex flex-wrap items-center justify-between gap-4">
      <div>
        <h2 class="text-base font-semibold text-slate-900">{{ t('apiKeys.title') }}</h2>
        <p class="mt-0.5 text-sm text-slate-500">{{ t('apiKeys.subtitle') }}</p>
      </div>
      <div class="flex items-center gap-2.5">
        <div
          v-if="profileStore.isAdminOrTenantAdmin"
          class="inline-flex rounded-lg border border-slate-200 bg-white p-0.5 text-xs font-medium"
        >
          <button
            type="button"
            @click="adminScope = false; loadKeys()"
            :class="[!adminScope ? 'bg-indigo-50 text-indigo-700' : 'text-slate-600 hover:text-slate-900', 'rounded-md px-3 py-1.5']"
          >
            {{ t('apiKeys.scopeMine') }}
          </button>
          <button
            type="button"
            @click="adminScope = true; loadKeys()"
            :class="[adminScope ? 'bg-indigo-50 text-indigo-700' : 'text-slate-600 hover:text-slate-900', 'rounded-md px-3 py-1.5']"
          >
            {{ t('apiKeys.scopeAll') }}
          </button>
        </div>
        <button
          type="button"
          @click="openCreate"
          class="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-sm font-medium text-white shadow-2xs hover:bg-indigo-500 transition-colors"
        >
          <PlusIcon class="h-4 w-4" />
          {{ t('apiKeys.create') }}
        </button>
      </div>
    </div>

    <!-- One-time created secret reveal banner -->
    <div v-if="createdSecret" class="rounded-xl border border-emerald-200 bg-emerald-50 p-4 space-y-2.5">
      <div class="flex items-center justify-between gap-3">
        <h3 class="text-sm font-semibold text-emerald-900">{{ t('apiKeys.createdTitle') }}</h3>
        <button type="button" @click="createdSecret = ''" class="text-xs font-medium text-emerald-700 hover:underline">
          {{ t('common.close') }}
        </button>
      </div>
      <p class="text-xs text-emerald-800">{{ t('apiKeys.createdNotice') }}</p>
      <div class="flex flex-wrap items-center gap-2">
        <code class="flex-1 break-all rounded-lg border border-emerald-200 bg-white px-3 py-2 font-mono text-xs text-slate-900">
          {{ createdSecret }}
        </code>
        <button
          type="button"
          @click="copySecret"
          class="rounded-lg bg-emerald-700 px-3 py-2 text-xs font-medium text-white hover:bg-emerald-600"
        >
          {{ copied ? t('apiKeys.copied') : t('apiKeys.copySecret') }}
        </button>
      </div>
    </div>

    <p v-if="errorMsg" role="alert" class="rounded-lg border border-red-200 bg-red-50 px-4 py-2.5 text-sm text-red-700">
      {{ errorMsg }}
    </p>

    <div class="overflow-hidden rounded-xl border border-slate-200/80 bg-white shadow-2xs">
      <div v-if="loading" class="p-8 text-center text-sm text-slate-500">{{ t('common.loading') }}</div>
      <div v-else-if="keys.length === 0" class="p-8 text-center text-sm text-slate-500">{{ t('apiKeys.empty') }}</div>
      <div v-else class="overflow-x-auto">
        <table class="w-full whitespace-nowrap text-left text-sm">
          <thead class="bg-slate-50 text-xs font-medium uppercase tracking-wider text-slate-500">
            <tr>
              <th class="px-5 py-3">{{ t('apiKeys.name') }}</th>
              <th class="px-4 py-3">{{ t('apiKeys.prefix') }}</th>
              <th v-if="adminScope" class="px-4 py-3">{{ t('apiKeys.owner') }}</th>
              <th class="px-4 py-3">{{ t('apiKeys.scopes') }}</th>
              <th class="px-4 py-3">{{ t('apiKeys.lastUsed') }}</th>
              <th class="px-4 py-3">{{ t('apiKeys.status') }}</th>
              <th class="px-5 py-3 text-right">{{ t('common.actions') }}</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-slate-100">
            <tr v-for="item in keys" :key="item.id" class="hover:bg-slate-50/70 transition-colors">
              <td class="px-5 py-3.5">
                <div class="font-medium text-slate-900">{{ item.name }}</div>
                <div class="text-xs text-slate-400">
                  {{ formatEpoch(item.created_at) }}
                  <span v-if="item.expires_at"> · exp {{ formatEpoch(item.expires_at) }}</span>
                </div>
              </td>
              <td class="px-4 py-3.5 font-mono text-xs text-slate-600">{{ item.prefix }}…</td>
              <td v-if="adminScope" class="px-4 py-3.5 text-slate-600">
                <div>{{ item.user_name }}</div>
                <div class="text-xs text-slate-400">{{ item.team_name }}</div>
              </td>
              <td class="px-4 py-3.5">
                <div class="flex flex-wrap gap-1 max-w-xs">
                  <span
                    v-for="sc in item.scopes"
                    :key="sc"
                    class="rounded-md bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-700"
                  >
                    {{ sc }}
                  </span>
                </div>
              </td>
              <td class="px-4 py-3.5 text-xs text-slate-500">
                {{ item.last_used_at ? formatEpoch(item.last_used_at) : t('apiKeys.never') }}
              </td>
              <td class="px-4 py-3.5">
                <span :class="statusClass(item)" class="inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset">
                  {{ statusLabel(item) }}
                </span>
              </td>
              <td class="px-5 py-3.5 text-right">
                <button
                  v-if="item.active"
                  type="button"
                  @click="toRevoke = item"
                  class="rounded-md border border-red-200 bg-white px-2.5 py-1 text-xs font-medium text-red-600 hover:bg-red-50"
                >
                  {{ t('apiKeys.revoke') }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- Create Key Modal -->
    <Modal
      v-if="showCreate"
      :title="t('apiKeys.create')"
      :okLabel="t('apiKeys.create')"
      @modalOk="createKey"
      @modalCancel="showCreate = false"
    >
      <div class="space-y-4">
        <div>
          <label class="block text-sm font-medium text-slate-700">{{ t('apiKeys.name') }}</label>
          <input
            v-model="form.name"
            type="text"
            :placeholder="t('apiKeys.namePlaceholder')"
            class="mt-1 block w-full rounded-lg border-slate-300 text-sm shadow-2xs focus:border-indigo-500 focus:ring-indigo-500"
          />
        </div>
        <div>
          <label class="block text-sm font-medium text-slate-700">{{ t('apiKeys.expires') }}</label>
          <select
            v-model.number="form.expiresInDays"
            class="mt-1 block w-full rounded-lg border-slate-300 text-sm shadow-2xs focus:border-indigo-500 focus:ring-indigo-500"
          >
            <option :value="0">{{ t('apiKeys.neverExpires') }}</option>
            <option :value="30">{{ t('apiKeys.days30') }}</option>
            <option :value="90">{{ t('apiKeys.days90') }}</option>
            <option :value="365">{{ t('apiKeys.days365') }}</option>
          </select>
        </div>
        <div>
          <label class="block text-sm font-medium text-slate-700">{{ t('apiKeys.scopes') }}</label>
          <div class="mt-2 grid grid-cols-2 gap-2 max-h-52 overflow-y-auto rounded-lg border border-slate-200 p-3">
            <label
              v-for="sc in availableScopes"
              :key="sc"
              class="flex items-center gap-2 text-xs font-mono text-slate-700"
            >
              <input
                type="checkbox"
                :value="sc"
                v-model="form.scopes"
                class="rounded border-slate-300 text-indigo-600 focus:ring-indigo-500"
              />
              {{ sc }}
            </label>
          </div>
        </div>
      </div>
    </Modal>

    <!-- Revoke Confirm -->
    <Modal
      v-if="toRevoke"
      :title="t('apiKeys.revoke')"
      :okLabel="t('apiKeys.revoke')"
      @modalOk="confirmRevoke"
      @modalCancel="toRevoke = null"
    >
      <p class="text-sm text-slate-700">{{ t('apiKeys.confirmRevoke', { name: toRevoke.name }) }}</p>
    </Modal>
  </section>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { PlusIcon } from '@heroicons/vue/24/outline'
import { t } from '@/i18n'
import { formatTimestamp } from '@/utilities/dateTime'
import { apiRequest } from '@/utilities/http'
import { useProfileStore } from '@/stores/profileStore'
import Modal from '@/components/Modal.vue'

interface ApiKeyItem {
  id: string
  user_guid: string
  user_name: string
  team_guid: string
  team_name: string
  name: string
  prefix: string
  scopes: string[]
  expires_at: number | null
  last_used_at: number | null
  created_at: number
  revoked_at: number | null
  active: boolean
}

const profileStore = useProfileStore()
const adminScope = ref(false)
const keys = ref<ApiKeyItem[]>([])
const availableScopes = ref<string[]>([])
const loading = ref(true)
const errorMsg = ref('')
const createdSecret = ref('')
const copied = ref(false)
const showCreate = ref(false)
const toRevoke = ref<ApiKeyItem | null>(null)
const form = reactive({ name: '', expiresInDays: 90, scopes: [] as string[] })

function endpointBase(): string {
  return adminScope.value && profileStore.isAdminOrTenantAdmin ? '/api/admin/api-keys' : '/api/api-keys'
}

function formatEpoch(sec: number): string {
  if (!sec) return '—'
  return formatTimestamp(sec, 'date')
}

function statusLabel(item: ApiKeyItem): string {
  if (item.revoked_at) return t('apiKeys.revoked')
  if (!item.active) return t('apiKeys.expired')
  return t('apiKeys.active')
}

function statusClass(item: ApiKeyItem): string {
  if (item.active) return 'bg-emerald-50 text-emerald-700 ring-emerald-600/20'
  if (item.revoked_at) return 'bg-red-50 text-red-700 ring-red-600/20'
  return 'bg-amber-50 text-amber-700 ring-amber-600/20'
}

async function loadKeys(): Promise<void> {
  loading.value = true
  errorMsg.value = ''
  try {
    const res = await apiRequest<{ data: ApiKeyItem[]; available_scopes: string[] }>('get', endpointBase())
    keys.value = res.data.data ?? []
    availableScopes.value = res.data.available_scopes ?? []
  } catch (err: any) {
    errorMsg.value = err?.response?.data?.error || t('common.error')
  } finally {
    loading.value = false
  }
}

function openCreate(): void {
  form.name = ''
  form.expiresInDays = 90
  form.scopes = availableScopes.value.filter((s) => s.endsWith(':read'))
  errorMsg.value = ''
  showCreate.value = true
}

async function createKey(): Promise<void> {
  errorMsg.value = ''
  if (form.scopes.length === 0) {
    errorMsg.value = t('apiKeys.selectScope')
    return
  }
  try {
    const payload: Record<string, unknown> = {
      name: form.name,
      scopes: form.scopes,
    }
    if (form.expiresInDays > 0) {
      payload.expires_in_days = form.expiresInDays
    }
    const res = await apiRequest<{ key: ApiKeyItem; secret: string }>('post', '/api/api-keys', { data: payload })
    createdSecret.value = res.data.secret
    copied.value = false
    showCreate.value = false
    await loadKeys()
  } catch (err: any) {
    errorMsg.value = err?.response?.data?.error || t('apiKeys.createFailed')
  }
}

async function copySecret(): Promise<void> {
  try {
    await navigator.clipboard.writeText(createdSecret.value)
    copied.value = true
  } catch {
    copied.value = false
  }
}

async function confirmRevoke(): Promise<void> {
  if (!toRevoke.value) return
  const target = toRevoke.value
  toRevoke.value = null
  errorMsg.value = ''
  try {
    await apiRequest('delete', `${endpointBase()}/${encodeURIComponent(target.id)}`)
    await loadKeys()
  } catch (err: any) {
    errorMsg.value = err?.response?.data?.error || t('apiKeys.revokeFailed')
  }
}

onMounted(loadKeys)
</script>
