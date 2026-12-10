<!--
=========================================================
* Multi-tenant (Organization) management view (System Admin only).
=========================================================
-->
<template>
  <section class="space-y-5">
    <div class="flex flex-wrap items-center justify-between gap-4">
      <div>
        <h2 class="text-base font-semibold text-slate-900">{{ t('tenants.title') }}</h2>
        <p class="mt-0.5 text-sm text-slate-500">{{ t('tenants.subtitle') }}</p>
      </div>
      <button
        type="button"
        @click="openCreate"
        class="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-sm font-medium text-white shadow-2xs hover:bg-indigo-500 transition-colors"
      >
        <PlusIcon class="h-4 w-4" />
        {{ t('tenants.add') }}
      </button>
    </div>

    <p v-if="notice" role="status" :class="noticeError ? 'bg-red-50 text-red-700 border-red-200' : 'bg-emerald-50 text-emerald-700 border-emerald-200'"
      class="rounded-lg border px-4 py-2.5 text-sm">
      {{ notice }}
    </p>

    <div class="overflow-hidden rounded-xl border border-slate-200/80 bg-white shadow-2xs">
      <div v-if="loading" class="p-8 text-center text-sm text-slate-500">{{ t('common.loading') }}</div>
      <div v-else-if="tenants.length === 0" class="p-8 text-center text-sm text-slate-500">{{ t('tenants.empty') }}</div>
      <div v-else class="overflow-x-auto">
        <table class="w-full whitespace-nowrap text-left text-sm">
          <thead class="bg-slate-50 text-xs font-medium uppercase tracking-wider text-slate-500">
            <tr>
              <th class="px-5 py-3">{{ t('tenants.name') }}</th>
              <th class="px-4 py-3">{{ t('tenants.email') }}</th>
              <th class="px-4 py-3">{{ t('tenants.users') }}</th>
              <th class="px-4 py-3">{{ t('tenants.devices') }}</th>
              <th class="px-4 py-3">{{ t('tenants.groups') }}</th>
              <th class="px-4 py-3">{{ t('tenants.note') }}</th>
              <th class="px-5 py-3 text-right">{{ t('common.actions') }}</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-slate-100">
            <tr v-for="tenant in tenants" :key="tenant.guid" class="hover:bg-slate-50/70 transition-colors">
              <td class="px-5 py-3.5">
                <div class="flex items-center gap-2">
                  <span class="font-medium text-slate-900">{{ tenant.name }}</span>
                  <span v-if="tenant.is_default" class="rounded-full bg-indigo-50 px-2 py-0.5 text-[11px] font-medium text-indigo-700">
                    {{ t('tenants.defaultBadge') }}
                  </span>
                </div>
                <div class="font-mono text-xs text-slate-400">{{ tenant.guid }}</div>
              </td>
              <td class="px-4 py-3.5 text-slate-600">{{ tenant.email && tenant.email !== 'Default' ? tenant.email : '—' }}</td>
              <td class="px-4 py-3.5 tabular-nums text-slate-700">{{ tenant.user_count }}</td>
              <td class="px-4 py-3.5 tabular-nums text-slate-700">{{ tenant.device_count }}</td>
              <td class="px-4 py-3.5 tabular-nums text-slate-700">{{ tenant.group_count }}</td>
              <td class="px-4 py-3.5 max-w-xs truncate text-slate-500">{{ tenant.note || '—' }}</td>
              <td class="px-5 py-3.5 text-right">
                <div class="inline-flex items-center gap-2">
                  <button
                    type="button"
                    @click="openEdit(tenant)"
                    class="rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    {{ t('common.edit') }}
                  </button>
                  <button
                    v-if="!tenant.is_default"
                    type="button"
                    @click="toDelete = tenant"
                    class="rounded-md border border-red-200 bg-white px-2.5 py-1 text-xs font-medium text-red-600 hover:bg-red-50"
                  >
                    {{ t('common.delete') }}
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- Create / Edit Modal -->
    <Modal
      v-if="showEditor"
      :title="editingGuid ? t('tenants.edit') : t('tenants.add')"
      :okLabel="t('common.save')"
      @modalOk="saveTenant"
      @modalCancel="showEditor = false"
    >
      <div class="space-y-4">
        <div>
          <label class="block text-sm font-medium text-slate-700">{{ t('tenants.name') }}</label>
          <input
            v-model="form.name"
            type="text"
            :disabled="editingIsDefault"
            class="mt-1 block w-full rounded-lg border-slate-300 text-sm shadow-2xs focus:border-indigo-500 focus:ring-indigo-500 disabled:bg-slate-100"
          />
        </div>
        <div>
          <label class="block text-sm font-medium text-slate-700">{{ t('tenants.email') }}</label>
          <input
            v-model="form.email"
            type="email"
            class="mt-1 block w-full rounded-lg border-slate-300 text-sm shadow-2xs focus:border-indigo-500 focus:ring-indigo-500"
          />
        </div>
        <div>
          <label class="block text-sm font-medium text-slate-700">{{ t('tenants.note') }}</label>
          <input
            v-model="form.note"
            type="text"
            class="mt-1 block w-full rounded-lg border-slate-300 text-sm shadow-2xs focus:border-indigo-500 focus:ring-indigo-500"
          />
        </div>
      </div>
    </Modal>

    <!-- Delete Confirm Modal -->
    <Modal
      v-if="toDelete"
      :title="t('common.delete')"
      :okLabel="t('common.delete')"
      @modalOk="confirmDelete"
      @modalCancel="toDelete = null"
    >
      <p class="text-sm text-slate-700">{{ t('tenants.confirmDelete', { name: toDelete.name }) }}</p>
    </Modal>
  </section>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { PlusIcon } from '@heroicons/vue/24/outline'
import { t } from '@/i18n'
import { apiRequest } from '@/utilities/http'
import Modal from '@/components/Modal.vue'

interface TenantItem {
  guid: string
  name: string
  email: string
  note: string | null
  created_at: string
  updated_at: string
  user_count: number
  device_count: number
  group_count: number
  is_default: boolean
}

const tenants = ref<TenantItem[]>([])
const loading = ref(true)
const notice = ref('')
const noticeError = ref(false)
const showEditor = ref(false)
const editingGuid = ref<string | null>(null)
const editingIsDefault = ref(false)
const toDelete = ref<TenantItem | null>(null)
const form = reactive({ name: '', email: '', note: '' })

async function loadTenants(): Promise<void> {
  loading.value = true
  try {
    const res = await apiRequest<{ data: TenantItem[] }>('get', '/api/admin/tenants')
    tenants.value = res.data.data ?? []
  } catch (err: any) {
    noticeError.value = true
    notice.value = err?.response?.data?.error || t('tenants.failed')
  } finally {
    loading.value = false
  }
}

function openCreate(): void {
  editingGuid.value = null
  editingIsDefault.value = false
  form.name = ''
  form.email = ''
  form.note = ''
  showEditor.value = true
}

function openEdit(tenant: TenantItem): void {
  editingGuid.value = tenant.guid
  editingIsDefault.value = tenant.is_default
  form.name = tenant.name
  form.email = tenant.email
  form.note = tenant.note ?? ''
  showEditor.value = true
}

async function saveTenant(): Promise<void> {
  notice.value = ''
  noticeError.value = false
  try {
    if (editingGuid.value) {
      await apiRequest('put', `/api/admin/tenants/${encodeURIComponent(editingGuid.value)}`, {
        data: {
          name: editingIsDefault.value ? undefined : form.name,
          email: form.email,
          note: form.note,
        },
      })
      notice.value = t('tenants.updated', { name: form.name })
    } else {
      await apiRequest('post', '/api/admin/tenants', {
        data: { name: form.name, email: form.email, note: form.note },
      })
      notice.value = t('tenants.created', { name: form.name })
    }
    showEditor.value = false
    await loadTenants()
  } catch (err: any) {
    noticeError.value = true
    notice.value = err?.response?.data?.error || t('tenants.failed')
  }
}

async function confirmDelete(): Promise<void> {
  if (!toDelete.value) return
  const target = toDelete.value
  toDelete.value = null
  notice.value = ''
  noticeError.value = false
  try {
    await apiRequest('delete', `/api/admin/tenants/${encodeURIComponent(target.guid)}`)
    notice.value = t('tenants.deleted')
    await loadTenants()
  } catch (err: any) {
    noticeError.value = true
    notice.value = err?.response?.data?.error || t('tenants.failed')
  }
}

onMounted(loadTenants)
</script>
