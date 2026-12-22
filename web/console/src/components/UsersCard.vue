<!--
=========================================================
* Modern Users management view supporting 4-tier roles and multi-tenancy.
=========================================================
-->
<template>
  <section class="space-y-4">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div class="relative flex-1 min-w-[220px] max-w-md">
        <MagnifyingGlassIcon class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
        <input
          v-model="search"
          type="search"
          :placeholder="t('common.search')"
          class="block w-full rounded-lg border-slate-200 bg-white pl-9 pr-3 py-2 text-sm text-slate-900 shadow-2xs focus:border-indigo-500 focus:ring-indigo-500"
        />
      </div>
      <button
        v-if="profileStore.isAdminOrTenantAdmin"
        type="button"
        @click="bModalAddUser = true"
        class="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-sm font-medium text-white shadow-2xs hover:bg-indigo-500 transition-colors"
      >
        <PlusIcon class="h-4 w-4" />
        {{ t('admin.users.add') }}
      </button>
    </div>

    <div class="overflow-hidden rounded-xl border border-slate-200/80 bg-white shadow-2xs">
      <div class="overflow-x-auto">
        <table class="w-full whitespace-nowrap text-left text-sm">
          <thead class="bg-slate-50 text-xs font-medium uppercase tracking-wider text-slate-500">
            <tr>
              <th class="px-4 py-3">{{ t('admin.fields.name') }}</th>
              <th class="px-3 py-3">{{ t('admin.fields.email') }}</th>
              <th class="px-3 py-3">{{ t('admin.fields.role') }}</th>
              <th v-if="profileStore.isSystemAdmin" class="px-3 py-3">{{ t('admin.fields.tenant') }}</th>
              <th class="px-3 py-3">{{ t('admin.fields.group') }}</th>
              <th class="px-3 py-3">{{ t('admin.fields.status') }}</th>
              <th class="px-3 py-3">{{ t('admin.fields.note') }}</th>
              <th v-if="profileStore.isAdminOrTenantAdmin" class="px-4 py-3 text-right">{{ t('common.actions') }}</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-slate-100">
            <tr v-for="user in filteredUsers" :key="user.guid" class="hover:bg-slate-50/70 transition-colors">
              <td class="px-4 py-3">
                <div class="font-medium text-slate-900">{{ user.name }}</div>
                <div class="mt-0.5 max-w-[150px] truncate"><ClipboardButton :msg="t('admin.users.copied')">{{ user.guid }}</ClipboardButton></div>
              </td>
              <td class="px-3 py-3 text-slate-600 max-w-[180px] truncate">{{ user.email || '—' }}</td>
              <td class="px-3 py-3">
                <span :class="roleBadgeClass(user.role, user.is_admin)" class="inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset">
                  {{ roleLabel(user.role, user.is_admin) }}
                </span>
              </td>
              <td v-if="profileStore.isSystemAdmin" class="px-3 py-3 text-slate-600">
                {{ user.team_name || 'Default' }}
              </td>
              <td class="px-3 py-3 text-slate-600">{{ user.group_name || '—' }}</td>
              <td class="px-3 py-3">
                <span
                  :class="[
                    user.status == 1
                      ? 'bg-emerald-50 text-emerald-700 ring-emerald-600/20'
                      : 'bg-slate-100 text-slate-600 ring-slate-500/20',
                    'inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset',
                  ]"
                >
                  <span :class="[user.status == 1 ? 'bg-emerald-500' : 'bg-slate-400', 'h-1.5 w-1.5 rounded-full']" />
                  {{ user.status == 1 ? t('admin.users.active') : t('admin.users.inactive') }}
                </span>
              </td>
              <td class="px-3 py-3 max-w-[140px] truncate text-slate-500">{{ user.note || '—' }}</td>
              <td v-if="profileStore.isAdminOrTenantAdmin" class="px-4 py-3 text-right">
                <div class="inline-flex items-center gap-1.5">
                  <button
                    type="button"
                    @click="openEdit(user)"
                    class="rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    {{ t('common.edit') }}
                  </button>
                  <button
                    type="button"
                    @click="toggleUser(user)"
                    class="rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    {{ user.status == 1 ? t('admin.users.deactivate') : t('admin.users.activate') }}
                  </button>
                  <button
                    v-if="canSignOut(user)"
                    type="button"
                    @click="signOutEverywhere(user)"
                    class="rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    {{ t('admin.users.signOutEverywhere') }}
                  </button>
                  <button
                    type="button"
                    @click="deleteUser(user.guid)"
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

    <AddUser v-if="bModalAddUser" @add_user_close="bModalAddUser = false; refreshUsers()" @user_added="refreshUsers" />
    <EditUser
      v-if="bModalEditUser"
      @update_user_close="bModalEditUser = false; refreshUsers()"
      :username="editUserName"
      :uuid="editUserUuid"
      :initial-user="editingUser"
    />
  </section>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { MagnifyingGlassIcon, PlusIcon } from '@heroicons/vue/24/outline'
import { t } from '@/i18n'
import { UserApi, EnableUserRequest, DeleteUserRequest } from '@/api'
import { useUserStore } from '@/stores/sctgDeskStore'
import { ROLE_EXTERNAL, ROLE_SYSTEM_ADMIN, ROLE_TENANT_ADMIN, useProfileStore } from '@/stores/profileStore'
import AddUser from '@/components/AddUser.vue'
import EditUser from '@/components/EditUser.vue'
import ClipboardButton from './ClipboardButton.vue'
import { apiRequest } from '@/utilities/http'

export interface ConsoleUserRow {
  guid: string
  name: string
  email: string
  note?: string | null
  status: number
  group_name: string
  is_admin: boolean
  role?: number
  team_guid?: string
  team_name?: string
}

const userStore = useUserStore()
const profileStore = useProfileStore()
const users = ref<ConsoleUserRow[]>([])
const search = ref('')
const bModalAddUser = ref(false)
const bModalEditUser = ref(false)
const editUserName = ref('')
const editUserUuid = ref('')
const editingUser = ref<ConsoleUserRow | null>(null)

const filteredUsers = computed(() => {
  const q = search.value.trim().toLowerCase()
  if (!q) return users.value
  return users.value.filter((u) =>
    [u.name, u.email, u.group_name, u.team_name, u.note]
      .some((v) => String(v ?? '').toLowerCase().includes(q)),
  )
})

function effectiveRole(role?: number, isAdmin?: boolean): number {
  if (typeof role === 'number') return role
  return isAdmin ? ROLE_SYSTEM_ADMIN : 0
}

function roleLabel(role?: number, isAdmin?: boolean): string {
  switch (effectiveRole(role, isAdmin)) {
    case ROLE_SYSTEM_ADMIN:
      return t('roles.systemAdmin')
    case ROLE_TENANT_ADMIN:
      return t('roles.tenantAdmin')
    case ROLE_EXTERNAL:
      return t('roles.external')
    default:
      return t('roles.member')
  }
}

function roleBadgeClass(role?: number, isAdmin?: boolean): string {
  switch (effectiveRole(role, isAdmin)) {
    case ROLE_SYSTEM_ADMIN:
      return 'bg-indigo-50 text-indigo-700 ring-indigo-600/20'
    case ROLE_TENANT_ADMIN:
      return 'bg-sky-50 text-sky-700 ring-sky-600/20'
    case ROLE_EXTERNAL:
      return 'bg-amber-50 text-amber-800 ring-amber-600/20'
    default:
      return 'bg-slate-100 text-slate-600 ring-slate-500/20'
  }
}

function openEdit(user: ConsoleUserRow): void {
  editUserName.value = user.name
  editUserUuid.value = user.guid
  editingUser.value = user
  bModalEditUser.value = true
}

function toggleUser(user: ConsoleUserRow): void {
  const activate = user.status !== 1
  const userApi = new UserApi(userStore.api_configuration)
  const enableUserRequest = { rows: [user.guid], disable: activate } as EnableUserRequest
  userApi.userEnable(enableUserRequest).then((response) => {
    if (response.status == 200 && response.data.msg == 'success') {
      refreshUsers()
    } else {
      alert(t(activate ? 'admin.users.activateFailed' : 'admin.users.deactivateFailed', { name: user.name }))
    }
  })
}

async function refreshUsers(): Promise<void> {
  try {
    const endpoint = profileStore.isAdminOrTenantAdmin
      ? '/api/user-list?current=1&pageSize=1000'
      : '/api/users?current=1&pageSize=1000'
    const res = await apiRequest<{ data: ConsoleUserRow[] }>('get', endpoint)
    users.value = res.data.data ?? []
  } catch (err) {
    console.error('Failed to load users:', err)
  }
}

function canSignOut(user: ConsoleUserRow): boolean {
  return profileStore.isSystemAdmin || (
    profileStore.isTenantAdmin &&
    user.team_guid === profileStore.teamGuid &&
    effectiveRole(user.role, user.is_admin) !== ROLE_SYSTEM_ADMIN
  )
}

async function signOutEverywhere(user: ConsoleUserRow): Promise<void> {
  const params = { user: user.name }
  if (!confirm(t('admin.users.confirmSignOutEverywhere', params))) return

  const response = await apiRequest<{ msg: string }>(
    'post', `/api/users/${encodeURIComponent(user.guid)}/sign-out-everywhere`,
  ).catch(() => null)
  const success = response?.data?.msg === 'success'
  alert(t(success ? 'admin.users.signedOutEverywhere' : 'admin.users.signOutFailed', params))
}

function deleteUser(uuid: string): void {
  if (confirm(t('admin.users.confirmDelete'))) {
    const userApi = new UserApi(userStore.api_configuration)
    const delete_user_request: DeleteUserRequest = { rows: [uuid] }
    userApi.userDelete(delete_user_request).then((response) => {
      if (response.status == 200 && response.data.msg == 'success') {
        refreshUsers()
      } else {
        alert(t('admin.users.deleteFailed'))
      }
    })
  }
}

onMounted(refreshUsers)
</script>
