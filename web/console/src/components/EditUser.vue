<!--
=========================================================
* Edit User modal with 4-tier role & tenant support.
=========================================================
-->
<template>
  <Modal @modalOk="updateUser()" @modalCancel="closeModal()" :okLabel="t('common.save')" :title="t('admin.users.edit')">
    <div class="space-y-3.5">
      <div>
        <label for="edit-name" class="block text-sm font-medium text-slate-700">{{ t('admin.fields.username') }}</label>
        <input v-model="name" id="edit-name" type="text" readonly
          class="mt-1 block w-full rounded-lg border-slate-200 bg-slate-50 text-sm text-slate-500" />
      </div>
      <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div>
          <label for="edit-password" class="block text-sm font-medium text-slate-700">{{ t('admin.fields.password') }}</label>
          <input v-model="password" id="edit-password" type="password"
            class="mt-1 block w-full rounded-lg border-slate-300 text-sm shadow-2xs focus:border-indigo-500 focus:ring-indigo-500" />
        </div>
        <div>
          <label for="edit-confirm" class="block text-sm font-medium text-slate-700">{{ t('admin.fields.confirm') }}</label>
          <input v-model="confirm_password" id="edit-confirm" type="password"
            class="mt-1 block w-full rounded-lg border-slate-300 text-sm shadow-2xs focus:border-indigo-500 focus:ring-indigo-500" />
        </div>
      </div>
      <div>
        <label for="edit-email" class="block text-sm font-medium text-slate-700">{{ t('admin.fields.email') }}</label>
        <input v-model="email" id="edit-email" type="email"
          class="mt-1 block w-full rounded-lg border-slate-300 text-sm shadow-2xs focus:border-indigo-500 focus:ring-indigo-500" />
      </div>
      <div>
        <label for="edit-note" class="block text-sm font-medium text-slate-700">{{ t('admin.fields.note') }}</label>
        <input v-model="note" id="edit-note" type="text"
          class="mt-1 block w-full rounded-lg border-slate-300 text-sm shadow-2xs focus:border-indigo-500 focus:ring-indigo-500" />
      </div>
      <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div>
          <label for="edit-role" class="block text-sm font-medium text-slate-700">{{ t('admin.fields.role') }}</label>
          <select v-model.number="role" id="edit-role"
            class="mt-1 block w-full rounded-lg border-slate-300 text-sm shadow-2xs focus:border-indigo-500 focus:ring-indigo-500">
            <option :value="0">{{ t('roles.member') }}</option>
            <option :value="3">{{ t('roles.external') }}</option>
            <option v-if="profileStore.isSystemAdmin" :value="2">{{ t('roles.tenantAdmin') }}</option>
            <option v-if="profileStore.isSystemAdmin" :value="1">{{ t('roles.systemAdmin') }}</option>
          </select>
        </div>
        <div>
          <label for="edit-grp" class="block text-sm font-medium text-slate-700">{{ t('admin.fields.group') }}</label>
          <select v-model="grp" id="edit-grp"
            class="mt-1 block w-full rounded-lg border-slate-300 text-sm shadow-2xs focus:border-indigo-500 focus:ring-indigo-500">
            <option v-for="group in availableGroups" :key="group.guid" :value="group.name">
              {{ group.name }}
            </option>
          </select>
        </div>
      </div>
      <div v-if="profileStore.isSystemAdmin && tenants.length > 0">
        <label for="edit-tenant" class="block text-sm font-medium text-slate-700">{{ t('admin.fields.tenant') }}</label>
        <select v-model="teamGuid" id="edit-tenant"
          class="mt-1 block w-full rounded-lg border-slate-300 text-sm shadow-2xs focus:border-indigo-500 focus:ring-indigo-500">
          <option v-for="ten in tenants" :key="ten.guid" :value="ten.guid">
            {{ ten.name }}
          </option>
        </select>
      </div>
    </div>
  </Modal>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { t } from '@/i18n'
import { Group } from '@/api'
import Modal from '@/components/Modal.vue'
import { apiRequest } from '@/utilities/http'
import { ROLE_SYSTEM_ADMIN, useProfileStore } from '@/stores/profileStore'
import type { ConsoleUserRow } from './UsersCard.vue'

interface TenantOpt {
  guid: string
  name: string
}

const profileStore = useProfileStore()
const name = ref('')
const password = ref('')
const confirm_password = ref('')
const email = ref('')
const note = ref('')
const role = ref(0)
const grp = ref('')
const teamGuid = ref('')
const groups = ref<Group[]>([])
const tenants = ref<TenantOpt[]>([])

const emit = defineEmits(['update_user_close', 'user_updated'])
const props = withDefaults(
  defineProps<{
    username: string
    uuid: string
    initialUser?: ConsoleUserRow | null
  }>(),
  { username: '', uuid: '', initialUser: null },
)

const availableGroups = computed(() => {
  if (!profileStore.isSystemAdmin || !teamGuid.value) return groups.value
  const ten = tenants.value.find((x) => x.guid === teamGuid.value)
  if (!ten) return groups.value
  const matched = groups.value.filter((g) => g.team === ten.name)
  return matched.length > 0 ? matched : groups.value
})

onMounted(async () => {
  if (props.initialUser) {
    name.value = props.initialUser.name
    email.value = props.initialUser.email
    note.value = props.initialUser.note ?? ''
    role.value =
      typeof props.initialUser.role === 'number'
        ? props.initialUser.role
        : props.initialUser.is_admin
          ? ROLE_SYSTEM_ADMIN
          : 0
    grp.value = props.initialUser.group_name
    teamGuid.value = props.initialUser.team_guid ?? ''
  } else {
    name.value = props.username
  }

  try {
    const gRes = await apiRequest<{ data: Group[] }>('get', '/api/groups?current=1&pageSize=1000')
    groups.value = gRes.data.data ?? []
    if (!grp.value && groups.value.length > 0) {
      grp.value = groups.value[0].name
    }
  } catch {
    groups.value = []
  }

  if (profileStore.isSystemAdmin) {
    try {
      const tRes = await apiRequest<{ data: TenantOpt[] }>('get', '/api/admin/tenants')
      tenants.value = tRes.data.data ?? []
    } catch {
      tenants.value = []
    }
  }
})

async function updateUser(): Promise<void> {
  if (password.value !== confirm_password.value) {
    alert(t('admin.users.mismatch'))
    return
  }
  try {
    const res = await apiRequest<{ msg: string }>('put', '/api/user', {
      data: {
        uuid: props.uuid,
        name: name.value,
        password: password.value || undefined,
        'confirm-password': confirm_password.value || undefined,
        email: email.value,
        note: note.value,
        is_admin: role.value === ROLE_SYSTEM_ADMIN,
        role: role.value,
        group_name: grp.value || undefined,
        team_guid: profileStore.isSystemAdmin && teamGuid.value ? teamGuid.value : undefined,
      },
    })
    if (res.status === 200 && res.data.msg === 'success') {
      emit('user_updated')
      closeModal()
    } else {
      alert(t('admin.users.updateFailed'))
    }
  } catch {
    alert(t('admin.users.updateFailed'))
  }
}

function closeModal(): void {
  emit('update_user_close')
}
</script>
