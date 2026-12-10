<!--
=========================================================
* Add User modal with 4-tier role & tenant selection.
=========================================================
-->
<template>
  <Modal @modalOk="addUser()" @modalCancel="closeModal()" :okLabel="t('common.add')" :title="t('admin.users.add')">
    <div class="space-y-3.5">
      <div>
        <label for="add-name" class="block text-sm font-medium text-slate-700">{{ t('admin.fields.username') }}</label>
        <input v-model="name" id="add-name" type="text" required
          class="mt-1 block w-full rounded-lg border-slate-300 text-sm shadow-2xs focus:border-indigo-500 focus:ring-indigo-500" />
      </div>
      <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div>
          <label for="add-password" class="block text-sm font-medium text-slate-700">{{ t('admin.fields.password') }}</label>
          <input v-model="password" id="add-password" type="password" required
            class="mt-1 block w-full rounded-lg border-slate-300 text-sm shadow-2xs focus:border-indigo-500 focus:ring-indigo-500" />
        </div>
        <div>
          <label for="add-confirm" class="block text-sm font-medium text-slate-700">{{ t('admin.fields.confirm') }}</label>
          <input v-model="confirm_password" id="add-confirm" type="password" required
            class="mt-1 block w-full rounded-lg border-slate-300 text-sm shadow-2xs focus:border-indigo-500 focus:ring-indigo-500" />
        </div>
      </div>
      <div>
        <label for="add-email" class="block text-sm font-medium text-slate-700">{{ t('admin.fields.email') }}</label>
        <input v-model="email" id="add-email" type="email"
          class="mt-1 block w-full rounded-lg border-slate-300 text-sm shadow-2xs focus:border-indigo-500 focus:ring-indigo-500" />
      </div>
      <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div>
          <label for="add-role" class="block text-sm font-medium text-slate-700">{{ t('admin.fields.role') }}</label>
          <select v-model.number="role" id="add-role"
            class="mt-1 block w-full rounded-lg border-slate-300 text-sm shadow-2xs focus:border-indigo-500 focus:ring-indigo-500">
            <option :value="0">{{ t('roles.member') }}</option>
            <option :value="3">{{ t('roles.external') }}</option>
            <option v-if="profileStore.isSystemAdmin" :value="2">{{ t('roles.tenantAdmin') }}</option>
            <option v-if="profileStore.isSystemAdmin" :value="1">{{ t('roles.systemAdmin') }}</option>
          </select>
        </div>
        <div>
          <label for="add-grp" class="block text-sm font-medium text-slate-700">{{ t('admin.fields.group') }}</label>
          <select v-model="grp" id="add-grp"
            class="mt-1 block w-full rounded-lg border-slate-300 text-sm shadow-2xs focus:border-indigo-500 focus:ring-indigo-500">
            <option v-for="group in availableGroups" :key="group.guid" :value="group.name">
              {{ group.name }}
            </option>
          </select>
        </div>
      </div>
      <div v-if="profileStore.isSystemAdmin && tenants.length > 0">
        <label for="add-tenant" class="block text-sm font-medium text-slate-700">{{ t('admin.fields.tenant') }}</label>
        <select v-model="teamGuid" id="add-tenant"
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
import { computed, onMounted, ref, watch } from 'vue'
import { t } from '@/i18n'
import Modal from '@/components/Modal.vue'
import { Group } from '@/api'
import { apiRequest } from '@/utilities/http'
import { ROLE_SYSTEM_ADMIN, useProfileStore } from '@/stores/profileStore'

interface TenantOpt {
  guid: string
  name: string
  is_default: boolean
}

const profileStore = useProfileStore()
const name = ref('')
const password = ref('')
const confirm_password = ref('')
const email = ref('')
const role = ref(0)
const grp = ref('Default')
const teamGuid = ref(profileStore.teamGuid)
const groups = ref<Group[]>([])
const tenants = ref<TenantOpt[]>([])

const emit = defineEmits(['add_user_close', 'user_added'])

const availableGroups = computed(() => {
  if (!profileStore.isSystemAdmin || !teamGuid.value) return groups.value
  const ten = tenants.value.find((x) => x.guid === teamGuid.value)
  if (!ten) return groups.value
  const matched = groups.value.filter((g) => g.team === ten.name)
  return matched.length > 0 ? matched : groups.value
})

watch(availableGroups, (list) => {
  if (list.length > 0 && !list.some((g) => g.name === grp.value)) {
    grp.value = list[0].name
  }
})

onMounted(async () => {
  try {
    const gRes = await apiRequest<{ data: Group[] }>('get', '/api/groups?current=1&pageSize=1000')
    groups.value = gRes.data.data ?? []
    if (groups.value.length > 0) {
      grp.value = groups.value[0].name
    }
  } catch {
    groups.value = []
  }
  if (profileStore.isSystemAdmin) {
    try {
      const tRes = await apiRequest<{ data: TenantOpt[] }>('get', '/api/admin/tenants')
      tenants.value = tRes.data.data ?? []
      if (!teamGuid.value && tenants.value.length > 0) {
        teamGuid.value = tenants.value[0].guid
      }
    } catch {
      tenants.value = []
    }
  }
})

async function addUser(): Promise<void> {
  if (!name.value.trim() || !password.value || !confirm_password.value) {
    alert(t('admin.users.fillAll'))
    return
  }
  if (password.value !== confirm_password.value) {
    alert(t('admin.users.mismatch'))
    return
  }
  try {
    const res = await apiRequest<{ msg: string }>('post', '/api/user', {
      data: {
        name: name.value.trim(),
        password: password.value,
        'confirm-password': confirm_password.value,
        email: email.value.trim(),
        is_admin: role.value === ROLE_SYSTEM_ADMIN,
        role: role.value,
        group_name: grp.value || 'Default',
        team_guid: profileStore.isSystemAdmin ? teamGuid.value || undefined : undefined,
      },
    })
    if (res.status === 200 && res.data.msg === 'success') {
      emit('user_added')
      closeModal()
    } else {
      alert(t('admin.users.addFailed'))
    }
  } catch {
    alert(t('admin.users.addFailed'))
  }
}

function closeModal(): void {
  emit('add_user_close')
}
</script>
