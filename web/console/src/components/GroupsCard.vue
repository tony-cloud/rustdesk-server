<!--
=========================================================
* Modern Groups view (System Admin & Tenant Admin).
=========================================================
-->
<template>
  <section class="space-y-4">
    <div v-if="profileStore.isAdminOrTenantAdmin" class="flex justify-end">
      <button
        type="button"
        @click="bModalAddGroup = true"
        class="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-sm font-medium text-white shadow-2xs hover:bg-indigo-500 transition-colors"
      >
        <PlusIcon class="h-4 w-4" />
        {{ t('admin.groups.add') }}
      </button>
    </div>

    <div class="overflow-hidden rounded-xl border border-slate-200/80 bg-white shadow-2xs">
      <div class="overflow-x-auto">
        <table class="w-full whitespace-nowrap text-left text-sm">
          <thead class="bg-slate-50 text-xs font-medium uppercase tracking-wider text-slate-500">
            <tr>
              <th class="px-5 py-3">{{ t('admin.fields.name') }}</th>
              <th v-if="profileStore.isSystemAdmin" class="px-4 py-3">{{ t('admin.fields.tenant') }}</th>
              <th class="px-4 py-3">{{ t('admin.groups.canConnectTo') }}</th>
              <th class="px-4 py-3">{{ t('admin.fields.note') }}</th>
              <th v-if="profileStore.isAdminOrTenantAdmin" class="px-5 py-3 text-right">{{ t('common.actions') }}</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-slate-100">
            <tr v-for="group in groups" :key="group.guid" class="hover:bg-slate-50/70 transition-colors">
              <td class="px-5 py-3.5">
                <div class="font-medium text-slate-900">{{ group.name }}</div>
                <div class="mt-0.5"><ClipboardButton>{{ group.guid }}</ClipboardButton></div>
              </td>
              <td v-if="profileStore.isSystemAdmin" class="px-4 py-3.5 text-slate-600">
                {{ group.team || 'Default' }}
              </td>
              <td class="px-4 py-3.5">
                <div v-if="group.access_to && group.access_to.length > 0" class="flex flex-wrap gap-1">
                  <span
                    v-for="dst in group.access_to"
                    :key="dst"
                    class="rounded-md bg-slate-100 px-2 py-0.5 text-xs text-slate-700"
                  >
                    {{ dst }}
                  </span>
                </div>
                <span v-else class="text-slate-400">—</span>
              </td>
              <td class="px-4 py-3.5 max-w-xs truncate text-slate-500">{{ group.note || '—' }}</td>
              <td v-if="profileStore.isAdminOrTenantAdmin" class="px-5 py-3.5 text-right">
                <div class="inline-flex items-center gap-1.5">
                  <button
                    type="button"
                    @click="toggleEditGroup(group.guid)"
                    class="rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    {{ t('common.edit') }}
                  </button>
                  <button
                    type="button"
                    @click="deleteGroup(group.guid)"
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

    <AddGroup
      v-if="bModalAddGroup"
      @add_group_close="bModalAddGroup = false"
      @group_added="refreshGroups(); bModalAddGroup = false"
    />
    <EditGroup
      v-if="bModalEditGroup"
      @edit_group_close="bModalEditGroup = false"
      @group_updated="refreshGroups(); bModalEditGroup = false"
      :uuid="uuid"
    />
  </section>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { PlusIcon } from '@heroicons/vue/24/outline'
import { t } from '@/i18n'
import { Group, GroupApi } from '@/api'
import { getGroups } from '@/utilities/api'
import AddGroup from './AddGroup.vue'
import EditGroup from './EditGroup.vue'
import ClipboardButton from './ClipboardButton.vue'
import { useUserStore } from '@/stores/sctgDeskStore'
import { useProfileStore } from '@/stores/profileStore'

const profileStore = useProfileStore()
const bModalAddGroup = ref(false)
const bModalEditGroup = ref(false)
const uuid = ref('')
const groups = ref<Group[]>([])

function refreshGroups(): void {
  getGroups().then((list) => {
    groups.value = list
  })
}

function deleteGroup(groupGuid: string): void {
  if (confirm(t('admin.groups.confirmDelete'))) {
    const groupApi = new GroupApi(useUserStore().api_configuration)
    groupApi.groupDelete([], groupGuid).then(() => {
      refreshGroups()
    })
  }
}

function toggleEditGroup(groupGuid: string): void {
  uuid.value = groupGuid
  bModalEditGroup.value = true
}

onMounted(refreshGroups)
</script>
