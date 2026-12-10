<!--
=========================================================
* Modern AddressBook card:
* - Personal Address Book has NO empty Actions menu.
* - Shared Address Books expose management actions only for Admins / Tenant Admins.
=========================================================
-->
<template>
  <div :class="props.class">
    <section class="overflow-hidden rounded-xl border border-slate-200/80 bg-white shadow-2xs">
      <!-- Card Header -->
      <div class="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 px-5 py-4">
        <div class="flex items-center gap-2.5 min-w-0">
          <h3 class="truncate text-sm font-semibold text-slate-900">{{ name }}</h3>
          <span
            :class="[
              isPersonal ? 'bg-slate-100 text-slate-600' : 'bg-indigo-50 text-indigo-700',
              'inline-flex shrink-0 items-center rounded-full px-2 py-0.5 text-[11px] font-medium',
            ]"
          >
            {{ peers.length }}
          </span>
        </div>

        <!-- Shared AB management buttons (never shown on Personal AB or for non-admins) -->
        <div v-if="!props.isPersonal && canManage" class="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            @click="isViewRulesVisible = true"
            class="rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            {{ t('admin.ab.viewRules') }}
          </button>
          <button
            type="button"
            @click="isAddRulesVisible = true"
            class="rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            {{ t('admin.ab.addRule') }}
          </button>
          <button
            type="button"
            @click="isEditNameVisible = true"
            class="rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            {{ t('admin.ab.edit') }}
          </button>
          <button
            type="button"
            @click="deleteAddressBook"
            class="rounded-md border border-red-200 bg-white px-2.5 py-1 text-xs font-medium text-red-600 hover:bg-red-50"
          >
            {{ t('admin.ab.delete') }}
          </button>
        </div>
      </div>

      <!-- Empty state -->
      <div v-if="peers.length === 0" class="px-5 py-6 text-sm text-slate-400">
        {{ t('devices.empty') }}
      </div>

      <!-- Peers table -->
      <div v-else class="overflow-x-auto">
        <table class="w-full whitespace-nowrap text-left text-sm">
          <thead class="bg-slate-50 text-xs font-medium uppercase tracking-wider text-slate-500">
            <tr>
              <th class="px-5 py-3">{{ t('admin.fields.id') }}</th>
              <th class="px-4 py-3">{{ t('admin.fields.alias') }}</th>
              <th class="px-4 py-3">{{ t('admin.fields.hostname') }}</th>
              <th class="px-4 py-3">{{ t('admin.fields.login') }}</th>
              <th class="px-4 py-3">{{ t('admin.fields.platform') }}</th>
              <th class="px-4 py-3">{{ t('admin.fields.username') }}</th>
              <th class="px-5 py-3 text-right">{{ t('devices.actions') }}</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-slate-100">
            <tr v-for="peer in peers" :key="peer.id" class="hover:bg-slate-50/70 transition-colors">
              <td class="px-5 py-3"><ClipboardButton>{{ peer.id }}</ClipboardButton></td>
              <td class="px-4 py-3 font-medium text-slate-900">{{ peer.alias || '—' }}</td>
              <td class="px-4 py-3 text-slate-600">{{ peer.hostname || '—' }}</td>
              <td class="px-4 py-3 text-slate-600">{{ peer.login_name || '—' }}</td>
              <td class="px-4 py-3 text-slate-600">{{ peer.platform || '—' }}</td>
              <td class="px-4 py-3 text-slate-600">{{ peer.username || '—' }}</td>
              <td class="px-5 py-3 text-right">
                <ConnectButtons :device-id="peer.id" :device-name="peer.alias || peer.hostname || undefined" />
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <ViewRules
      v-if="isViewRulesVisible"
      :ab="props.ab"
      @viewRulesOK="isViewRulesVisible = false"
      @viewRulesCancel="isViewRulesVisible = false"
    />
    <AddRule
      v-if="isAddRulesVisible"
      :ab="props.ab"
      @addRuleOK="isAddRulesVisible = false"
      @add-rule-cancel="isAddRulesVisible = false"
    />
    <EditAddressBook
      v-if="isEditNameVisible"
      :uuid="props.ab"
      @update_ab_edit_close="isEditNameVisible = false"
      @ab_updated="abUpdated()"
    />
  </div>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { t } from '@/i18n'
import { AbPeer, AddressBookApi } from '@/api'
import ViewRules from '@/components/ViewRules.vue'
import AddRule from '@/components/AddRule.vue'
import ClipboardButton from '@/components/ClipboardButton.vue'
import ConnectButtons from '@/components/ConnectButtons.vue'
import EditAddressBook from '@/components/EditAddressBook.vue'
import { useUserStore } from '@/stores/sctgDeskStore'
import { useProfileStore } from '@/stores/profileStore'

const profileStore = useProfileStore()
const canManage = computed(() => profileStore.isAdminOrTenantAdmin)

const isViewRulesVisible = ref(false)
const isAddRulesVisible = ref(false)
const isEditNameVisible = ref(false)

const emit = defineEmits(['need-refresh'])

const props = withDefaults(
  defineProps<{
    class?: string
    name: string
    ab: string
    peers: AbPeer[]
    isPersonal: boolean
  }>(),
  {
    name: '',
    ab: '',
    peers: () => [],
    isPersonal: false,
  },
)

function abUpdated(): void {
  isEditNameVisible.value = false
  emit('need-refresh')
}

function deleteAddressBook(): void {
  if (confirm(t('admin.ab.confirmDelete'))) {
    const abApi = new AddressBookApi(useUserStore().api_configuration)
    abApi.abSharedDelete([props.ab]).then(() => {
      emit('need-refresh')
    })
  }
}
</script>
