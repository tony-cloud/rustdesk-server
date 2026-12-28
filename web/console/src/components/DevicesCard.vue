<!--
=========================================================
* Modern Devices view with real online/offline status badges,
* web client quick-connect, config template assignment, and device access grants.
=========================================================
-->
<template>
  <section aria-labelledby="devices-title" class="space-y-4">
    <h2 id="devices-title" class="sr-only">{{ t('nav.devices') }}</h2>

    <!-- Toolbar -->
    <div class="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200/80 bg-white p-4 shadow-2xs">
      <div class="flex flex-wrap items-center gap-3 flex-1 min-w-0">
        <div class="relative flex-1 min-w-[220px] max-w-md">
          <MagnifyingGlassIcon class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input
            id="device-search"
            v-model="search"
            type="search"
            class="block w-full rounded-lg border-slate-200 bg-slate-50/70 pl-9 pr-3 py-1.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-indigo-500 focus:bg-white focus:ring-indigo-500"
            :placeholder="t('devices.searchPlaceholder')"
          />
        </div>

        <!-- Status Filter Pills -->
        <div class="inline-flex rounded-lg border border-slate-200 bg-slate-50 p-0.5 text-xs font-medium">
          <button
            type="button"
            @click="statusFilter = 'all'"
            :class="[statusFilter === 'all' ? 'bg-white text-slate-900 shadow-2xs' : 'text-slate-600 hover:text-slate-900', 'rounded-md px-2.5 py-1']"
          >
            {{ t('devices.allStatuses') }} ({{ peers.length }})
          </button>
          <button
            type="button"
            @click="statusFilter = 'online'"
            :class="[statusFilter === 'online' ? 'bg-white text-emerald-700 shadow-2xs' : 'text-slate-600 hover:text-slate-900', 'rounded-md px-2.5 py-1']"
          >
            {{ t('devices.onlineOnly') }} ({{ onlineCount }})
          </button>
          <button
            type="button"
            @click="statusFilter = 'offline'"
            :class="[statusFilter === 'offline' ? 'bg-white text-slate-900 shadow-2xs' : 'text-slate-600 hover:text-slate-900', 'rounded-md px-2.5 py-1']"
          >
            {{ t('devices.offlineOnly') }} ({{ peers.length - onlineCount }})
          </button>
        </div>
        <label v-if="profileStore.isSystemAdmin" class="inline-flex items-center gap-2 text-xs font-medium text-slate-700">
          <input v-model="pendingOnly" type="checkbox" class="rounded border-slate-300 text-indigo-600 focus:ring-indigo-500" />
          {{ t('devices.pendingIds', { count: pendingCount }) }}
        </label>
      </div>

      <div class="flex items-center gap-2">
        <button
          type="button"
          :disabled="loading || deleting"
          @click="loadPeers"
          class="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-sm font-medium text-slate-700 shadow-2xs hover:bg-slate-50 disabled:opacity-50"
        >
          <ArrowPathIcon :class="[loading ? 'animate-spin' : '', 'h-4 w-4 text-slate-500']" />
          {{ t('devices.refresh') }}
        </button>
        <button
          v-if="webClientAvailable()"
          type="button"
          @click="openWebClient()"
          class="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-1.5 text-sm font-medium text-white shadow-2xs hover:bg-indigo-500"
        >
          <GlobeAltIcon class="h-4 w-4" />
          {{ t('devices.openWebClient') }}
        </button>
      </div>
    </div>

    <p
      v-if="statusMessage"
      role="status"
      :class="statusFailed ? 'border-red-200 bg-red-50 text-red-700' : 'border-emerald-200 bg-emerald-50 text-emerald-700'"
      class="rounded-lg border px-4 py-2.5 text-sm"
    >
      {{ statusMessage }}
    </p>

    <!-- Table Card -->
    <div :aria-busy="loading" class="overflow-hidden rounded-xl border border-slate-200/80 bg-white shadow-2xs">
      <div v-if="loading" role="status" class="p-10 text-center text-sm text-slate-500">
        {{ t('devices.loading') }}
      </div>
      <div v-else-if="loadFailed" role="alert" class="p-10 text-center text-sm text-red-600">
        {{ t('devices.loadFailed') }}
      </div>
      <div v-else-if="visiblePeers.length === 0" role="status" class="p-10 text-center text-sm text-slate-500">
        {{ t(peers.length === 0 ? 'devices.empty' : 'devices.noMatches') }}
      </div>
      <div v-else class="overflow-x-auto" tabindex="0" role="region" aria-labelledby="devices-title">
        <table class="w-full whitespace-nowrap text-left text-sm">
          <thead class="bg-slate-50 text-xs font-medium uppercase tracking-wider text-slate-500">
            <tr>
              <th scope="col" class="px-5 py-3">{{ t('devices.id') }}</th>
              <th scope="col" class="px-4 py-3">{{ t('devices.status') }}</th>
              <th scope="col" class="px-4 py-3">{{ t('devices.username') }}</th>
              <th scope="col" class="px-4 py-3">{{ t('devices.os') }}</th>
              <th scope="col" class="px-4 py-3">{{ t('devices.ip') }}</th>
              <th v-if="profileStore.isSystemAdmin" scope="col" class="px-4 py-3">{{ t('devices.tenant') }}</th>
              <th v-if="profileStore.isAdminOrTenantAdmin" scope="col" class="px-4 py-3">{{ t('devices.template') }}</th>
              <th scope="col" class="px-5 py-3 text-right">{{ t('devices.actions') }}</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-slate-100">
            <tr v-for="peer in visiblePeers" :key="peer.guid" class="hover:bg-slate-50/70 transition-colors">
              <td class="px-5 py-3.5">
                <div class="font-medium text-slate-900">{{ peer.info?.hostname || peer.id }}</div>
                <div class="mt-0.5"><ClipboardButton>{{ peer.id }}</ClipboardButton></div>
              </td>
              <td class="px-4 py-3.5">
                <span
                  :class="[
                    peer.online
                      ? 'bg-emerald-50 text-emerald-700 ring-emerald-600/20'
                      : 'bg-slate-100 text-slate-600 ring-slate-500/20',
                    'inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset',
                  ]"
                >
                  <span
                    :class="[peer.online ? 'bg-emerald-500' : 'bg-slate-400', 'h-1.5 w-1.5 rounded-full']"
                  />
                  {{ peer.online ? t('devices.online') : t('devices.offline') }}
                </span>
                <div v-if="pendingLabels.has(peer.id)" class="mt-1">
                  <span class="inline-flex rounded-full bg-amber-50 px-2.5 py-0.5 text-xs font-medium text-amber-800">
                    {{ pendingLabels.get(peer.id) }}
                  </span>
                </div>
                <div class="mt-1 text-xs tabular-nums text-slate-400">
                  {{ formatLastSeen(peer.last_online) }}
                </div>
              </td>
              <td class="px-4 py-3.5 text-slate-600">{{ peer.info?.username || '—' }}</td>
              <td class="px-4 py-3.5">
                <div class="text-slate-700">{{ peer.info?.os || '—' }}</div>
                <div v-if="peer.info?.cpu" class="max-w-[180px] truncate text-xs text-slate-400" :title="peer.info.cpu">
                  {{ peer.info.cpu }}
                </div>
              </td>
              <td class="px-4 py-3.5">
                <IpAddressCell :ip="peer.info?.ip" :version="peer.info?.version" />
              </td>
              <td v-if="profileStore.isSystemAdmin" class="px-4 py-3.5">
                <span class="inline-flex rounded-md bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-700">
                  {{ peer.team_name || t('devices.unassigned') }}
                </span>
              </td>
              <td v-if="profileStore.isAdminOrTenantAdmin" class="px-4 py-3.5">
                <select
                  v-if="policyDeviceFor(peer)"
                  :value="policyDeviceFor(peer)?.template_id ?? ''"
                  :disabled="loading || deleting || savingTemplateGuid === policyDeviceFor(peer)?.guid"
                  :aria-label="t('devices.templateFor', { name: peer.info?.hostname || peer.id })"
                  class="rounded-lg border-slate-200 bg-white py-1 text-xs text-slate-900 focus:border-indigo-500 focus:ring-indigo-500"
                  @change="changePeerTemplate(peer, $event)"
                >
                  <option value="">{{ t('devices.defaultTemplate', { name: defaultTemplateName }) }}</option>
                  <option v-for="tpl in templates" :key="tpl.id" :value="tpl.id">
                    {{ tpl.name }}{{ tpl.is_default ? ' (Default)' : '' }}
                  </option>
                </select>
                <span v-else class="text-slate-300">—</span>
              </td>
              <td class="px-5 py-3.5 text-right">
                <div class="inline-flex items-center gap-2">
                  <ConnectButtons :device-id="peer.id" :device-name="peer.info?.hostname" :show-labels="true" />
                  <button
                    v-if="profileStore.loaded && profileStore.isAdminOrTenantAdmin && peer.managed_password_status === 'active'"
                    type="button"
                    aria-haspopup="dialog"
                    :aria-label="t('devices.revealPasswordFor', { id: peer.id })"
                    @click="passwordPeer = peer"
                    class="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    {{ t('devices.revealPassword') }}
                  </button>
                  <span
                    v-else-if="profileStore.loaded && profileStore.isSystemAdmin && (peer.managed_password_status === 'unbound' || peer.managed_password_status === 'not_issued')"
                    :title="t(peer.managed_password_status === 'unbound' ? 'devices.passwordUnboundHint' : 'devices.passwordNotIssuedHint')"
                    class="inline-flex rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs font-medium text-slate-500"
                  >
                    {{ t(peer.managed_password_status === 'unbound' ? 'devices.passwordUnbound' : 'devices.passwordNotIssued') }}
                  </span>
                  <span
                    v-else-if="profileStore.loaded && profileStore.isSystemAdmin && peer.managed_password_status === 'pending'"
                    :title="t('devices.passwordPendingHint')"
                    class="inline-flex rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs font-medium text-slate-500"
                  >
                    {{ t('devices.passwordPending') }}
                  </span>
                  <span
                    v-else-if="profileStore.loaded && profileStore.isSystemAdmin && peer.managed_password_status === 'expired'"
                    :title="t('devices.passwordExpiredHint')"
                    class="inline-flex rounded-lg border border-amber-200 bg-amber-50 px-2.5 py-1.5 text-xs font-medium text-amber-700"
                  >
                    {{ t('devices.passwordExpired') }}
                  </span>
                  <button
                    v-if="profileStore.isAdminOrTenantAdmin"
                    type="button"
                    @click="openGrantsModal(peer)"
                    class="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    {{ t('devices.shareDevice') }}
                  </button>
                  <button
                    v-if="profileStore.isSystemAdmin"
                    type="button"
                    :disabled="loading || deleting"
                    @click="toDelete = peer"
                    class="rounded-lg border border-red-200 bg-white px-2.5 py-1.5 text-xs font-medium text-red-600 hover:bg-red-50 disabled:opacity-50"
                  >
                    {{ t('devices.delete') }}
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <DevicePasswordDialog
      v-if="passwordPeer"
      :key="passwordPeer.guid"
      :peer="passwordPeer"
      @close="passwordPeer = null"
    />

    <!-- Device Grants Modal (for External users & Shared ABs) -->
    <Modal
      v-if="grantPeer"
      :title="t('devices.grantsTitle')"
      :okLabel="t('common.close')"
      @modalOk="grantPeer = null"
      @modalCancel="grantPeer = null"
    >
      <div class="space-y-4">
        <p class="text-xs text-slate-500">
          {{ t('devices.grantsHint', { device: grantPeer.info?.hostname || grantPeer.id }) }}
        </p>

        <div class="flex flex-wrap items-end gap-2">
          <div class="flex-1 min-w-[180px]">
            <label class="block text-xs font-medium text-slate-700">{{ t('devices.grantUser') }}</label>
            <select
              v-model="selectedGrantUser"
              class="mt-1 block w-full rounded-lg border-slate-300 text-xs focus:border-indigo-500 focus:ring-indigo-500"
            >
              <option value="">—</option>
              <option v-for="u in grantableUsers" :key="u.guid" :value="u.guid">
                {{ u.name }} ({{ u.role === 3 ? t('roles.external') : u.group_name }})
              </option>
            </select>
          </div>
          <button
            type="button"
            :disabled="!selectedGrantUser"
            @click="addGrant('user')"
            class="rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-40"
          >
            {{ t('devices.addGrant') }}
          </button>
        </div>

        <div class="border-t border-slate-100 pt-3">
          <p v-if="grants.length === 0" class="text-xs text-slate-400">{{ t('devices.noGrants') }}</p>
          <ul v-else class="divide-y divide-slate-100">
            <li v-for="g in grants" :key="g.id" class="flex items-center justify-between py-2 text-xs">
              <span class="font-medium text-slate-700">
                {{ g.user_name ? `${t('admin.fields.user')}: ${g.user_name}` : `${t('nav.addressBooks')}: ${g.ab_name}` }}
              </span>
              <button type="button" @click="removeGrant(g.id)" class="text-red-600 hover:underline">
                {{ t('common.delete') }}
              </button>
            </li>
          </ul>
        </div>
      </div>
    </Modal>

    <!-- Delete Confirm Modal -->
    <Modal
      v-if="toDelete"
      :title="t('devices.deleteTitle')"
      :okLabel="t('devices.delete')"
      @modalOk="deletePeer"
      @modalCancel="toDelete = null"
    >
      <p class="text-sm text-slate-700">
        {{ t('devices.confirmDelete', { device: toDelete.info?.hostname || toDelete.id, id: toDelete.id }) }}
      </p>
    </Modal>
  </section>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { ArrowPathIcon, GlobeAltIcon, MagnifyingGlassIcon } from '@heroicons/vue/24/outline'
import { t } from '@/i18n'
import { formatLastSeen } from '@/utilities/dateTime'
import { useProfileStore } from '@/stores/profileStore'
import ClipboardButton from '@/components/ClipboardButton.vue'
import IpAddressCell from '@/components/IpAddressCell.vue'
import DevicePasswordDialog from '@/components/DevicePasswordDialog.vue'
import Modal from '@/components/Modal.vue'
import ConnectButtons from '@/components/ConnectButtons.vue'
import { apiRequest } from '@/utilities/http'
import {
  formatIpGeoLabel,
  getIpGeo,
  lookupIpGeo,
  normalizeIp,
} from '@/utilities/ip'
import { openWebClient, webClientAvailable } from '@/utilities/webclient'
import {
  devicePath,
  request as policyRequest,
  showError as policyShowError,
  type Device as PolicyDevice,
  type Template,
} from '@/components/policy/policy'

interface PeerRow {
  guid: string
  id: string
  status: number
  online?: boolean
  last_online: string
  team_guid?: string
  team_name?: string
  managed_password_status?: 'active' | 'unbound' | 'not_issued' | 'pending' | 'expired'
  info?: {
    hostname?: string
    username?: string
    os?: string
    ip?: string
    cpu?: string
    version?: string
  }
}

interface PeerGrant {
  id: string
  peer_guid: string
  user_guid?: string
  user_name?: string
  ab_guid?: string
  ab_name?: string
}

interface UserOption {
  guid: string
  name: string
  group_name: string
  role?: number
}

const profileStore = useProfileStore()
const peers = ref<PeerRow[]>([])
const search = ref('')
const statusFilter = ref<'all' | 'online' | 'offline'>('all')
const pendingOnly = ref(false)
const loading = ref(true)
const loadFailed = ref(false)

const templates = ref<Template[]>([])
const policyDevices = ref<PolicyDevice[]>([])
const policyRevision = ref('')
const savingTemplateGuid = ref<string | null>(null)
const defaultTemplateName = computed(
  () => templates.value.find((item) => item.is_default)?.name ?? 'Default',
)

const toDelete = ref<PeerRow | null>(null)
const deleting = ref(false)
const statusMessage = ref('')
const statusFailed = ref(false)

const passwordPeer = ref<PeerRow | null>(null)
const grantPeer = ref<PeerRow | null>(null)
const grants = ref<PeerGrant[]>([])
const grantableUsers = ref<UserOption[]>([])
const selectedGrantUser = ref('')

const onlineCount = computed(() => peers.value.filter((p) => !!p.online).length)
const pendingLabels = computed(() => {
  const labels = new Map<string, string>()
  if (!profileStore.isSystemAdmin) return labels
  for (const device of policyDevices.value) {
    if (!device.pending_approval) continue
    if (device.aliases?.length && (device.pending_shared || !device.pending_peer_ids?.length)) {
      // A legacy request only identifies the shared device.
      for (const peer of device.aliases) labels.set(peer.id, t('devices.pendingShared'))
    } else if (device.peer_id && !device.pending_peer_ids?.length) {
      labels.set(device.peer_id, t('devices.pendingApproval'))
    }
    for (const id of device.pending_peer_ids ?? []) labels.set(id, t('devices.pendingApproval'))
  }
  return labels
})
const pendingCount = computed(() => peers.value.filter(peer => pendingLabels.value.has(peer.id)).length)

const visiblePeers = computed(() => {
  const query = search.value.trim().toLowerCase()
  return peers.value.filter((peer) => {
    if (statusFilter.value === 'online' && !peer.online) return false
    if (statusFilter.value === 'offline' && peer.online) return false
    if (pendingOnly.value && !pendingLabels.value.has(peer.id)) return false
    if (!query) return true
    return [
      peer.id,
      peer.online ? 'online' : 'offline',
      peer.info?.hostname,
      peer.info?.username,
      peer.info?.os,
      normalizeIp(peer.info?.ip),
      peerGeoLabel(peer.info?.ip),
      peer.team_name,
    ].some((value) => String(value ?? '').toLowerCase().includes(query))
  })
})

function peerGeoLabel(raw?: string | null): string {
  return formatIpGeoLabel(getIpGeo(raw), t('ipgeo.lan'))
}

function policyDeviceFor(peer: PeerRow): PolicyDevice | undefined {
  return policyDevices.value.find(
    (d) => (d.peer_guid && d.peer_guid === peer.guid) || (d.peer_id && d.peer_id === peer.id),
  )
}

async function loadPolicyTargets(): Promise<void> {
  if (!profileStore.isAdminOrTenantAdmin) return
  try {
    const [templateReply, deviceReply] = await Promise.all([
      policyRequest<{ revision: string; templates: Template[] }>('get', '/templates'),
      policyRequest<{ revision: string; devices: PolicyDevice[] }>('get', '/devices'),
    ])
    templates.value = templateReply.templates
    policyDevices.value = deviceReply.devices
    policyRevision.value = deviceReply.revision
  } catch {
    // Policy endpoints are optional.
  }
}

async function loadPeers(): Promise<void> {
  loading.value = true
  loadFailed.value = false
  try {
    const response = await apiRequest<{ msg: string; data: PeerRow[] }>('get', '/api/peers')
    if (response.data.msg !== 'success' || !Array.isArray(response.data.data)) {
      throw new Error('Invalid devices response')
    }
    peers.value = response.data.data
    void lookupIpGeo(peers.value.map((p) => p.info?.ip))
    await loadPolicyTargets()
  } catch {
    loadFailed.value = true
  } finally {
    loading.value = false
  }
}

async function changePeerTemplate(peer: PeerRow, event: Event): Promise<void> {
  const select = event.target as HTMLSelectElement
  const device = policyDeviceFor(peer)
  if (!device) return
  const nextTemplateId = select.value || null
  savingTemplateGuid.value = device.guid
  statusMessage.value = ''
  statusFailed.value = false
  try {
    await policyRequest('put', `${devicePath(device.guid)}/template`, {
      base_revision: policyRevision.value,
      template_id: nextTemplateId,
    })
    await loadPolicyTargets()
    statusMessage.value = t('devices.templateSaved', { id: peer.info?.hostname || peer.id })
  } catch (reason) {
    statusFailed.value = true
    statusMessage.value = policyShowError(reason) || t('devices.templateFailed')
    select.value = device.template_id ?? ''
    await loadPolicyTargets()
  } finally {
    savingTemplateGuid.value = null
  }
}

async function openGrantsModal(peer: PeerRow): Promise<void> {
  grantPeer.value = peer
  selectedGrantUser.value = ''
  grants.value = []
  try {
    const [grantsRes, usersRes] = await Promise.all([
      apiRequest<{ data: PeerGrant[] }>('get', `/api/admin/peers/${encodeURIComponent(peer.guid)}/grants`),
      apiRequest<{ data: UserOption[] }>('get', '/api/user-list?current=1&pageSize=200'),
    ])
    grants.value = grantsRes.data.data ?? []
    grantableUsers.value = usersRes.data.data ?? []
  } catch {
    statusFailed.value = true
    statusMessage.value = t('devices.grantFailed')
  }
}

async function addGrant(kind: 'user'): Promise<void> {
  if (!grantPeer.value || kind !== 'user' || !selectedGrantUser.value) return
  try {
    await apiRequest('post', `/api/admin/peers/${encodeURIComponent(grantPeer.value.guid)}/grants`, {
      data: { user_guid: selectedGrantUser.value },
    })
    selectedGrantUser.value = ''
    const res = await apiRequest<{ data: PeerGrant[] }>(
      'get',
      `/api/admin/peers/${encodeURIComponent(grantPeer.value.guid)}/grants`,
    )
    grants.value = res.data.data ?? []
    statusFailed.value = false
    statusMessage.value = t('devices.grantAdded')
  } catch {
    statusFailed.value = true
    statusMessage.value = t('devices.grantFailed')
  }
}

async function removeGrant(grantId: string): Promise<void> {
  if (!grantPeer.value) return
  try {
    await apiRequest(
      'delete',
      `/api/admin/peers/${encodeURIComponent(grantPeer.value.guid)}/grants/${encodeURIComponent(grantId)}`,
    )
    grants.value = grants.value.filter((g) => g.id !== grantId)
    statusFailed.value = false
    statusMessage.value = t('devices.grantRemoved')
  } catch {
    statusFailed.value = true
    statusMessage.value = t('devices.grantFailed')
  }
}

async function deletePeer(): Promise<void> {
  const peer = toDelete.value
  toDelete.value = null
  if (!peer) return
  deleting.value = true
  try {
    await apiRequest('delete', `/api/peers/${encodeURIComponent(peer.id)}`)
    peers.value = peers.value.filter((p) => p.id !== peer.id)
    statusFailed.value = false
    statusMessage.value = t('devices.deleted', { id: peer.id })
  } catch {
    statusFailed.value = true
    statusMessage.value = t('devices.deleteFailed')
  } finally {
    deleting.value = false
  }
}

onMounted(loadPeers)
</script>
