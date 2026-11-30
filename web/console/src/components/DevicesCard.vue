<!--
=========================================================
* © 2024-2026 Ronan LE MEILLAT for SCTG Development
=========================================================
-->
<template>
  <section aria-labelledby="devices-title" class="space-y-4 bg-white text-gray-900">
    <h2 id="devices-title" class="sr-only">{{ t('nav.devices') }}</h2>
    <div class="flex flex-wrap items-end gap-3">
      <label for="device-search" class="min-w-0 flex-1 basis-52 text-sm font-medium">
        {{ t('devices.search') }}
        <input id="device-search" v-model="search" type="search"
          class="mt-1 block w-full rounded-md border-gray-300 bg-white text-gray-900"
          :placeholder="t('devices.searchPlaceholder')" />
      </label>
      <button type="button" :disabled="loading || deleting" @click="loadPeers"
        class="rounded-md border border-indigo-600 px-4 py-2 text-sm font-medium text-indigo-700 hover:bg-indigo-50 disabled:opacity-50">
        {{ t('devices.refresh') }}
      </button>
      <button v-if="webClientAvailable()" type="button" @click="openWebClient()"
        class="rounded-md bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-500">
        {{ t('devices.openWebClient') }}
      </button>
    </div>

    <div :aria-busy="loading">
      <p v-if="loading" role="status" class="py-3 text-sm text-gray-700">{{ t('devices.loading') }}</p>
      <p v-else-if="loadFailed" role="alert" class="py-3 text-sm text-red-700">
        {{ t('devices.loadFailed') }}
      </p>
      <p v-else-if="visiblePeers.length === 0" role="status" class="py-3 text-sm text-gray-700">
        {{ t(peers.length === 0 ? 'devices.empty' : 'devices.noMatches') }}
      </p>
      <div v-if="visiblePeers.length" class="overflow-x-auto rounded-md border border-gray-200"
        tabindex="0" role="region" aria-labelledby="devices-title">
        <table class="w-full whitespace-nowrap text-left text-sm">
          <thead class="bg-slate-100 text-gray-900">
            <tr>
              <th v-for="column in columns" :key="column" scope="col" class="px-4 py-3 font-semibold">
                {{ t(`devices.${column}`) }}
              </th>
            </tr>
          </thead>
          <tbody class="divide-y divide-gray-200 bg-white text-gray-900">
            <tr v-for="peer in visiblePeers" :key="peer.guid">
              <td class="px-4 py-3">
                <div v-if="peer.info?.hostname" class="font-semibold">{{ peer.info.hostname }}</div>
                <ClipboardButton>{{ peer.id }}</ClipboardButton>
              </td>
              <td class="px-4 py-3">
                <div>{{ peer.status }}</div>
                <div class="text-xs text-gray-600">{{ peer.last_online }}</div>
              </td>
              <td class="px-4 py-3">{{ peer.info?.username }}</td>
              <td class="px-4 py-3">{{ peer.info?.os }}</td>
              <td class="px-4 py-3">{{ peer.info?.ip }}</td>
              <td class="px-4 py-3">{{ peer.info?.cpu }}</td>
              <td class="px-4 py-3">
                <div class="flex items-center gap-2">
                  <ConnectButtons :device-id="peer.id" :device-name="peer.info?.hostname" />
                  <button v-if="isAdmin" type="button" :disabled="loading || deleting" @click="toDelete = peer"
                    class="rounded-md border border-red-600 px-3 py-1.5 font-medium text-red-700 hover:bg-red-600 hover:text-white disabled:opacity-50">
                    {{ t('devices.delete') }}
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <Modal v-if="toDelete" :title="t('devices.deleteTitle')" :okLabel="t('devices.delete')"
      @modalOk="deletePeer" @modalCancel="toDelete = null">
      <p class="text-sm text-gray-700">{{ t('devices.confirmDelete', { device: toDelete.info?.hostname || toDelete.id, id: toDelete.id }) }}</p>
    </Modal>
    <p v-if="deleteMessage" role="status" class="text-sm" :class="deleteFailed ? 'text-red-700' : 'text-green-700'">{{ deleteMessage }}</p>
  </section>
</template>

<script setup lang="ts">
import { Peer, PeerApi } from '@/api'
import { useUserStore } from '@/stores/sctgDeskStore'
import { computed, onMounted, ref } from 'vue'
import { t } from '@/i18n'
import ClipboardButton from '@/components/ClipboardButton.vue'
import Modal from '@/components/Modal.vue'
import ConnectButtons from '@/components/ConnectButtons.vue'
import { apiRequest } from '@/utilities/http'
import { openWebClient, webClientAvailable } from '@/utilities/webclient'

const userStore = useUserStore()
const columns = ['id', 'status', 'username', 'os', 'ip', 'cpu', 'actions']
const peers = ref<Peer[]>([])
const search = ref('')
const loading = ref(true)
const loadFailed = ref(false)
const isAdmin = computed(() => !!userStore.user?.admin)
const toDelete = ref<Peer | null>(null)
const deleting = ref(false)
const deleteMessage = ref('')
const deleteFailed = ref(false)

const visiblePeers = computed(() => {
  const query = search.value.trim().toLowerCase()
  if (!query) {
    return peers.value
  }
  return peers.value.filter((peer) =>
    [peer.id, peer.status, peer.info?.hostname, peer.info?.username, peer.info?.os, peer.info?.ip]
      .some((value) => String(value ?? '').toLowerCase().includes(query)),
  )
})

async function loadPeers(): Promise<void> {
  loading.value = true
  loadFailed.value = false
  try {
    const response = await new PeerApi(userStore.api_configuration).peers()
    if (response.data.msg !== 'success' || !Array.isArray(response.data.data)) {
      throw new Error('Invalid devices response')
    }
    peers.value = response.data.data
  } catch {
    loadFailed.value = true
  } finally {
    loading.value = false
  }
}

async function deletePeer(): Promise<void> {
  const peer = toDelete.value
  toDelete.value = null
  if (!peer) {
    return
  }
  deleting.value = true
  try {
    await apiRequest('delete', `/api/peers/${encodeURIComponent(peer.id)}`)
    peers.value = peers.value.filter((p) => p.id !== peer.id)
    deleteFailed.value = false
    deleteMessage.value = t('devices.deleted', { id: peer.id })
  } catch {
    deleteFailed.value = true
    deleteMessage.value = t('devices.deleteFailed')
  } finally {
    deleting.value = false
  }
}

onMounted(loadPeers)
</script>
