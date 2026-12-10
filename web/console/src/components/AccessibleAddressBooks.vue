<!--
=========================================================
* Accessible Address Books container (Personal + Shared).
=========================================================
-->
<template>
  <div class="space-y-5">
    <div v-if="profileStore.isAdminOrTenantAdmin" class="flex justify-end">
      <button
        type="button"
        @click="bModalAddSharedAb = true"
        class="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-sm font-medium text-white shadow-2xs hover:bg-indigo-500 transition-colors"
      >
        <PlusIcon class="h-4 w-4" />
        {{ t('admin.ab.createShared') }}
      </button>
    </div>

    <AddressBook
      :name="t('admin.ab.personal')"
      :peers="ab_personal_peers"
      :isPersonal="true"
      :ab="ab_personal_guid"
    />

    <AddressBook
      v-for="sharedAddressBook in ab_shared_address_books"
      :key="sharedAddressBook.guid"
      :name="sharedAddressBook.name"
      :peers="sharedAddressBook.peers"
      :isPersonal="false"
      :ab="sharedAddressBook.guid"
      @need-refresh="refresh_address_books"
    />

    <AddSharedAddressBook
      v-if="bModalAddSharedAb"
      @shared_ab_added="shared_ab_added()"
      @add_sharedab_close="bModalAddSharedAb = false"
    />
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { PlusIcon } from '@heroicons/vue/24/outline'
import { useUserStore } from '@/stores/sctgDeskStore'
import { useProfileStore } from '@/stores/profileStore'
import { AbPeer, AddressBookApi } from '@/api'
import AddressBook from '@/components/AddressBook.vue'
import AddSharedAddressBook from '@/components/AddSharedAddressBook.vue'
import { t } from '@/i18n'

type SharedAddressBookEntry = {
  guid: string
  name: string
  peers: AbPeer[]
}

const userStore = useUserStore()
const profileStore = useProfileStore()
const configuration = userStore.api_configuration

const bModalAddSharedAb = ref(false)
const ab_personal_peers = ref<AbPeer[]>([])
const ab_personal_guid = ref<string>('')
const ab_shared_address_books = ref<SharedAddressBookEntry[]>([])

async function getPersonalAddressBooks(): Promise<AbPeer[]> {
  const addressBookApi = new AddressBookApi(configuration)
  const personalRes = await addressBookApi.abPersonal()
  ab_personal_guid.value = personalRes.data.guid
  const peersRes = await addressBookApi.abPeers(1, 4294967295, ab_personal_guid.value)
  return peersRes.data.data ?? []
}

async function getSharedAddressBooks(): Promise<SharedAddressBookEntry[]> {
  const addressBookApi = new AddressBookApi(configuration)
  const sharedRes = await addressBookApi.abShared()
  const list = sharedRes.data.data ?? []
  const results = await Promise.all(
    list.map(async (item) => {
      const peersRes = await addressBookApi.abPeers(1, 4294967295, item.guid)
      return {
        guid: item.guid,
        name: item.name,
        peers: peersRes.data.data ?? [],
      }
    }),
  )
  return results
}

function shared_ab_added(): void {
  bModalAddSharedAb.value = false
  refresh_address_books()
}

function refresh_address_books(): void {
  getPersonalAddressBooks()
    .then((peers) => {
      ab_personal_peers.value = peers
    })
    .catch((err) => console.error(err))

  getSharedAddressBooks()
    .then((books) => {
      ab_shared_address_books.value = books
    })
    .catch((err) => console.error(err))
}

onMounted(refresh_address_books)
</script>
