<template>
  <section v-if="canManage" class="space-y-4 text-sm" aria-labelledby="remembered-title">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <h2 id="remembered-title" class="text-lg font-semibold">{{ t('policy.tabs.remembered') }}</h2>
      <button type="button" :disabled="busy" @click="run(load)">{{ t('devices.refresh') }}</button>
    </div>
    <div class="flex flex-wrap gap-2">
      <button v-for="kind in kinds" :key="kind" type="button" :aria-pressed="kind === selected"
        :disabled="busy" @click="select(kind)">
        {{ t('remembered.' + kind + '.title') }}
      </button>
    </div>
    <p class="text-gray-600">{{ t('remembered.' + selected + '.impact') }}</p>
    <p v-if="busy" role="status">{{ t('common.loading') }}</p>
    <p v-if="notice" role="status" class="rounded-md bg-green-50 px-4 py-3 text-green-800">{{ notice }}</p>
    <p v-if="error" role="alert" class="rounded-md bg-red-50 px-4 py-3 text-red-800">{{ error }}</p>

    <template v-if="tokens">
      <form class="rounded-lg border border-gray-200 bg-white p-4" @submit.prevent="batch">
        <fieldset :disabled="busy" class="flex flex-wrap items-end gap-3">
          <legend class="mb-3 font-semibold">{{ t('remembered.' + selected + '.batch') }}</legend>
          <label class="grid min-w-0 gap-1">
            {{ t(selected === 'client' ? 'remembered.clientId' : 'remembered.userGuid') }}
            <input v-model.trim="identifier" required class="min-w-0" autocomplete="off" />
          </label>
          <label class="grid min-w-0 max-w-full gap-1">
            {{ t('remembered.host') }}
            <select v-model="host" class="min-w-0 max-w-80">
              <option value="">{{ t('remembered.allHosts') }}</option>
              <option v-for="[guid, id] in hosts" :key="guid" :value="guid">{{ id }} · {{ guid }}</option>
            </select>
          </label>
          <button type="submit" :disabled="!identifier">{{ t('remembered.preview') }}</button>
        </fieldset>
      </form>

      <div class="flex flex-wrap items-center justify-between gap-2">
        <h3 class="font-semibold">{{ t('remembered.' + selected + '.title') }} ({{ rows.length }})</h3>
        <label class="flex flex-wrap items-center gap-2">
          {{ t('remembered.filter') }}
          <input type="search" v-model.trim="query" />
        </label>
      </div>
      <div class="overflow-x-auto rounded-lg border border-gray-200">
        <table class="w-full text-left" :aria-label="t('remembered.' + selected + '.title')">
          <thead class="bg-gray-50 text-gray-600">
            <tr>
              <th scope="col">{{ t('remembered.managementId') }}</th>
              <th scope="col">{{ t('remembered.host') }}</th>
              <th scope="col">{{ t('remembered.identity') }}</th>
              <th scope="col">{{ t('remembered.scope') }}</th>
              <th scope="col">{{ t('remembered.activity') }}</th>
              <th scope="col">{{ t('remembered.status') }}</th>
              <th scope="col">{{ t('common.actions') }}</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-gray-100">
            <tr v-for="token in rows" :key="token.management_id">
              <th scope="row" class="min-w-40 break-all">
                <code>{{ token.management_id }}</code>
                <div class="font-normal text-gray-600">{{ t('remembered.' + token.token_type + '.type') }}</div>
              </th>
              <td class="min-w-36 break-all">
                {{ token.peer_id }}
                <div class="text-xs text-gray-600">{{ token.peer_guid }}</div>
              </td>
              <td class="min-w-40 break-all">
                <div v-if="token.client_id">{{ t('remembered.clientId') }} · {{ token.client_id }}</div>
                <div v-if="token.user_guid">{{ t('remembered.userGuid') }} · {{ token.user_guid }}</div>
              </td>
              <td class="min-w-36">
                {{ tMap('remembered.source', token.source) }}
                <div class="break-all">{{ tMap('remembered.mode', token.mode) }} · {{ token.scope }}</div>
              </td>
              <td class="whitespace-nowrap">
                <div>{{ t('remembered.created') }} · {{ time(token.created_at) }}</div>
                <div>{{ t('remembered.used') }} · {{ time(token.last_used_at) }}</div>
                <div>{{ t('remembered.expires') }} · {{ time(token.expires_at) }}</div>
              </td>
              <td class="min-w-36">
                {{ tMap('remembered.state', token.status) }}
                <div class="text-xs text-gray-600">{{ t('remembered.sync') }} · {{ time(token.last_sync) }}</div>
                <strong v-if="token.stale" class="text-amber-800">{{ t('remembered.stale') }}</strong>
              </td>
              <td>
                <button v-if="token.status === 'active' || token.status === 'pending'" type="button"
                  :disabled="busy" class="danger" @click="preview({ token_type: token.token_type, management_id: token.management_id })">
                  {{ t('remembered.single') }}
                </button>
              </td>
            </tr>
            <tr v-if="!rows.length"><td colspan="7" class="text-gray-600">{{ t('remembered.empty') }}</td></tr>
          </tbody>
        </table>
      </div>
    </template>

    <Dialog v-if="review" :open="true" class="relative z-50" @close="cancel">
      <div class="fixed inset-0 bg-black/25" aria-hidden="true" />
      <div class="fixed inset-0 overflow-y-auto p-4">
        <DialogPanel class="mx-auto my-8 max-w-xl space-y-4 break-words rounded-2xl bg-white p-6 shadow-xl">
          <DialogTitle class="text-lg font-semibold">{{ t('remembered.' + review.target.token_type + '.confirm') }}</DialogTitle>
          <p class="break-all">{{ review.label }} · {{ review.identifier }}</p>
          <p v-if="review.result.aliases.length">{{ t('remembered.aliases') }} · {{ review.result.aliases.join(', ') }}</p>
          <div v-if="review.result.registrations.length">
            <h3 class="font-medium">{{ t('remembered.registrations') }} ({{ review.result.registrations.length }})</h3>
            <ul class="max-h-40 overflow-auto break-all">
              <li v-for="item in review.result.registrations" :key="item.client_guid">{{ item.client_id }} · {{ item.client_guid }}</li>
            </ul>
          </div>
          <div>
            <h3 class="font-medium">{{ t('remembered.summary', { count: review.result.count, hosts: review.result.hosts.length }) }}</h3>
            <ul class="max-h-56 overflow-auto break-all">
              <li v-for="item in review.result.hosts" :key="item.peer_guid">
                {{ item.peer_id }} · {{ item.peer_guid }} ({{ item.count }})
              </li>
            </ul>
          </div>
          <p>{{ t('remembered.' + review.target.token_type + '.impact') }}</p>
          <div class="flex flex-wrap justify-end gap-2">
            <button type="button" :disabled="busy" @click="cancel">{{ t('common.cancel') }}</button>
            <button v-if="review.result.count > 0 && review.result.preview" type="button" :disabled="busy" class="danger" @click="revoke">
              {{ t('remembered.' + review.target.token_type + '.revoke') }}
            </button>
          </div>
        </DialogPanel>
      </div>
    </Dialog>
  </section>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { Dialog, DialogPanel, DialogTitle } from '@headlessui/vue'
import { isAxiosError } from 'axios'
import { t, tMap } from '@/i18n'
import { useProfileStore } from '@/stores/profileStore'
import { apiRequest } from '@/utilities/http'
import { time } from './policy/policy'

const kinds = ['client', 'account'] as const
type Kind = typeof kinds[number]
interface Token {
  management_id: string
  token_type: Kind
  source: 'managed' | 'personal'
  peer_guid: string
  peer_id: string
  client_id: string | null
  user_guid: string | null
  mode: string
  scope: string
  created_at: number
  last_used_at: number | null
  expires_at: number
  status: string
  last_sync: number | null
  stale: boolean
}
type Target = { token_type: Kind; management_id: string }
  | { token_type: 'client'; client_id: string; peer_guid?: string }
  | { token_type: 'account'; user_guid: string; peer_guid?: string }
interface Preview {
  preview: string
  aliases: string[]
  registrations: { client_id: string; client_guid: string }[]
  hosts: { peer_id: string; peer_guid: string; count: number }[]
  count: number
}

const path = '/api/policy/v2/remembered'
const profile = useProfileStore()
const canManage = computed(() => profile.loaded && profile.isSystemAdmin)
const selected = ref<Kind>('client')
const identifier = ref('')
const host = ref('')
const query = ref('')
const busy = ref(false)
const error = ref('')
const notice = ref('')
const tokens = ref<Token[] | null>(null)
const review = ref<{ target: Target; label: string; identifier: string; result: Preview } | null>(null)
const inventory = computed(() => tokens.value?.filter(token => token.token_type === selected.value) ?? [])
const hosts = computed(() => new Map(inventory.value.map(token => [token.peer_guid, token.peer_id])))
const rows = computed(() => {
  const search = query.value.toLowerCase()
  return inventory.value.filter(token =>
    [token.management_id, token.client_id, token.user_guid, token.peer_id, token.peer_guid]
      .some(id => id?.toLowerCase().includes(search)),
  )
})

function select(kind: Kind) {
  if (selected.value === kind) return
  selected.value = kind
  identifier.value = host.value = query.value = notice.value = ''
}

async function run(work: () => Promise<void>) {
  if (busy.value || !canManage.value) return
  busy.value = true
  error.value = notice.value = ''
  try {
    await work()
  } catch (reason) {
    const status = isAxiosError(reason) ? reason.response?.status : undefined
    review.value = null
    if (status === 401 || status === 403 || status === 409) tokens.value = null
    error.value = status === 409 ? t('remembered.conflict')
      : status === 401 || status === 403 ? t('remembered.denied')
      : status === 404 || status === 422 ? t('remembered.invalid')
      : status ? t('policy.errors.requestFailed', { status }) : t('policy.errors.unreachable')
  } finally {
    busy.value = false
  }
}

async function load() {
  review.value = tokens.value = null
  const { data } = await apiRequest<{ tokens: Token[] }>('get', path + '/tokens', { redirect: 'error' })
  tokens.value = data.tokens
  if (!hosts.value.has(host.value)) host.value = ''
}
onMounted(() => run(load))

function batch() {
  if (!identifier.value) return
  const scope = host.value ? { peer_guid: host.value } : {}
  preview(selected.value === 'client'
    ? { token_type: 'client', client_id: identifier.value, ...scope }
    : { token_type: 'account', user_guid: identifier.value, ...scope })
}

function preview(target: Target) {
  void run(async () => {
    const { data } = await apiRequest<Preview>('post', path + '/preview', { data: target, redirect: 'error' })
    const [key, id] = 'management_id' in target ? ['managementId', target.management_id]
      : 'client_id' in target ? ['clientId', target.client_id] : ['userGuid', target.user_guid]
    review.value = { target, result: data, label: t('remembered.' + key), identifier: id }
  })
}

function cancel() {
  if (!busy.value) review.value = null
}

function revoke() {
  const current = review.value
  if (!current || !current.result.preview || current.result.count <= 0) return
  void run(async () => {
    const { data } = await apiRequest<{ revoked: number }>('post', path + '/revoke', {
      data: { ...current.target, preview: current.result.preview }, redirect: 'error',
    })
    notice.value = t('remembered.revoked', { count: data.revoked })
    await load()
  })
}
</script>

<style scoped>
input, select, button {
  border: 1px solid #d1d5db;
  border-radius: 0.375rem;
  font-size: 0.875rem;
}
button { padding: 0.45rem 0.75rem; font-weight: 500; }
button:not([aria-pressed="true"]):hover:enabled { background: #f9fafb; }
button[aria-pressed="true"] { background: var(--brand); border-color: var(--brand); color: var(--brand-on); }
button.danger { color: #991b1b; border-color: #fecaca; }
button.danger:not([aria-pressed]):hover:enabled { background: #fef2f2; }
button:disabled { opacity: 0.5; }
th, td { padding: 0.625rem 0.75rem; vertical-align: top; }
</style>
