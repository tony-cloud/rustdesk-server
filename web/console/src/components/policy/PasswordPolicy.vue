<template>
  <section class="space-y-4 text-sm" aria-labelledby="managed-passwords">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <h2 id="managed-passwords" class="text-lg font-semibold">{{ t('policy.tabs.passwords') }}</h2>
      <button type="button" class="secondary" :disabled="busy" @click="run(load)">{{ t('devices.refresh') }}</button>
    </div>
    <p v-if="busy" role="status" class="text-gray-600">{{ t('common.loading') }}</p>
    <p v-if="error" role="alert" class="rounded-md bg-red-50 px-4 py-3 text-red-800">{{ error }}</p>
    <p v-if="notice" role="status" class="rounded-md bg-green-50 px-4 py-3 text-green-800">{{ notice }}</p>

    <form v-if="inventory && canEdit" class="space-y-3 rounded-lg border border-gray-200 bg-white p-4" @submit.prevent="preview">
      <p class="text-gray-600">{{ t('policy.passwords.rules') }}</p>
      <fieldset class="flex flex-wrap items-end gap-3" :disabled="busy || !!review">
        <label class="grid gap-1 font-medium">
          {{ t('policy.scopes.scope') }}
          <select v-model="kind" class="field" @change="scopeId = ''">
            <option value="tenant">{{ t('policy.passwords.tenant') }}</option>
            <option value="group">{{ t('policy.scopes.group') }}</option>
          </select>
        </label>
        <label class="grid min-w-0 max-w-full gap-1 font-medium">
          {{ kind === 'tenant' ? t('policy.passwords.tenant') : t('policy.scopes.groupShort') }}
          <select v-model="scopeId" class="field min-w-0 max-w-80" required @change="readScope">
            <option value="">{{ t('policy.passwords.choose') }}</option>
            <option v-for="scope in scopes" :key="scope.scope_id" :value="scope.scope_id">
              {{ scope.name }} · {{ t(scope.activated ? 'policy.passwords.active' : 'policy.passwords.inactive') }}
            </option>
          </select>
        </label>
        <template v-if="selected">
          <label class="grid gap-1 font-medium">
            {{ t('policy.passwords.effect') }}
            <select v-model="effect" class="field">
              <option v-for="value in ['inherit', 'allow', 'deny']" :key="value" :value="value">
                {{ t('policy.passwords.effects.' + value) }}
              </option>
            </select>
          </label>
          <div v-if="effect === 'allow'" class="flex flex-wrap items-end gap-1">
            <label class="grid gap-1 font-medium">
              {{ t('policy.passwords.interval') }}
              <input v-model.number="amount" type="number" class="field w-36" step="1"
                :min="Math.ceil(3600 / unitSeconds)" :max="2592000 / unitSeconds"
                :placeholder="t('policy.passwords.unspecified')" />
            </label>
            <select v-model="unitSeconds" class="field" :aria-label="t('policy.passwords.unit')">
              <option v-for="unit in units" :key="unit.key" :value="unit.seconds">{{ t('policy.passwords.units.' + unit.key) }}</option>
            </select>
          </div>
          <label class="flex items-center gap-2 py-2 font-medium">
            <input v-model="activate" type="checkbox" class="rounded border-gray-300 text-indigo-600 focus:ring-indigo-500" />
            {{ t('policy.passwords.activate') }}
          </label>
          <button v-if="!review" class="primary" type="submit">{{ t('policy.passwords.preview') }}</button>
        </template>
      </fieldset>
      <p v-if="!scopes.length" class="text-gray-600">{{ t('policy.passwords.noScopes') }}</p>
      <p v-if="selected" class="text-gray-600">{{ t('policy.passwords.activationHint') }}</p>
      <div v-if="review" class="space-y-3 border-t border-gray-200 pt-3">
        <p role="status" class="font-medium">
          {{ t('policy.passwords.summary', { hosts: review.result.hosts.length, deadlines: changedDeadlines, revocations: review.result.revocations }) }}
        </p>
        <p v-if="!review.change.activate" class="text-amber-800">{{ t('policy.passwords.inactiveHint') }}</p>
        <div v-if="review.result.hosts.length" class="max-h-80 overflow-auto">
          <table class="w-full text-left" :aria-label="t('policy.passwords.preview')">
            <thead class="sticky top-0 bg-gray-50 text-gray-600">
              <tr>
                <th scope="col">{{ t('policy.scopes.device') }}</th>
                <th scope="col">{{ t('policy.passwords.effective') }}</th>
                <th scope="col">{{ t('policy.passwords.currentRotation') }}</th>
                <th scope="col">{{ t('policy.passwords.nextRotation') }}</th>
                <th scope="col">{{ t('policy.passwords.access') }}</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-gray-100">
              <tr v-for="host in review.result.hosts" :key="host.peer_guid">
                <th scope="row" class="break-all">{{ host.peer_id }}</th>
                <td>{{ decision(host) }}</td>
                <td>{{ time(current.get(host.peer_guid)?.password_deadline) }}</td>
                <td>{{ time(host.password_deadline) }}</td>
                <td :class="host.revoke && 'font-medium text-red-800'">
                  {{ t(host.revoke ? 'policy.passwords.revoke' : 'policy.passwords.retain') }}
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <div class="flex flex-wrap gap-2">
          <button type="button" class="primary" :disabled="busy" @click="apply">
            {{ t(review.change.activate ? 'policy.passwords.apply' : 'policy.passwords.saveInactive') }}
          </button>
          <button type="button" class="secondary" :disabled="busy" @click="review = null">{{ t('common.cancel') }}</button>
        </div>
      </div>
    </form>

    <template v-if="inventory">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <h3 class="font-semibold">{{ t('policy.passwords.hosts', { count: inventory.hosts.length }) }}</h3>
        <label class="flex flex-wrap items-center gap-2">
          {{ t('policy.passwords.search') }}
          <input type="search" v-model.trim="query" class="field" />
        </label>
      </div>
      <div class="overflow-x-auto rounded-lg border border-gray-200">
        <table class="w-full text-left" :aria-label="t('policy.tabs.passwords')">
          <thead class="bg-gray-50 text-gray-600">
            <tr>
              <th scope="col">{{ t('policy.scopes.device') }}</th>
              <th scope="col">{{ t('policy.passwords.effective') }}</th>
              <th scope="col">{{ t('policy.passwords.nextRotation') }}</th>
              <th scope="col">{{ t('policy.devices.deliveryField') }}</th>
              <th scope="col">{{ t('policy.passwords.lastContact') }}</th>
              <th scope="col">{{ t('policy.passwords.actions') }}</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-gray-100">
            <tr v-for="host in hosts" :key="host.peer_guid">
              <th scope="row" class="min-w-36 max-w-56 break-all">
                {{ host.peer_id }}
                <div class="text-xs font-normal text-gray-600">{{ t('policy.passwords.enrollment', { id: host.enrollment_id }) }}</div>
                <div v-if="host.tenant_guid" class="text-xs font-normal text-gray-600">
                  {{ t('policy.passwords.tenant') }} · {{ names.get('tenant/' + host.tenant_guid) || host.tenant_guid }}
                </div>
                <div v-if="host.group_id" class="text-xs font-normal text-gray-600">
                  {{ t('policy.scopes.groupShort') }} · {{ names.get('group/' + host.group_id) || host.group_id }}
                </div>
                <div v-if="canEdit && host.owner" class="mt-1 text-xs font-normal">
                  {{ t(host.owner.verified ? 'policy.passwords.verifiedOwner' : 'policy.passwords.unverifiedAccount', { user: host.owner.username }) }}
                </div>
              </th>
              <td>
                {{ decision(host) }}
                <div v-if="host.local_blocked" class="font-medium text-red-800">{{ t('policy.passwords.blocked') }}</div>
              </td>
              <td>
                {{ time(host.password_deadline) }}
                <div v-if="host.legacy_expires_at" class="text-xs text-amber-800">
                  {{ t('policy.passwords.legacyExpiry', { time: time(host.legacy_expires_at) }) }}
                </div>
              </td>
              <td>
                <span v-if="host.rotation_pending" class="font-medium text-amber-800">{{ t('policy.passwords.rotationPending') }}</span>
                <span v-else class="font-medium" :class="host.delivery_status === 'pending' && 'text-amber-800'">
                  {{ t('policy.passwords.delivery.' + host.delivery_status) }}
                </span>
                <div v-if="host.confirmed_epoch != null" class="text-xs text-gray-600">
                  {{ t('policy.passwords.lastConfirmed', { epoch: host.confirmed_epoch }) }}
                </div>
                <div v-if="host.lease_expires_at" class="text-xs text-gray-600">{{ t('policy.passwords.lease', { time: time(host.lease_expires_at) }) }}</div>
              </td>
              <td>{{ time(host.last_contact) }}</td>
              <td>
                <div class="flex min-w-44 flex-wrap gap-1.5">
                  <button v-if="host.can_reveal && profile.loaded && profile.isAdminOrTenantAdmin"
                    type="button" class="secondary" :disabled="busy || !!review"
                    :aria-label="t('devices.revealPasswordFor', { id: host.peer_id })" @click="reveal = { host }">
                    {{ t('devices.revealPassword') }}
                  </button>
                  <button v-if="host.offered_epoch && profile.loaded && profile.isAdminOrTenantAdmin"
                    type="button" class="secondary" :disabled="busy || !!review"
                    @click="reveal = { host, offeredEpoch: host.offered_epoch }">
                    {{ t('policy.passwords.showOffered') }}
                  </button>
                  <button v-if="canEdit && host.owner" type="button" :class="host.owner.verified ? 'danger' : 'secondary'"
                    :disabled="busy || !!review || (!host.owner.verified && (!host.enabled || host.local_blocked || !host.confirmed_epoch))"
                    @click="changeOwner(host)">
                    {{ t(host.owner.verified ? 'policy.passwords.revokeOwner' : 'policy.passwords.verifyOwner') }}
                  </button>
                  <template v-if="canEdit && host.enabled && host.delivery_status !== 'legacy'">
                    <button type="button" class="secondary" :disabled="busy || !!review" @click="rotate(host, false)">
                      {{ t('policy.passwords.rotate') }}
                    </button>
                    <button type="button" class="danger" :disabled="busy || !!review" @click="rotate(host, true)">
                      {{ t('policy.passwords.incident') }}
                    </button>
                  </template>
                </div>
              </td>
            </tr>
            <tr v-if="!hosts.length"><td colspan="6" class="text-gray-600">{{ t('policy.passwords.noHosts') }}</td></tr>
          </tbody>
        </table>
      </div>
    </template>
    <DevicePasswordDialog v-if="reveal" v2 :offered-epoch="reveal.offeredEpoch"
      :peer="{ id: reveal.host.peer_id, guid: reveal.host.peer_guid }" @close="reveal = null" />
  </section>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { isAxiosError } from 'axios'
import { t, tMap } from '@/i18n'
import { useProfileStore } from '@/stores/profileStore'
import DevicePasswordDialog from '../DevicePasswordDialog.vue'
import { time } from './policy'
import {
  passwords, units, intervalLabel, intervalUnit,
  type PasswordChange, type PasswordHost, type PasswordInventory, type PasswordPreview, type PasswordScope,
} from './passwords'

const profile = useProfileStore()
const canEdit = computed(() => profile.loaded && profile.isSystemAdmin)
const inventory = ref<PasswordInventory | null>(null)
const busy = ref(false)
const error = ref('')
const notice = ref('')
const reveal = ref<{ host: PasswordHost; offeredEpoch?: number } | null>(null)
const review = ref<{ change: PasswordChange; result: PasswordPreview } | null>(null)
const kind = ref<PasswordScope['scope_kind']>('tenant')
const scopeId = ref('')
const effect = ref<PasswordScope['effect']>('inherit')
const activate = ref(false)
const amount = ref<number | ''>('')
const unitSeconds = ref(3600)
const query = ref('')

const scopes = computed(() => inventory.value?.scopes.filter(scope => scope.scope_kind === kind.value) ?? [])
const selected = computed(() => scopes.value.find(scope => scope.scope_id === scopeId.value))
const names = computed(() => new Map(inventory.value?.scopes.map(scope => [scope.scope_kind + '/' + scope.scope_id, scope.name])))
const current = computed(() => new Map(inventory.value?.hosts.map(host => [host.peer_guid, host])))
const changedDeadlines = computed(() => review.value?.result.hosts.filter(host =>
  host.password_deadline !== (current.value.get(host.peer_guid)?.password_deadline ?? null),
).length ?? 0)
const hosts = computed(() => {
  const search = query.value.toLowerCase()
  return inventory.value?.hosts.filter(host =>
    host.peer_id.toLowerCase().includes(search) || host.enrollment_id.toLowerCase().includes(search),
  ) ?? []
})

function decision(host: PasswordHost) {
  const state = t(host.enabled ? 'policy.passwords.enabled' : 'policy.passwords.disabled')
  const source = tMap('policy.passwords.sources', host.source, host.source)
  return [state, source, host.enabled && intervalLabel(host.interval_seconds)].filter(Boolean).join(' · ')
}

function readScope() {
  const scope = selected.value
  if (!scope) return
  effect.value = scope.effect
  activate.value = scope.activated
  unitSeconds.value = intervalUnit(scope.interval_seconds).seconds
  amount.value = scope.interval_seconds ? scope.interval_seconds / unitSeconds.value : ''
}

async function load() {
  review.value = null
  inventory.value = null
  inventory.value = await passwords.read()
  if (!selected.value) scopeId.value = ''
  readScope()
}

async function run(work: () => Promise<void>) {
  if (busy.value) return
  busy.value = true
  notice.value = error.value = ''
  try {
    await work()
  } catch (reason) {
    const status = isAxiosError(reason) ? reason.response?.status : undefined
    review.value = null
    if (status === 401 || status === 403 || status === 409) inventory.value = null
    error.value = status === 409 ? t('policy.passwords.stale')
      : status === 401 || status === 403 ? t('policy.passwords.denied')
      : status ? t('policy.errors.requestFailed', { status }) : t('policy.errors.unreachable')
  } finally {
    busy.value = false
  }
}
onMounted(() => run(load))

function preview() {
  if (!canEdit.value || review.value || !selected.value || !inventory.value) return
  const change: PasswordChange = {
    base_revision: inventory.value.revision,
    scope_kind: kind.value,
    scope_id: selected.value.scope_id,
    effect: effect.value,
    interval_seconds: effect.value === 'allow' && amount.value !== '' ? amount.value * unitSeconds.value : null,
    activate: activate.value,
  }
  void run(async () => {
    const result = await passwords.preview(change)
    review.value = { change, result }
  })
}

function apply() {
  const pending = review.value
  if (!pending || !canEdit.value) return
  void run(async () => {
    await passwords.apply(pending.change, pending.result.preview)
    notice.value = t('policy.passwords.saved')
    await load()
  })
}

function changeOwner(host: PasswordHost) {
  if (!canEdit.value || review.value || !inventory.value || !host.owner) return
  const { user_guid, username, verified } = host.owner
  const revision = inventory.value.revision
  const params = { id: host.peer_id, user: username }
  if (!window.confirm(t(verified ? 'policy.passwords.confirmRevokeOwner' : 'policy.passwords.confirmVerifyOwner', params))) return
  void run(async () => {
    await passwords.setOwner(host, user_guid, !verified, revision)
    notice.value = t(verified ? 'policy.passwords.ownerRevoked' : 'policy.passwords.ownerVerified', params)
    await load()
  })
}

function rotate(host: PasswordHost, revoke: boolean) {
  if (!canEdit.value || review.value || !host.enabled) return
  const warning = t(revoke ? 'policy.passwords.confirmIncident' : 'policy.passwords.confirmRotate', { id: host.peer_id })
  const schedule = t('policy.passwords.schedule', {
    deadline: time(host.password_deadline), interval: intervalLabel(host.interval_seconds),
  })
  if (!window.confirm(warning + '\n\n' + schedule)) return
  void run(async () => {
    await passwords.rotate(host, revoke)
    notice.value = t(revoke ? 'policy.passwords.revoked' : 'policy.passwords.rotated', { id: host.peer_id })
    await load()
  })
}
</script>

<style scoped>
.field {
  border-color: #d1d5db;
  border-radius: 0.375rem;
  font-size: 0.875rem;
}
th, td {
  padding: 0.625rem 0.75rem;
  vertical-align: top;
}
button {
  border: 1px solid #d1d5db;
  border-radius: 0.375rem;
  padding: 0.45rem 0.75rem;
  font-weight: 500;
}
.primary { background: var(--brand); border-color: var(--brand); color: var(--brand-on); }
.primary:hover:enabled { background: var(--brand-hover); color: var(--brand-on-hover); }
.secondary:hover:enabled { background: #f9fafb; }
.danger { color: #991b1b; border-color: #fecaca; }
.danger:hover:enabled { background: #fef2f2; }
button:disabled { opacity: 0.5; }
</style>
