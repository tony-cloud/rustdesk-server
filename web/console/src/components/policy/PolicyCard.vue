<template>
  <div class="space-y-5 text-gray-900">
    <div class="flex flex-wrap gap-1 rounded-lg border border-gray-200 bg-gray-50 p-1" aria-label="Managed settings views">
      <button v-for="item in tabs" :key="item.id" type="button" :disabled="busy"
        :aria-pressed="tab === item.id"
        :class="tab === item.id ? 'bg-white text-indigo-700 shadow-sm' : 'text-gray-600 hover:bg-white'"
        class="rounded-md px-4 py-2 text-sm font-medium"
        @click="openTab(item.id)">{{ item.label }}</button>
    </div>
    <div v-if="error" role="alert" class="flex flex-wrap items-center justify-between gap-3 rounded-md bg-red-50 px-4 py-3 text-sm text-red-800">
      <span>{{ error }}</span>
      <button v-if="conflict" type="button" class="font-semibold underline" :disabled="busy" @click="refresh">
        Reload current revision
      </button>
    </div>
    <p v-if="notice" role="status" class="rounded-md bg-green-50 px-4 py-3 text-sm text-green-800">{{ notice }}</p>
    <p v-if="!metadata && busy" role="status" class="text-sm text-gray-600">Loading managed settings…</p>
    <button v-if="!metadata && error && !busy" class="secondary" type="button" @click="refresh">Retry</button>

    <template v-if="metadata">
      <div v-if="tab === 'editor'" class="space-y-5">
        <div class="flex flex-wrap items-end gap-3 rounded-lg border border-gray-200 bg-white p-4">
          <label class="grid gap-1 text-sm font-medium">
            Policy scope
            <select v-model="kind" :disabled="busy" class="field" @change="selectScope">
              <option value="template">Config template</option>
              <option value="global">Global</option>
              <option value="group">Device policy group</option>
              <option value="device">Device</option>
            </select>
          </label>
          <label v-if="kind === 'template'" class="grid gap-1 text-sm font-medium">
            Config template
            <select v-model="scopeId" :disabled="busy" class="field" @change="loadEditor">
              <option value="">Select a template</option>
              <option v-for="item in templates" :key="item.id" :value="item.id">
                {{ item.name }}{{ item.is_default ? ' (Default)' : '' }}
              </option>
            </select>
          </label>
          <label v-if="kind === 'group'" class="grid gap-1 text-sm font-medium">
            Device policy group
            <select v-model="scopeId" :disabled="busy" class="field" @change="loadEditor">
              <option value="">Select a group</option>
              <option v-for="group in groups" :key="group.id" :value="group.id">{{ group.name }}</option>
            </select>
          </label>
          <label v-if="kind === 'device'" class="min-w-56 flex-1 grid gap-1 text-sm font-medium">
            Device
            <select v-model="scopeId" :disabled="busy" class="field" @change="loadEditor">
              <option value="">Select a device</option>
              <option v-for="device in devices" :key="device.guid" :value="device.guid">{{ deviceLabel(device) }}</option>
            </select>
          </label>
          <div v-if="scope" class="ml-auto flex items-center gap-3 text-sm text-gray-600">
            <span v-if="selectedTemplate?.is_default" class="rounded-full bg-indigo-100 px-2.5 py-0.5 text-xs font-medium text-indigo-800">
              Default template
            </span>
            <span>Revision {{ scope.revision }}</span>
            <button class="secondary" type="button" :disabled="busy || hasDraft" @click="loadEditor">Refresh preview</button>
          </div>
        </div>
        <p v-if="kind === 'template' && !templates.length" class="text-sm text-gray-600">Create a template under Config templates to assign settings.</p>
        <p v-if="kind === 'group' && !groups.length" class="text-sm text-gray-600">Create a group under Devices and groups to assign its policy.</p>
        <p v-if="kind === 'device' && !devices.length" class="text-sm text-gray-600">Add a device under Devices and groups to assign its policy.</p>

        <template v-if="scope">
          <PolicyEditor v-model="rules" class="policy-editor" :entries="metadata.catalog.entries" :groups="groups"
            :templates="templates" :inherited="scope.inherited" :scope="scope.scope" :busy="busy"
            :report="hasDraft ? null : scope.effective_report" />

          <div class="sticky bottom-0 z-10 flex flex-wrap items-center gap-2 rounded-lg border border-gray-200 bg-white p-2">
            <button class="primary" type="button" :disabled="busy || conflict" @click="publish">
              Publish settings
            </button>
            <button class="secondary" type="button" :disabled="busy || conflict" @click="clearPolicy">
              Clear this scope
            </button>
            <label class="secondary cursor-pointer focus-within:ring-2 focus-within:ring-indigo-500">
              Import JSON
              <input type="file" accept=".json,application/json" :disabled="busy" class="sr-only" @change="importRules" />
            </label>
            <button class="secondary" type="button" :disabled="busy" @click="exportRules">Export JSON</button>
          </div>
          <details class="rounded-lg border border-gray-200 p-4">
            <summary class="cursor-pointer font-semibold">Restore a previous publication</summary>
            <p class="mt-2 text-sm text-gray-600">Restore the settings for this scope as a new revision.</p>
            <div class="mt-3 flex flex-wrap gap-2">
              <select v-model="restoreRevision" aria-label="Revision to restore" :disabled="busy" class="field">
                <option value="">Select a revision</option>
                <option v-for="version in scope.history" :key="version.revision" :value="version.revision">
                  {{ version.revision === '0' ? 'No assignments' : `Revision ${version.revision} · ${version.actor} · ${time(version.at)}` }}
                </option>
              </select>
              <button class="secondary" type="button" :disabled="busy || conflict || !restoreRevision" @click="restore">
                Restore and publish
              </button>
            </div>
          </details>
        </template>
      </div>

      <div v-else-if="tab === 'templates'" class="grid items-start gap-5 lg:grid-cols-2">
        <section class="space-y-3 rounded-lg border border-gray-200 p-4">
          <h2 class="text-lg font-semibold">{{ editingTemplate ? 'Edit config template' : 'Create config template' }}</h2>
          <p class="text-sm text-gray-600">
            Clients without a specific template assignment automatically use the server's default config template.
            Create additional templates to assign tailored configurations to different clients.
          </p>
          <form class="space-y-3" @submit.prevent="saveTemplate">
            <label class="grid gap-1 text-sm font-medium">
              Template name
              <input v-model="templateName" type="text" required maxlength="80" class="field" :disabled="busy" />
            </label>
            <label class="grid gap-1 text-sm font-medium">
              Description (optional)
              <input v-model="templateDescription" type="text" maxlength="500" class="field" :disabled="busy" />
            </label>
            <label v-if="!editingTemplate && templates.length" class="grid gap-1 text-sm font-medium">
              Copy settings from
              <select v-model="cloneFromTemplateId" class="field" :disabled="busy">
                <option value="">Start empty</option>
                <option v-for="item in templates" :key="item.id" :value="item.id">
                  {{ item.name }}{{ item.is_default ? ' (Default)' : '' }} ({{ item.rule_count }} {{ item.rule_count === 1 ? 'rule' : 'rules' }})
                </option>
              </select>
            </label>
            <label class="flex items-center gap-2 text-sm font-medium">
              <input v-model="templateIsDefault" type="checkbox" :disabled="busy || editingTemplate?.is_default" class="rounded border-gray-300 text-indigo-600" />
              <span>Set as server default template</span>
            </label>
            <div class="flex flex-wrap gap-2">
              <button class="primary" type="submit" :disabled="busy || conflict || !templateName.trim()">
                {{ editingTemplate ? 'Save template' : 'Create template' }}
              </button>
              <button v-if="editingTemplate" class="secondary" type="button" :disabled="busy" @click="editTemplate()">
                Cancel
              </button>
            </div>
          </form>
        </section>

        <section class="space-y-3 rounded-lg border border-gray-200 p-4">
          <h2 class="text-lg font-semibold">Config templates</h2>
          <ul v-if="templates.length" class="divide-y divide-gray-100">
            <li v-for="item in templates" :key="item.id" class="space-y-2 py-3">
              <div class="flex flex-wrap items-start justify-between gap-2">
                <div class="min-w-0">
                  <div class="flex flex-wrap items-center gap-2">
                    <span class="break-words font-medium">{{ item.name }}</span>
                    <span v-if="item.is_default" class="rounded-full bg-indigo-100 px-2 py-0.5 text-xs font-medium text-indigo-800">
                      Default
                    </span>
                  </div>
                  <p v-if="item.description" class="mt-0.5 text-xs text-gray-600">{{ item.description }}</p>
                  <div class="mt-1 text-xs text-gray-600">
                    {{ item.rule_count }} {{ item.rule_count === 1 ? 'setting' : 'settings' }} ·
                    {{ item.devices }} assigned {{ item.devices === 1 ? 'client' : 'clients' }}
                  </div>
                </div>
                <div class="flex flex-wrap gap-1.5">
                  <button class="primary" type="button" :disabled="busy" @click="openTemplateEditor(item)">Edit settings</button>
                  <button v-if="!item.is_default" class="secondary" type="button" :disabled="busy || conflict" @click="makeDefaultTemplate(item)">
                    Set default
                  </button>
                  <button class="secondary" type="button" :disabled="busy" @click="editTemplate(item)">Edit info</button>
                  <button v-if="!item.is_default" class="danger" type="button" :disabled="busy || conflict" @click="deleteTemplate(item)">
                    Delete
                  </button>
                </div>
              </div>
            </li>
          </ul>
          <p v-else class="text-sm text-gray-600">No config templates.</p>
        </section>
      </div>

      <div v-else-if="tab === 'devices'" class="grid items-start gap-5 lg:grid-cols-2">
        <section class="space-y-3 rounded-lg border border-gray-200 p-4">
          <h2 class="text-lg font-semibold">Device policy groups</h2>
          <p class="text-sm text-gray-600">Each device can belong to one policy group. Account access is managed under Groups.</p>
          <form class="flex flex-wrap items-end gap-2" @submit.prevent="saveGroup">
            <label class="grid flex-1 gap-1 text-sm font-medium">
              {{ editingGroup ? 'Rename group' : 'New group name' }}
              <input v-model="groupName" type="text" required maxlength="80" class="field" :disabled="busy" />
            </label>
            <button class="primary" type="submit" :disabled="busy || conflict || !groupName.trim()">
              {{ editingGroup ? 'Save name' : 'Create group' }}
            </button>
            <button v-if="editingGroup" class="secondary" type="button" :disabled="busy" @click="editGroup()">Cancel</button>
          </form>
          <ul v-if="groups.length" class="divide-y divide-gray-100">
            <li v-for="group in groups" :key="group.id" class="flex flex-wrap items-center justify-between gap-2 py-2">
              <div class="min-w-0">
                <div class="break-words font-medium">{{ group.name }}</div>
                <div class="text-xs text-gray-600">{{ group.devices }} {{ group.devices === 1 ? 'device' : 'devices' }}</div>
              </div>
              <div class="flex gap-2">
                <button class="secondary" type="button" :disabled="busy" @click="editGroup(group)">Rename</button>
                <button class="secondary" type="button" :disabled="busy || conflict" @click="deleteGroup(group)">Delete</button>
              </div>
            </li>
          </ul>
          <p v-else class="text-sm text-gray-600">No device policy groups.</p>
        </section>

        <section class="space-y-3 rounded-lg border border-gray-200 p-4">
          <h2 class="text-lg font-semibold">Device assignment and enrollment</h2>
          <p class="text-sm text-gray-600">Ask the local administrator for the GUID, policy public key and fingerprint from <code>--policy identity</code>.</p>
          <label v-if="devices.length" class="grid gap-1 text-sm font-medium">
            Known device
            <select v-model="deviceInput" class="field" :disabled="busy" @change="loadDevice">
              <option value="">Enter a GUID</option>
              <option v-for="device in devices" :key="device.guid" :value="device.guid">{{ deviceLabel(device) }}</option>
            </select>
          </label>
          <form class="flex flex-wrap items-end gap-2" @submit.prevent="loadDevice">
            <label class="grid flex-1 gap-1 text-sm font-medium">
              Device GUID
              <input v-model.trim="deviceInput" type="text" required maxlength="344" spellcheck="false" class="field" :disabled="busy" />
            </label>
            <button class="secondary" type="submit" :disabled="busy || !deviceInput">Load status</button>
          </form>

          <template v-if="status && selectedGuid === deviceInput">
            <div class="rounded-md bg-gray-50 p-3 text-sm">
              <dl class="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1">
                <dt class="text-gray-600">Device</dt><dd class="min-w-0 break-all font-mono text-xs">{{ selectedGuid }}</dd>
                <dt class="text-gray-600">Config template</dt><dd>{{ effectiveTemplateLabel }}</dd>
                <dt class="text-gray-600">Delivery</dt><dd class="font-medium">{{ statusLabel }}</dd>
                <template v-if="status.enrollment">
                  <dt class="text-gray-600">Authority</dt><dd class="break-all">{{ status.enrollment.authority }}</dd>
                  <dt class="text-gray-600">Platform</dt><dd>{{ platforms[status.enrollment.platform] ?? status.enrollment.platform }}</dd>
                  <dt class="text-gray-600">Key fingerprint</dt><dd class="break-all font-mono text-xs">{{ status.enrollment.fingerprint }}</dd>
                  <dt class="text-gray-600">Target revision</dt><dd>{{ status.enrollment.target_revision }}</dd>
                  <dt class="text-gray-600">Sent revision</dt><dd>{{ status.enrollment.delivered_revision ?? '—' }}</dd>
                  <dt class="text-gray-600">Received revision</dt><dd>{{ status.enrollment.applied_revision ?? '—' }}</dd>
                  <dt class="text-gray-600">Last sync</dt><dd>{{ time(status.enrollment.last_sync_at) }}</dd>
                  <template v-if="status.enrollment.effective_report">
                    <dt class="text-gray-600">Last desktop report</dt>
                    <dd>Revision {{ status.enrollment.effective_report.revision }} · {{ time(status.enrollment.effective_report.at) }}</dd>
                  </template>
                  <template v-if="status.enrollment.unsupported.length">
                    <dt class="text-gray-600">Unsupported on this platform</dt><dd class="break-words">{{ status.enrollment.unsupported.join(', ') }}</dd>
                  </template>
                  <template v-if="buildUnsupported.length">
                    <dt class="text-gray-600">Unsupported in this build</dt><dd class="break-words">{{ buildUnsupported.join(', ') }}</dd>
                  </template>
                </template>
              </dl>
            </div>
            <form class="flex flex-wrap items-end gap-2" @submit.prevent="assignTemplate">
              <label class="grid flex-1 gap-1 text-sm font-medium">
                Assigned config template
                <select v-model="assignedTemplate" class="field" :disabled="busy">
                  <option value="">Use default template ({{ defaultTemplateName }})</option>
                  <option v-for="item in templates" :key="item.id" :value="item.id">
                    {{ item.name }}{{ item.is_default ? ' (Default)' : '' }}
                  </option>
                </select>
              </label>
              <button class="secondary" type="submit" :disabled="busy || conflict">Save template</button>
            </form>
            <form class="flex flex-wrap items-end gap-2" @submit.prevent="assign">
              <label class="grid flex-1 gap-1 text-sm font-medium">
                Assigned policy group
                <select v-model="assignedGroup" class="field" :disabled="busy">
                  <option value="">No group</option>
                  <option v-for="group in groups" :key="group.id" :value="group.id">{{ group.name }}</option>
                </select>
              </label>
              <button class="secondary" type="submit" :disabled="busy || conflict">Save assignment</button>
            </form>
            <button v-if="status.ticket_pending || status.enrollment?.disposition === 'active'" class="danger" type="button"
              :disabled="busy || conflict" @click="revoke">
              {{ status.enrollment?.disposition === 'active' ? 'Revoke enrollment' : 'Cancel enrollment ticket' }}
            </button>
            <p v-if="!metadata.delivery" class="text-sm text-gray-600">
              Enrollment is unavailable. Configure an HTTPS policy authority on the API server.
            </p>
            <form v-else-if="status.enrollment?.disposition !== 'active'" class="space-y-3 border-t border-gray-200 pt-3" @submit.prevent="issueTicket">
              <p class="text-sm text-gray-600">Policy authority <span class="break-all font-medium">{{ metadata.delivery.authority }}</span></p>
              <div class="text-xs text-gray-600">Authority key fingerprint <code class="break-all">{{ metadata.delivery.fingerprint }}</code></div>
              <label class="grid gap-1 text-sm font-medium">
                Device policy public key
                <input v-model.trim="policyKey" required maxlength="44" type="text" spellcheck="false" class="field" :disabled="busy" />
              </label>
              <label class="grid gap-1 text-sm font-medium">
                Device key fingerprint from local administrator
                <input v-model.trim="fingerprint" required maxlength="64" pattern="[a-f0-9]{64}"
                  type="text" spellcheck="false" class="field" :disabled="busy" />
              </label>
              <button class="primary" type="submit" :disabled="busy || conflict">Issue enrollment ticket</button>
            </form>
          </template>

          <div v-if="ticket && selectedGuid === deviceInput" class="space-y-2 rounded-md border border-indigo-200 bg-indigo-50 p-3 text-sm">
            <label class="grid gap-1 font-medium">
              One-use ticket
              <input :value="ticket.ticket" type="text" readonly spellcheck="false" class="field font-mono" @focus="selectTicket" />
            </label>
            <p>Expires {{ time(ticket.expires_at) }}. Give it to the local administrator to enter at the enrollment prompt.</p>
            <button class="secondary" type="button" @click="ticket = null">Hide ticket</button>
          </div>
        </section>
      </div>

      <section v-else class="space-y-3" aria-label="Policy audit">
        <button class="secondary" type="button" :disabled="busy" @click="refresh">Refresh audit</button>
        <div class="overflow-x-auto rounded-lg border border-gray-200">
          <table class="w-full divide-y divide-gray-200 text-sm">
            <thead class="bg-gray-50 text-left text-gray-600">
              <tr><th v-for="heading in ['Time', 'Actor', 'Action', 'Target', 'Revision', 'Outcome']" :key="heading" class="px-4 py-2">{{ heading }}</th></tr>
            </thead>
            <tbody class="divide-y divide-gray-100">
              <tr v-for="(event, index) in audit" :key="index">
                <td class="whitespace-nowrap px-4 py-2">{{ time(event.at) }}</td>
                <td class="px-4 py-2">{{ event.actor }}</td>
                <td class="px-4 py-2">{{ actions[event.action] ?? event.action }}</td>
                <td class="max-w-72 break-all px-4 py-2">{{ auditScope(event) }}</td>
                <td class="px-4 py-2">{{ event.revision }}</td>
                <td class="px-4 py-2 capitalize">{{ event.outcome }}</td>
              </tr>
              <tr v-if="!audit.length"><td colspan="6" class="px-4 py-5 text-gray-600">No policy audit events.</td></tr>
            </tbody>
          </table>
        </div>
      </section>
    </template>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import PolicyEditor from './PolicyEditor.vue'
import {
  allowsValue, deviceLabel, devicePath, emptyRules, modes, platforms, PolicyRequestError, request, scopePath, showError, time,
  type AuditEvent, type CatalogReply, type Device, type DeviceStatus, type Group,
  type ScopeKind, type ScopeReply, type Template,
} from './policy'

const tabs = [
  { id: 'editor', label: 'Settings' },
  { id: 'templates', label: 'Config templates' },
  { id: 'devices', label: 'Devices and groups' },
  { id: 'audit', label: 'Audit' },
] as const
type Tab = typeof tabs[number]['id']
type Ticket = { ticket: string; expires_at: number; authority: string }

const tab = ref<Tab>('editor')
const metadata = ref<CatalogReply | null>(null)
const busy = ref(false)
const error = ref('')
const notice = ref('')
const conflict = ref(false)
const groupRevision = ref('')
const templateRevision = ref('')
const defaultTemplateId = ref<string | null>(null)
const templates = ref<Template[]>([])
const groups = ref<Group[]>([])
const devices = ref<Device[]>([])
const kind = ref<ScopeKind>('template')
const scopeId = ref('')
const scope = ref<ScopeReply | null>(null)
const rules = ref(emptyRules())
const hasDraft = computed(() => !!scope.value && rules.value !== scope.value.rules)
const restoreRevision = ref('')
const deviceInput = ref('')
const selectedGuid = ref('')
const status = ref<DeviceStatus | null>(null)
const assignedGroup = ref('')
const assignedTemplate = ref('')
const editingGroup = ref<Group>()
const groupName = ref('')
const editingTemplate = ref<Template>()
const templateName = ref('')
const templateDescription = ref('')
const cloneFromTemplateId = ref('')
const templateIsDefault = ref(false)
const policyKey = ref('')
const fingerprint = ref('')
const ticket = ref<Ticket | null>(null)
const audit = ref<AuditEvent[]>([])

const selectedTemplate = computed(() =>
  kind.value === 'template' ? templates.value.find(item => item.id === scopeId.value) ?? null : null,
)
const defaultTemplateName = computed(() =>
  templates.value.find(item => item.is_default)?.name ?? 'Default',
)
const effectiveTemplateLabel = computed(() => {
  if (!status.value) return '—'
  const id = status.value.effective_template_id
  if (!id) return 'None'
  const item = templates.value.find(t => t.id === id)
  const name = item?.name ?? id
  return status.value.template_id ? name : `${name} (default)`
})

const statusLabels = {
  pending: 'Pending device acknowledgement',
  applied: 'Acknowledged',
  revoked: 'Revocation acknowledged',
  unsupported: 'Partially supported',
  catalog_mismatch: 'Catalog mismatch',
}
const statusLabel = computed(() => {
  if (status.value?.ticket_pending) return 'Waiting for enrollment'
  const enrollment = status.value?.enrollment
  if (!enrollment) return 'Unenrolled'
  if (enrollment.disposition === 'revoked' && enrollment.status === 'pending') return 'Revocation pending'
  return statusLabels[enrollment.status]
})
const buildUnsupported = computed(() => {
  const enrollment = status.value?.enrollment
  const report = enrollment?.effective_report
  if (!report || report.revision !== enrollment?.target_revision) return []
  return Object.keys(report.sources).filter(key => report.sources[key] === 'unsupported')
})
const actions: Record<string, string> = {
  catalog: 'Update catalog', publish: 'Publish settings', rollback: 'Restore settings',
  template_create: 'Create template', template_update: 'Update template',
  template_default: 'Set default template', template_delete: 'Delete template',
  assign_template: 'Assign config template',
  group_create: 'Create group', group_rename: 'Rename group', group_delete: 'Delete group',
  assign: 'Assign device group', ticket: 'Issue ticket', revoke: 'Revoke enrollment', enroll: 'Enroll device',
}

async function run(work: () => Promise<void>): Promise<void> {
  if (busy.value) return
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    await work()
  } catch (reason) {
    error.value = showError(reason)
    if (reason instanceof PolicyRequestError && reason.conflict) conflict.value = true
  } finally {
    busy.value = false
  }
}

async function readTargets(): Promise<void> {
  const [templateReply, groupReply, deviceReply] = await Promise.all([
    request<{ revision: string; default_template_id: string | null; templates: Template[] }>('get', '/templates'),
    request<{ revision: string; groups: Group[] }>('get', '/groups'),
    request<{ devices: Device[] }>('get', '/devices'),
  ])
  templates.value = templateReply.templates
  templateRevision.value = templateReply.revision
  defaultTemplateId.value = templateReply.default_template_id
  groups.value = groupReply.groups
  groupRevision.value = groupReply.revision
  devices.value = deviceReply.devices
}

async function readEditor(): Promise<void> {
  const selected = scopeId.value
  scope.value = null
  restoreRevision.value = ''
  if (!selected) return
  const next = await request<ScopeReply>('get', scopePath({ kind: kind.value, id: selected }))
  scope.value = next
  rules.value = next.rules
}

async function readDevice(): Promise<void> {
  status.value = selectedGuid.value
    ? await request<DeviceStatus>('get', `${devicePath(selectedGuid.value)}/status`)
    : null
  assignedGroup.value = status.value?.group_id ?? ''
  assignedTemplate.value = status.value?.template_id ?? ''
}

async function refresh(): Promise<void> {
  await run(async () => {
    if (!metadata.value) metadata.value = await request<CatalogReply>('get', '/catalog')
    await readTargets()
    if (tab.value === 'editor') {
      if (kind.value === 'template' && !templates.value.some(item => item.id === scopeId.value)) {
        scopeId.value = defaultTemplateId.value ?? templates.value[0]?.id ?? ''
      }
      if (kind.value === 'group' && !groups.value.some(group => group.id === scopeId.value)) scopeId.value = ''
      await readEditor()
    } else if (tab.value === 'devices') {
      await readDevice()
    } else if (tab.value === 'audit') {
      audit.value = (await request<{ events: AuditEvent[] }>('get', '/audit')).events
    }
    conflict.value = false
  })
}
onMounted(refresh)

function openTab(next: Tab): void {
  if (tab.value === next) return
  tab.value = next
  ticket.value = null
  void refresh()
}

function selectScope(): void {
  if (kind.value === 'global') scopeId.value = 'all'
  else if (kind.value === 'template') scopeId.value = defaultTemplateId.value ?? templates.value[0]?.id ?? ''
  else scopeId.value = ''
  void loadEditor()
}

async function loadEditor(): Promise<void> {
  await run(async () => {
    await readEditor()
    conflict.value = false
  })
}

async function updateScope(change: object, message: string): Promise<void> {
  const selected = scope.value
  if (!selected) return
  await run(async () => {
    await request('put', scopePath(selected.scope), { base_revision: selected.revision, ...change })
    await readEditor()
    notice.value = message
  })
}

function publish(): Promise<void> {
  return updateScope({ rules: rules.value }, 'Settings published.')
}

function clearPolicy(): void {
  if (window.confirm('Clear the settings at this scope and publish the inherited policy?')) {
    void updateScope({ rules: emptyRules() }, 'Scope cleared and published.')
  }
}

function restore(): void {
  const revision = restoreRevision.value
  if (window.confirm(`Restore publication ${revision} as a new revision?`)) {
    void updateScope({ rollback_revision: revision }, 'Previous settings restored and published.')
  }
}

function exportRules(): void {
  const url = URL.createObjectURL(new Blob([JSON.stringify(rules.value, null, 2)], { type: 'application/json' }))
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = 'managed-settings.json'
  anchor.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

async function importRules(event: Event): Promise<void> {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file || !metadata.value) return
  const catalog = metadata.value.catalog.entries
  error.value = ''
  notice.value = ''
  try {
    if (file.size > 65536) throw new Error('The settings file exceeds 64 KB.')
    const raw: unknown = JSON.parse(await file.text())
    if (!plainObject(raw) || Object.keys(raw).length !== 2) throw new Error('Include defaults and enforced objects.')
    const next = emptyRules()
    for (const mode of modes) {
      const values = raw[mode]
      if (!plainObject(values)) throw new Error('Include defaults and enforced objects.')
      for (const [key, value] of Object.entries(values)) {
        const entry = catalog.find(item => item.key === key)
        if (!entry?.modes.includes(mode === 'defaults' ? 'default' : mode) || !allowsValue(entry, value)) {
          throw new Error(`Invalid setting or value for ${key}.`)
        }
        next[mode][key] = value
      }
    }
    rules.value = next
    notice.value = 'Settings loaded. Review and publish to apply them.'
  } catch (reason) {
    error.value = reason instanceof SyntaxError ? 'The file contains invalid JSON.' : (reason as Error).message
  }
}

function plainObject(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value)
}

function editTemplate(item?: Template): void {
  editingTemplate.value = item
  templateName.value = item?.name ?? ''
  templateDescription.value = item?.description ?? ''
  cloneFromTemplateId.value = ''
  templateIsDefault.value = item?.is_default ?? false
}

function openTemplateEditor(item: Template): void {
  kind.value = 'template'
  scopeId.value = item.id
  tab.value = 'editor'
  void refresh()
}

async function saveTemplate(): Promise<void> {
  await run(async () => {
    const item = editingTemplate.value
    const payload: Record<string, unknown> = {
      base_revision: templateRevision.value,
      name: templateName.value,
      description: templateDescription.value,
    }
    if (!item && cloneFromTemplateId.value) {
      payload.clone_from_id = cloneFromTemplateId.value
    }
    if (templateIsDefault.value && !item?.is_default) {
      payload.is_default = true
    }
    await request(item ? 'put' : 'post', item ? `/templates/${item.id}` : '/templates', payload)
    editTemplate()
    await readTargets()
    await readDevice()
    notice.value = item ? 'Config template updated.' : 'Config template created.'
  })
}

async function makeDefaultTemplate(item: Template): Promise<void> {
  await run(async () => {
    await request('put', `/templates/${item.id}/default`, { base_revision: templateRevision.value })
    await readTargets()
    await readDevice()
    notice.value = `"${item.name}" is now the default config template.`
  })
}

function deleteTemplate(item: Template): void {
  if (!window.confirm(`Delete template "${item.name}"? Assigned clients will fall back to the default template.`)) return
  void run(async () => {
    await request('delete', `/templates/${item.id}`, { base_revision: templateRevision.value })
    if (editingTemplate.value?.id === item.id) editTemplate()
    if (kind.value === 'template' && scopeId.value === item.id) {
      scopeId.value = defaultTemplateId.value ?? ''
    }
    await readTargets()
    await readDevice()
    notice.value = 'Config template deleted.'
  })
}

async function assignTemplate(): Promise<void> {
  if (!status.value) return
  await run(async () => {
    await request('put', `${devicePath(selectedGuid.value)}/template`, {
      base_revision: status.value!.revision, template_id: assignedTemplate.value || null,
    })
    await readTargets()
    await readDevice()
    notice.value = 'Device config template saved.'
  })
}

function editGroup(group?: Group): void {
  editingGroup.value = group
  groupName.value = group?.name ?? ''
}

async function saveGroup(): Promise<void> {
  await run(async () => {
    const group = editingGroup.value
    await request(group ? 'put' : 'post', group ? `/groups/${group.id}` : '/groups', {
      base_revision: groupRevision.value, name: groupName.value,
    })
    editGroup()
    await readTargets()
    await readDevice()
    notice.value = group ? 'Group name saved.' : 'Policy group created.'
  })
}

function deleteGroup(group: Group): void {
  if (!window.confirm(`Delete ${group.name}? Its devices will inherit from the global policy and keep their device rules.`)) return
  void run(async () => {
    await request('delete', `/groups/${group.id}`, { base_revision: groupRevision.value })
    if (editingGroup.value?.id === group.id) editGroup()
    await readTargets()
    await readDevice()
    notice.value = 'Policy group deleted.'
  })
}

async function loadDevice(): Promise<void> {
  await run(async () => {
    if (selectedGuid.value !== deviceInput.value) {
      ticket.value = null
      policyKey.value = ''
      fingerprint.value = ''
    }
    selectedGuid.value = deviceInput.value
    status.value = null
    await readDevice()
  })
}

async function assign(): Promise<void> {
  if (!status.value) return
  await run(async () => {
    await request('put', `${devicePath(selectedGuid.value)}/group`, {
      base_revision: status.value!.revision, group_id: assignedGroup.value || null,
    })
    await readTargets()
    await readDevice()
    notice.value = 'Device group assignment saved.'
  })
}

async function issueTicket(): Promise<void> {
  if (!status.value) return
  await run(async () => {
    ticket.value = await request<Ticket>('post', `${devicePath(selectedGuid.value)}/enrollment`, {
      base_revision: status.value!.revision, public_key: policyKey.value, fingerprint: fingerprint.value,
    })
    policyKey.value = ''
    fingerprint.value = ''
    await readTargets()
    await readDevice()
  })
}

function selectTicket(event: FocusEvent): void {
  (event.target as HTMLInputElement).select()
}

function revoke(): void {
  if (!status.value || !window.confirm(status.value.enrollment?.disposition === 'active'
    ? 'Revoke enrollment? After the device receives the revocation, it reverts to local settings.'
    : 'Cancel this enrollment ticket?')) return
  void run(async () => {
    await request('delete', `${devicePath(selectedGuid.value)}/enrollment`, { base_revision: status.value!.revision })
    ticket.value = null
    await readTargets()
    await readDevice()
    notice.value = 'Enrollment updated.'
  })
}

function auditScope(event: AuditEvent): string {
  if (event.target_kind === 'global') return 'Global'
  if (event.target_kind === 'template') return templates.value.find(item => item.id === event.target_id)?.name ?? event.target_id
  if (event.target_kind === 'group') return groups.value.find(group => group.id === event.target_id)?.name ?? event.target_id
  const device = devices.value.find(item => item.guid === event.target_id)
  return device ? deviceLabel(device) : event.target_id
}
</script>

<style scoped>
/* Keep focused settings above the action bar when its buttons wrap. */
.policy-editor :deep(:is(input, select, button, summary)) {
  scroll-margin-block-end: 10rem;
}
@media (min-width: 640px) {
  .policy-editor :deep(:is(input, select, button, summary)) {
    scroll-margin-block-end: 5rem;
  }
}
.field {
  border-color: #d1d5db;
  border-radius: 0.375rem;
  font-size: 0.875rem;
}
.primary, .secondary, .danger {
  display: inline-block;
  border: 1px solid transparent;
  border-radius: 0.375rem;
  padding: 0.45rem 0.75rem;
  font-size: 0.875rem;
  font-weight: 500;
}
.primary {
  background: #4338ca;
  color: white;
}
.primary:hover:not(:disabled) {
  background: #3730a3;
}
.secondary {
  border-color: #d1d5db;
  background: white;
  color: #374151;
}
.secondary:hover:not(:disabled) {
  background: #f9fafb;
}
.danger {
  color: #991b1b;
  border-color: #fecaca;
  background: white;
}
.danger:hover:not(:disabled) {
  background: #fef2f2;
}
button:disabled {
  opacity: 0.5;
  cursor: default;
}
</style>
