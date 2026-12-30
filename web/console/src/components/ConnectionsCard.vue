<!--
=========================================================
* © 2024-2026 Ronan LE MEILLAT for SCTG Development
=========================================================
The history of the connections to the devices, with a note on each (what was done), to search and to export.
Administrators can also purge it (a selection, or everything). A click on a device opens the web client on it.
-->
<template>
  <section class="space-y-4">
    <div class="rounded-xl border border-slate-200/80 bg-white p-4 shadow-2xs">
      <form class="flex flex-wrap items-end gap-3" @submit.prevent="search()">
        <div>
          <label for="conn-q" class="block text-xs font-medium text-slate-600">{{ t('connections.search') }}</label>
          <input id="conn-q" v-model="q" type="search" :placeholder="t('connections.searchPlaceholder')"
            class="mt-1 block w-64 rounded-lg border-slate-200 bg-slate-50/70 py-1.5 text-sm text-slate-900 focus:border-indigo-500 focus:bg-white focus:ring-indigo-500" />
        </div>
        <div>
          <label for="conn-from" class="block text-xs font-medium text-slate-600">{{ t('connections.from') }} (UTC)</label>
          <input id="conn-from" v-model="from" type="date"
            class="mt-1 block rounded-lg border-slate-200 py-1.5 text-sm text-slate-900 focus:border-indigo-500 focus:ring-indigo-500" />
        </div>
        <div>
          <label for="conn-to" class="block text-xs font-medium text-slate-600">{{ t('connections.to') }} (UTC)</label>
          <input id="conn-to" v-model="to" type="date"
            class="mt-1 block rounded-lg border-slate-200 py-1.5 text-sm text-slate-900 focus:border-indigo-500 focus:ring-indigo-500" />
        </div>
        <div>
          <label for="conn-type-filter" class="block text-xs font-medium text-slate-600">{{ t('connections.type') }}</label>
          <select id="conn-type-filter" v-model="typeFilter"
            class="mt-1 block rounded-lg border-slate-200 py-1.5 text-sm text-slate-900 focus:border-indigo-500 focus:ring-indigo-500">
            <option value="">{{ t('connections.allTypes') }}</option>
            <option v-for="opt in TYPE_OPTIONS" :key="opt.value" :value="String(opt.value)">{{ typeName(opt.value) }}</option>
          </select>
        </div>
        <button type="submit"
          class="rounded-lg bg-indigo-600 px-3.5 py-2 text-sm font-medium text-white shadow-2xs hover:bg-indigo-500">{{ t('connections.search') }}</button>
        <button type="button" @click="exportCsv()"
          class="rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50">{{ t('connections.exportCsv') }}</button>
        <!-- Purge: administrators only (the server refuses it to anybody else anyway) -->
        <template v-if="isAdmin">
          <button type="button" :disabled="selected.size === 0" @click="askPurge('selected')"
            class="rounded-lg border border-red-200 bg-white px-3 py-2 text-sm font-medium text-red-600 hover:bg-red-50 disabled:opacity-40">{{
              t('connections.purgeSelected', { count: selected.size }) }}</button>
          <button type="button" :disabled="total === 0" @click="askPurge('all')"
            class="rounded-lg bg-red-600 px-3 py-2 text-sm font-medium text-white hover:bg-red-500 disabled:opacity-40">{{
              t('connections.purgeAll') }}</button>
        </template>
      </form>
    </div>

    <div class="overflow-hidden rounded-xl border border-slate-200/80 bg-white shadow-2xs">
      <div class="max-w-full overflow-x-auto">
        <table class="w-full whitespace-nowrap text-left text-sm">
          <thead class="bg-slate-50 text-xs font-medium uppercase tracking-wider text-slate-500">
            <tr>
              <th v-if="isAdmin" class="px-4 py-3">
                <input type="checkbox" :checked="allSelected" @change="toggleAll(($event.target as HTMLInputElement).checked)"
                  :aria-label="t('connections.selectAll')" class="rounded border-slate-300 text-indigo-600" />
              </th>
              <th class="px-4 py-3">{{ t('connections.started') }}</th>
              <th class="px-4 py-3">{{ t('connections.duration') }}</th>
              <th class="px-4 py-3">{{ t('connections.device') }}</th>
              <th class="px-4 py-3">{{ t('connections.controlledFrom') }}</th>
              <th class="px-4 py-3">{{ t('connections.user') }}</th>
              <th class="px-4 py-3">{{ t('connections.type') }}</th>
              <th class="px-4 py-3">{{ t('connections.address') }}</th>
              <th class="min-w-[240px] px-4 py-3">{{ t('connections.note') }}</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-slate-100">
            <tr v-if="visibleRecords.length === 0">
              <td :colspan="isAdmin ? 9 : 8" class="px-5 py-8 text-center text-sm text-slate-400">{{ t('connections.none') }}</td>
            </tr>
            <tr v-for="r in visibleRecords" :key="r.guid" class="hover:bg-slate-50/70 transition-colors">
              <td v-if="isAdmin" class="px-4 py-3">
                <input type="checkbox" :checked="selected.has(r.guid)" @change="toggle(r.guid)"
                  :aria-label="t('connections.select', { id: r.device_id })" class="rounded border-slate-300 text-indigo-600" />
              </td>
              <td class="px-4 py-3 text-xs tabular-nums text-slate-600">{{ formatTimestamp(r.started_at) }}</td>
              <td class="px-4 py-3 text-xs tabular-nums text-slate-700">{{ duration(r) }}</td>
              <td class="px-4 py-3">
                <div class="inline-flex items-center gap-2">
                  <div>
                    <a :href="nativeClientUrl(r.device_id)"
                      :title="t('connect.nativeTitle', { device: r.device_name || r.device_id })"
                      class="font-medium text-indigo-600 hover:underline">{{ r.device_name || r.device_id }}</a>
                    <div v-if="r.device_name && r.device_name !== r.device_id" class="font-mono text-xs text-slate-400">{{ r.device_id }}</div>
                  </div>
                  <button v-if="webClientAvailable()" type="button" @click="openWebClient(r.device_id)"
                    :title="t('connect.webTitle', { device: r.device_name || r.device_id })"
                    :aria-label="t('connect.webTitle', { device: r.device_name || r.device_id })"
                    class="inline-flex h-7 w-7 items-center justify-center rounded-lg bg-indigo-600 text-white hover:bg-indigo-500">
                    <svg viewBox="0 0 24 24" class="h-4 w-4" fill="none" stroke="currentColor" stroke-width="1.8"
                      stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="9" /><ellipse cx="12" cy="12" rx="4" ry="9" /><path d="M3 12h18" /></svg>
                  </button>
                </div>
              </td>
              <td class="px-4 py-3">
                <div class="text-slate-700">{{ r.controller_hostname || r.controller_id || r.controller_name || '—' }}</div>
                <div v-if="r.controller_hostname && r.controller_id && r.controller_id !== r.controller_hostname"
                  class="font-mono text-xs text-slate-400">{{ r.controller_id }}</div>
                <div v-if="r.controller_name && (r.controller_hostname || r.controller_id)
                  && r.controller_name !== r.controller_hostname && r.controller_name !== r.controller_id"
                  class="text-xs text-slate-500">{{ r.controller_name }}</div>
              </td>
              <td class="px-4 py-3 text-slate-600">{{ r.user || '—' }}</td>
              <td class="px-4 py-3">
                <span :class="typeBadgeClass(r.conn_type)" class="inline-flex items-center rounded-md px-2 py-0.5 text-xs font-medium">{{ typeName(r.conn_type) }}</span>
              </td>
              <td class="px-4 py-3">
                <IpAddressCell :ip="r.ip" />
              </td>
              <td class="px-4 py-3">
                <textarea v-model="r.note" rows="1" @blur="saveNote(r)" :aria-label="t('connections.noteOf', { id: r.device_id })"
                  class="block w-full rounded-lg border-slate-200 py-1 text-xs text-slate-900 focus:border-indigo-500 focus:ring-indigo-500"></textarea>
                <span v-if="saved === r.guid" class="text-xs text-emerald-700">{{ t('connections.saved') }}</span>
                <span v-if="failed === r.guid" class="text-xs text-red-700">{{ t('connections.notSaved') }}</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <div class="flex items-center justify-between text-xs text-slate-500">
      <span>{{ t('connections.count', { count: total }) }}</span>
      <div class="flex items-center gap-2">
        <button type="button" :disabled="page <= 1" @click="go(page - 1)"
          class="rounded-lg border border-slate-200 bg-white px-3 py-1.5 font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40">{{ t('common.previous') }}</button>
        <span>{{ t('connections.page', { page, pages }) }}</span>
        <button type="button" :disabled="page >= pages" @click="go(page + 1)"
          class="rounded-lg border border-slate-200 bg-white px-3 py-1.5 font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40">{{ t('common.next') }}</button>
      </div>
    </div>

    <!-- Confirmation of a purge: it deletes history for good -->
    <Modal v-if="purgeMode" :title="t('connections.purgeTitle')" :okLabel="t('common.delete')"
        @modalOk="purge()" @modalCancel="purgeMode = null">
        <p class="text-sm text-gray-700">{{ purgeMode === 'all' ? t('connections.confirmAll', { total }) :
          t('connections.confirmSelected', { count: selected.size }) }}</p>
      </Modal>
      <p v-if="purgeMessage" role="status" class="mt-3 text-sm" :class="purgeFailed ? 'text-red-700' : 'text-green-700'">{{ purgeMessage }}</p>
  </section>
</template>

<script setup lang="ts">
import axios from 'axios';
import { useVisibleRefresh } from '@/utilities/useVisibleRefresh';
import { computed, ref } from 'vue';
import { useUserStore } from '@/stores/sctgDeskStore';
import Modal from '@/components/Modal.vue';
import IpAddressCell from '@/components/IpAddressCell.vue';
import { t } from '@/i18n';
import { formatTimestamp, timestampMs } from '@/utilities/dateTime';
import {
  lookupIpGeo,
  normalizeIp,
} from '@/utilities/ip';
import { nativeClientUrl, openWebClient, webClientAvailable } from '@/utilities/webclient';

interface Connection {
  guid: string;
  device_id: string;
  device_name?: string | null;
  controller_id?: string | null;
  controller_name?: string | null;
  controller_hostname?: string | null;
  user?: string | null;
  conn_type: number;
  ip?: string | null;
  note: string;
  started_at: string;
  ended_at?: string | null;
}

const PAGE_SIZE = 25;
const userStore = useUserStore();
const records = ref<Connection[]>([]);
const total = ref(0);
const page = ref(1);
const q = ref('');
const from = ref('');
const to = ref('');
const typeFilter = ref('');
const saved = ref('');
const failed = ref('');
const isAdmin = computed(() => !!(userStore.user as any)?.admin);
/** The guids ticked in the table (kept across searches, so a selection can span several pages). */
const selected = ref(new Set<string>());
/** Which purge the confirmation dialog is about; null when it is closed. */
const purgeMode = ref<'selected' | 'all' | null>(null);
const purgeMessage = ref('');
const purgeFailed = ref(false);
const visibleRecords = computed(() =>
  typeFilter.value === ''
    ? records.value
    : records.value.filter((r) => String(r.conn_type) === typeFilter.value),
);
const allSelected = computed(() => visibleRecords.value.length > 0 && visibleRecords.value.every((r) => selected.value.has(r.guid)));
const pages = computed(() => Math.max(1, Math.ceil(total.value / PAGE_SIZE)));

/** The connection to the API: the base path and the token of the session of the console. */
function request(path: string, method: 'get' | 'put' | 'delete', params?: object, data?: object, signal?: AbortSignal) {
  const configuration = userStore.api_configuration;
  return axios.request({
    url: `${configuration.basePath || ''}${path}`,
    method,
    signal,
    params,
    data,
    headers: { Authorization: `Bearer ${configuration.accessToken}` },
  });
}

function filters(current: number, pageSize: number) {
  return { current, pageSize, q: q.value || undefined, from: from.value || undefined, to: to.value || undefined };
}

let appliedFilters = filters(page.value, PAGE_SIZE);
let purging = false;
let saving = 0;

function busy() {
  return purgeMode.value || purging;
}

const load = useVisibleRefresh(async (signal, background) => {
  if (background && busy()) return;
  if (!background) appliedFilters = filters(page.value, PAGE_SIZE);
  try {
    const response = await request('/api/audit/conn', 'get', appliedFilters, undefined, signal);
    if (signal.aborted || (background && busy())) return;
    if (background && (document.activeElement instanceof HTMLTextAreaElement || saving || failed.value)) {
      // Keep the rows stable while notes are edited, saved or awaiting a retry.
      const rows = new Map<string, Connection>(response.data.data.map((r: Connection) => [r.guid, r]));
      for (const record of records.value) {
        const updated = rows.get(record.guid);
        if (updated) record.ended_at = updated.ended_at;
      }
      return;
    }
    if (background) {
      // A save may have completed while the refresh was in flight.
      const notes = new Map(records.value.map((r) => [r.guid, r.note]));
      for (const row of response.data.data as Connection[]) {
        row.note = notes.get(row.guid) ?? row.note;
      }
    }
    records.value = response.data.data;
    total.value = response.data.total;
    void lookupIpGeo(records.value.map((r) => r.ip));
  } catch (error) {
    if (signal.aborted) return;
    console.error(error);
    if (background) return;
    records.value = [];
    total.value = 0;
  }
});

function search() {
  page.value = 1;
  load();
}

function go(target: number) {
  page.value = Math.min(Math.max(1, target), pages.value);
  load();
}

function toggle(guid: string) {
  // a new Set each time: Vue does not track in-place mutations of a Set held in a ref reliably across versions
  const next = new Set(selected.value);
  next.has(guid) ? next.delete(guid) : next.add(guid);
  selected.value = next;
}

/** Ticks (or unticks) the rows of the current page only. */
function toggleAll(checked: boolean) {
  const next = new Set(selected.value);
  for (const r of visibleRecords.value) {
    checked ? next.add(r.guid) : next.delete(r.guid);
  }
  selected.value = next;
}

function askPurge(mode: 'selected' | 'all') {
  purgeMessage.value = '';
  purgeMode.value = mode;
}

/**
 * Deletes the selected connections, or all of them, once the administrator confirmed.
 * The server decides who may do it (403 for the others), so the buttons being hidden is only a convenience.
 */
async function purge() {
  const mode = purgeMode.value;
  purgeMode.value = null;
  purging = true;
  try {
    const body = mode === 'all' ? { all: true, guids: [] } : { all: false, guids: [...selected.value] };
    const response = await request('/api/audit/conn', 'delete', undefined, body);
    purgeFailed.value = false;
    purgeMessage.value = t('connections.purgeDone', { count: response.data.deleted ?? 0 });
    selected.value = new Set();
    page.value = 1;
    await load();
  } catch (error) {
    console.error(error);
    purgeFailed.value = true;
    purgeMessage.value = t('connections.purgeFailed');
  } finally {
    purging = false;
  }
}

async function saveNote(record: Connection) {
  saving++;
  saved.value = failed.value = '';
  try {
    await request('/api/audit', 'put', undefined, { guid: record.guid, note: record.note });
    saved.value = record.guid;
  } catch (error) {
    console.error(error);
    failed.value = record.guid;
  } finally {
    saving--;
  }
}

/** Translation keys of the connection types, indexed by the type number the server stores. */
const TYPE_KEYS: Record<number, string> = {
  [-1]: 'handshake',
  0: 'remote',
  1: 'file',
  2: 'port',
  3: 'camera',
  4: 'terminal',
  5: 'kvm',
};
const TYPE_OPTIONS = [
  { value: 0 },
  { value: 1 },
  { value: 2 },
  { value: 3 },
  { value: 4 },
  { value: 5 },
  { value: -1 },
];
function typeName(type: number): string {
  const key = TYPE_KEYS[type];
  return key ? t(`connections.types.${key}`) : String(type);
}

function typeBadgeClass(type: number): string {
  switch (type) {
    case 0: return 'bg-indigo-50 text-indigo-700 ring-1 ring-inset ring-indigo-200';
    case 1: return 'bg-emerald-50 text-emerald-700 ring-1 ring-inset ring-emerald-200';
    case 2: return 'bg-sky-50 text-sky-700 ring-1 ring-inset ring-sky-200';
    case 3: return 'bg-violet-50 text-violet-700 ring-1 ring-inset ring-violet-200';
    case 4: return 'bg-slate-900 text-slate-100';
    case 5: return 'bg-amber-50 text-amber-800 ring-1 ring-inset ring-amber-200';
    case -1: return 'bg-slate-100 text-slate-500 ring-1 ring-inset ring-slate-200';
    default: return 'bg-slate-100 text-slate-700';
  }
}

function duration(record: Connection): string {
  if (!record.ended_at) {
    return t('connections.inProgress');
  }
  const elapsed = timestampMs(record.ended_at) - timestampMs(record.started_at);
  if (!Number.isFinite(elapsed)) return '—';
  const seconds = Math.max(0, Math.round(elapsed / 1000));
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  return h > 0
    ? t('connections.durationHours', { h, m })
    : m > 0
      ? t('connections.durationMinutes', { m, s })
      : t('connections.durationSeconds', { s });
}

/** The matching connections (up to 1000) as a CSV file, for a report or an invoice. */
async function exportCsv() {
  const response = await request('/api/audit/conn', 'get', filters(1, 1000));
  const quote = (value: unknown) => {
    const text = String(value ?? '');
    const safe = /^[\s\uFEFF]*[=+\-@＝＋－＠]|^[\t\r\n]/u.test(text) ? `'${text}` : text;
    return `"${safe.replace(/"/g, '""')}"`;
  };
  const h = (key: string) => t(`connections.csvHeaders.${key}`);
  const headers = ['started', 'ended', 'device', 'deviceId', 'controlledFrom', 'user', 'type', 'address', 'note'].map(h);
  headers.push(`${h('controlledFrom')} (${t('admin.fields.hostname')})`, `${h('controlledFrom')} (${t('admin.fields.id')})`);
  const lines = [headers.map(quote).join(',')];
  for (const r of response.data.data as Connection[]) {
    lines.push([r.started_at, r.ended_at, r.device_name, r.device_id, r.controller_name, r.user, typeName(r.conn_type), normalizeIp(r.ip), r.note,
      r.controller_hostname, r.controller_id]
      .map(quote).join(','));
  }
  const url = URL.createObjectURL(new Blob([lines.join('\r\n')], { type: 'text/csv;charset=utf-8' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = 'connections.csv';
  link.click();
  URL.revokeObjectURL(url);
}
</script>
