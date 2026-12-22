<!--
=========================================================
* Modern role-scoped Dashboard backed by GET /api/dashboard/summary.
=========================================================
-->
<template>
  <div class="space-y-6">
    <!-- Top KPI Cards -->
    <div class="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
      <!-- Devices Online -->
      <div class="rounded-xl border border-slate-200/80 bg-white p-5 shadow-2xs">
        <div class="flex items-center justify-between">
          <p class="text-xs font-medium uppercase tracking-wider text-slate-500">
            {{ t('dashboard.onlineDevices') }}
          </p>
          <span class="inline-flex h-8 w-8 items-center justify-center rounded-lg bg-emerald-50 text-emerald-600">
            <ComputerDesktopIcon class="h-4 w-4" />
          </span>
        </div>
        <div class="mt-3 flex items-baseline gap-2">
          <span class="text-3xl font-semibold tracking-tight text-slate-900">
            {{ summary?.devices.online ?? 0 }}
          </span>
          <span class="text-sm text-slate-500">
            {{ t('dashboard.totalDevices', { total: summary?.devices.total ?? 0 }) }}
          </span>
        </div>
        <p class="mt-2 flex items-center gap-1.5 text-xs text-slate-500">
          <span class="h-2 w-2 rounded-full bg-slate-300" />
          {{ t('dashboard.offlineDevices', { count: summary?.devices.offline ?? 0 }) }}
        </p>
      </div>

      <!-- Connections 14d -->
      <div class="rounded-xl border border-slate-200/80 bg-white p-5 shadow-2xs">
        <div class="flex items-center justify-between">
          <p class="text-xs font-medium uppercase tracking-wider text-slate-500">
            {{ t('dashboard.connections14d') }}
          </p>
          <span class="inline-flex h-8 w-8 items-center justify-center rounded-lg bg-indigo-50 text-indigo-600">
            <LinkIcon class="h-4 w-4" />
          </span>
        </div>
        <div class="mt-3 flex items-baseline gap-2">
          <span class="text-3xl font-semibold tracking-tight text-slate-900">
            {{ summary?.connections_14d_total ?? 0 }}
          </span>
        </div>
        <p class="mt-2 flex items-center gap-1.5 text-xs text-slate-500">
          <span
            :class="[
              (summary?.active_connections ?? 0) > 0 ? 'bg-emerald-500' : 'bg-slate-300',
              'h-2 w-2 rounded-full',
            ]"
          />
          {{ t('dashboard.activeSessions', { count: summary?.active_connections ?? 0 }) }}
        </p>
      </div>

      <!-- Active Users (Admins/Members) or Active API Keys (External) -->
      <div class="rounded-xl border border-slate-200/80 bg-white p-5 shadow-2xs">
        <div class="flex items-center justify-between">
          <p class="text-xs font-medium uppercase tracking-wider text-slate-500">
            {{ profileStore.isExternal ? t('dashboard.apiKeysActive') : t('dashboard.activeUsers') }}
          </p>
          <span class="inline-flex h-8 w-8 items-center justify-center rounded-lg bg-sky-50 text-sky-600">
            <KeyIcon v-if="profileStore.isExternal" class="h-4 w-4" />
            <UsersIcon v-else class="h-4 w-4" />
          </span>
        </div>
        <div class="mt-3 flex items-baseline gap-2">
          <span class="text-3xl font-semibold tracking-tight text-slate-900">
            {{ profileStore.isExternal ? (summary?.api_keys_active ?? 0) : (summary?.users_active ?? 0) }}
          </span>
          <span v-if="!profileStore.isExternal" class="text-sm text-slate-500">
            {{ t('dashboard.totalUsers', { total: summary?.users_total ?? 0 }) }}
          </span>
        </div>
        <p class="mt-2 text-xs text-slate-500">
          {{ t('dashboard.tenantLabel', { name: summary?.team_name || profileStore.teamName }) }}
        </p>
      </div>

      <!-- Policy Compliance (Admins) or API Keys (Members) -->
      <div class="rounded-xl border border-slate-200/80 bg-white p-5 shadow-2xs">
        <div class="flex items-center justify-between">
          <p class="text-xs font-medium uppercase tracking-wider text-slate-500">
            {{ summary?.compliance ? t('dashboard.policyCompliance') : t('dashboard.apiKeysActive') }}
          </p>
          <span class="inline-flex h-8 w-8 items-center justify-center rounded-lg bg-violet-50 text-violet-600">
            <ShieldCheckIcon v-if="summary?.compliance" class="h-4 w-4" />
            <KeyIcon v-else class="h-4 w-4" />
          </span>
        </div>
        <template v-if="summary?.compliance">
          <div class="mt-3 flex items-baseline gap-2">
            <span class="text-3xl font-semibold tracking-tight text-slate-900">
              {{ compliancePercent }}%
            </span>
          </div>
          <p class="mt-2 text-xs text-slate-500">
            {{
              t('dashboard.enrolledDevices', {
                applied: summary.compliance.applied,
                enrolled: summary.compliance.enrolled,
              })
            }}
          </p>
        </template>
        <template v-else>
          <div class="mt-3 flex items-baseline gap-2">
            <span class="text-3xl font-semibold tracking-tight text-slate-900">
              {{ summary?.api_keys_active ?? 0 }}
            </span>
          </div>
          <p class="mt-2 text-xs text-slate-500">
            {{ t(profileStore.roleLabelKey) }}
          </p>
        </template>
      </div>
    </div>

    <!-- Analytics Row: 14-day Activity + Platform Distribution + Client Versions -->
    <div class="grid grid-cols-1 gap-6 lg:grid-cols-12">
      <!-- 14-day Connection Activity -->
      <section class="rounded-xl border border-slate-200/80 bg-white p-5 shadow-2xs lg:col-span-5">
        <div class="flex items-center justify-between">
          <h2 class="text-sm font-semibold text-slate-900">{{ t('dashboard.connectionActivity') }}</h2>
          <span class="text-xs text-slate-500">{{ summary?.connections_14d_total ?? 0 }}</span>
        </div>
        <div class="relative mt-4 h-56 w-full">
          <canvas ref="activityCanvas"></canvas>
        </div>
      </section>

      <!-- Normalized OS Distribution -->
      <section class="rounded-xl border border-slate-200/80 bg-white p-5 shadow-2xs lg:col-span-4">
        <div class="flex items-center justify-between">
          <h2 class="text-sm font-semibold text-slate-900">{{ t('dashboard.osDistribution') }}</h2>
          <span class="text-xs text-slate-500">{{ summary?.devices.total ?? 0 }}</span>
        </div>
        <div v-if="(summary?.os.length ?? 0) === 0" class="flex h-56 items-center justify-center text-sm text-slate-400">
          {{ t('dashboard.noData') }}
        </div>
        <div v-else class="relative mt-4 h-56 w-full">
          <canvas ref="osCanvas"></canvas>
        </div>
      </section>

      <!-- Client Versions Progress List -->
      <section class="rounded-xl border border-slate-200/80 bg-white p-5 shadow-2xs lg:col-span-3">
        <h2 class="text-sm font-semibold text-slate-900">{{ t('dashboard.clientVersions') }}</h2>
        <div v-if="(summary?.versions.length ?? 0) === 0" class="mt-6 text-sm text-slate-400">
          {{ t('dashboard.noData') }}
        </div>
        <ul v-else class="mt-4 space-y-3">
          <li v-for="bucket in summary!.versions" :key="bucket.label" class="space-y-1">
            <div class="flex items-center justify-between text-xs">
              <span class="truncate font-medium text-slate-700">
                {{ bucket.label === 'Unreported' ? t('dashboard.unreported') : bucket.label }}
              </span>
              <span class="ml-2 shrink-0 tabular-nums text-slate-500">{{ bucket.count }}</span>
            </div>
            <div class="h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
              <div
                class="h-full rounded-full bg-indigo-500 transition-all"
                :style="{ width: versionBarWidth(bucket.count) }"
              />
            </div>
          </li>
        </ul>
      </section>
    </div>

    <!-- Recent Devices Table -->
    <section class="rounded-xl border border-slate-200/80 bg-white shadow-2xs overflow-hidden">
      <div class="flex items-center justify-between border-b border-slate-100 px-5 py-4">
        <h2 class="text-sm font-semibold text-slate-900">{{ t('dashboard.recentTitle') }}</h2>
        <button
          type="button"
          @click="emit('navigate', 'devices')"
          class="text-xs font-medium text-indigo-600 hover:text-indigo-500"
        >
          {{ t('dashboard.viewAllDevices') }} →
        </button>
      </div>
      <div v-if="recentPeers.length === 0" class="px-5 py-10 text-center text-sm text-slate-500">
        {{ t('dashboard.recentEmpty') }}
      </div>
      <div v-else class="overflow-x-auto">
        <table class="w-full whitespace-nowrap text-left text-sm">
          <thead class="bg-slate-50 text-xs font-medium uppercase tracking-wider text-slate-500">
            <tr>
              <th class="px-5 py-3">{{ t('dashboard.colDevice') }}</th>
              <th class="px-4 py-3">{{ t('dashboard.colStatus') }}</th>
              <th class="px-4 py-3">{{ t('dashboard.colOs') }}</th>
              <th class="px-4 py-3">{{ t('dashboard.colUser') }}</th>
              <th class="px-4 py-3">{{ t('dashboard.colLastSeen') }}</th>
              <th class="px-5 py-3 text-right">{{ t('devices.actions') }}</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-slate-100">
            <tr v-for="peer in recentPeers" :key="peer.guid" class="hover:bg-slate-50/70 transition-colors">
              <td class="px-5 py-3">
                <div class="font-medium text-slate-900">{{ peer.info?.hostname || peer.id }}</div>
                <div class="font-mono text-xs text-slate-500">{{ peer.id }}</div>
              </td>
              <td class="px-4 py-3">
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
              </td>
              <td class="px-4 py-3 text-slate-600">{{ peer.info?.os || '—' }}</td>
              <td class="px-4 py-3 text-slate-600">{{ peer.info?.username || '—' }}</td>
              <td class="px-4 py-3 text-xs tabular-nums text-slate-500">
                {{ formatLastSeen(peer.last_online) }}
              </td>
              <td class="px-5 py-3 text-right">
                <ConnectButtons :device-id="peer.id" :device-name="peer.info?.hostname" />
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  </div>
</template>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import {
  ComputerDesktopIcon,
  KeyIcon,
  LinkIcon,
  ShieldCheckIcon,
  UsersIcon,
} from '@heroicons/vue/24/outline'
import { Chart, registerables } from 'chart.js'
import { t } from '@/i18n'
import { formatLastSeen, timestampMs } from '@/utilities/dateTime'
import { useVisibleRefresh } from '@/utilities/useVisibleRefresh'
import { apiRequest } from '@/utilities/http'
import { useBrandingStore } from '@/stores/brandingStore'
import { useProfileStore } from '@/stores/profileStore'
import ConnectButtons from '@/components/ConnectButtons.vue'

Chart.register(...registerables)

interface DashboardSummary {
  as_of: number
  role: number
  team_guid: string
  team_name: string
  devices: { total: number; online: number; offline: number }
  users_total: number
  users_active: number
  groups_total: number
  tenants_total: number
  api_keys_active: number
  active_connections: number
  connections_14d_total: number
  os: { label: string; count: number }[]
  versions: { label: string; count: number }[]
  connections: { date: string; count: number }[]
  compliance: {
    total: number
    enrolled: number
    applied: number
    pending: number
    revoked: number
    unenrolled: number
  } | null
}

interface PeerRow {
  guid: string
  id: string
  status: number
  online?: boolean
  last_online: string
  info?: {
    hostname?: string
    username?: string
    os?: string
    version?: string
  }
}

const emit = defineEmits<{ (e: 'navigate', page: string): void }>()
const profileStore = useProfileStore()

const summary = ref<DashboardSummary | null>(null)
const recentPeers = ref<PeerRow[]>([])
const activityCanvas = ref<HTMLCanvasElement | null>(null)
const osCanvas = ref<HTMLCanvasElement | null>(null)

let activityChart: Chart | null = null
let osChart: Chart | null = null

const branding = useBrandingStore()
const chartColor = computed(() => branding.colors['--brand-chart'])
watch(chartColor, renderCharts)
const PALETTE = [null, '#10b981', '#0ea5e9', '#f59e0b', '#ec4899', '#8b5cf6', '#94a3b8']

const compliancePercent = computed(() => {
  const c = summary.value?.compliance
  if (!c || c.enrolled === 0) return 0
  return Math.round((c.applied / c.enrolled) * 100)
})

function versionBarWidth(count: number): string {
  const total = summary.value?.devices.total ?? 0
  if (!total) return '0%'
  return `${Math.max(6, Math.round((count / total) * 100))}%`
}

function renderCharts(): void {
  activityChart?.destroy()
  osChart?.destroy()
  activityChart = null
  osChart = null

  if (activityCanvas.value && summary.value) {
    const days = summary.value.connections
    activityChart = new Chart(activityCanvas.value, {
      type: 'bar',
      data: {
        labels: days.map((d) => d.date.slice(5)),
        datasets: [
          {
            data: days.map((d) => d.count),
            backgroundColor: chartColor.value,
            borderRadius: 6,
            maxBarThickness: 22,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { grid: { display: false }, ticks: { color: '#64748b', font: { size: 11 } } },
          y: {
            beginAtZero: true,
            ticks: { precision: 0, color: '#64748b', font: { size: 11 } },
            grid: { color: '#f1f5f9' },
          },
        },
      },
    })
  }

  if (osCanvas.value && summary.value && summary.value.os.length > 0) {
    osChart = new Chart(osCanvas.value, {
      type: 'doughnut',
      data: {
        labels: summary.value.os.map((b) =>
          b.label === 'Unreported' ? t('dashboard.unreported') : b.label,
        ),
        datasets: [
          {
            data: summary.value.os.map((b) => b.count),
            backgroundColor: summary.value.os.map((_, idx) => PALETTE[idx % PALETTE.length] ?? chartColor.value),
            borderWidth: 2,
            borderColor: '#ffffff',
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '64%',
        plugins: {
          legend: {
            position: 'bottom',
            labels: { boxWidth: 10, padding: 14, color: '#475569', font: { size: 12 } },
          },
        },
      },
    })
  }
}

useVisibleRefresh(async (signal, background) => {
  try {
    if (background && summary.value) {
      const response = await apiRequest<DashboardSummary>('get', '/api/dashboard/summary', { signal })
      if (signal.aborted) return
      const days = response.data.connections
      summary.value.active_connections = response.data.active_connections
      summary.value.connections_14d_total = response.data.connections_14d_total
      summary.value.connections = days
      if (activityChart) {
        activityChart.data.labels = days.map((d) => d.date.slice(5))
        activityChart.data.datasets[0].data = days.map((d) => d.count)
        activityChart.update('none')
      }
      return
    }
    const [sumRes, peersRes] = await Promise.all([
      apiRequest<DashboardSummary>('get', '/api/dashboard/summary', { signal }),
      apiRequest<{ data: PeerRow[] }>('get', '/api/peers', { signal }),
    ])
    if (signal.aborted) return
    summary.value = sumRes.data
    const list = Array.isArray(peersRes.data?.data) ? peersRes.data.data : []
    const time = (p: PeerRow) => timestampMs(p.last_online) || 0
    recentPeers.value = [...list]
      .sort((a, b) => Number(!!b.online) - Number(!!a.online) || time(b) - time(a))
      .slice(0, 8)
    await nextTick()
    if (!signal.aborted) renderCharts()
  } catch (err) {
    if (signal.aborted) return
    console.error('Dashboard load failed:', err)
  }
})

onBeforeUnmount(() => {
  activityChart?.destroy()
  osChart?.destroy()
})
</script>
