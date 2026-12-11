<template>
  <div
    ref="triggerRef"
    class="inline-block max-w-full align-top"
    @mouseenter="scheduleOpen"
    @mouseleave="scheduleClose"
    @focusin="openImmediately"
    @focusout="scheduleClose"
  >
    <div class="flex items-center gap-1.5">
      <span
        v-if="normalizedIp"
        tabindex="0"
        :class="geo ? 'cursor-help decoration-slate-300 underline decoration-dotted underline-offset-2 hover:text-indigo-700 hover:decoration-indigo-400' : ''"
        class="font-mono text-xs text-slate-700 transition-colors focus:outline-none focus:text-indigo-700"
      >{{ normalizedIp }}</span>
      <span v-else class="font-mono text-xs text-slate-400">—</span>
      <span v-if="version" class="text-xs text-slate-400">v{{ version }}</span>
    </div>

    <div v-if="compactLabel" class="mt-0.5 flex flex-wrap items-center gap-1 text-xs text-slate-500">
      <span class="max-w-[190px] truncate">{{ compactLabel }}</span>
      <span
        v-if="geo?.is_abuser"
        class="rounded bg-rose-50 px-1 py-0.5 text-[10px] font-semibold text-rose-700 ring-1 ring-inset ring-rose-600/25"
      >{{ t('ipgeo.badges.abuser') }}</span>
      <span
        v-if="geo?.is_tor"
        class="rounded bg-rose-50 px-1 py-0.5 text-[10px] font-semibold text-rose-700 ring-1 ring-inset ring-rose-600/25"
      >Tor</span>
      <span
        v-if="geo?.is_vpn"
        class="rounded bg-amber-50 px-1 py-0.5 text-[10px] font-medium text-amber-700 ring-1 ring-inset ring-amber-600/20"
      >VPN</span>
      <span
        v-if="geo?.is_proxy"
        class="rounded bg-amber-50 px-1 py-0.5 text-[10px] font-medium text-amber-700 ring-1 ring-inset ring-amber-600/20"
      >{{ t('ipgeo.badges.proxy') }}</span>
      <span
        v-if="geo?.is_icloud_relay"
        class="rounded bg-sky-50 px-1 py-0.5 text-[10px] font-medium text-sky-700 ring-1 ring-inset ring-sky-600/20"
      >iCloud</span>
      <span
        v-if="geo?.is_hosting && !geo?.is_abuser && !geo?.is_tor && !geo?.is_vpn && !geo?.is_proxy"
        class="rounded bg-indigo-50 px-1 py-0.5 text-[10px] font-medium text-indigo-700 ring-1 ring-inset ring-indigo-600/20"
      >{{ t('ipgeo.badges.hosting') }}</span>
    </div>

    <Teleport to="body">
      <div
        v-if="isOpen && normalizedIp && geo"
        ref="popoverRef"
        role="tooltip"
        :style="popoverStyle"
        class="fixed z-50 w-[372px] max-w-[calc(100vw-24px)] overflow-hidden rounded-xl border border-slate-200/90 bg-white text-left text-xs text-slate-700 shadow-xl ring-1 ring-slate-900/5"
        @mouseenter="cancelClose"
        @mouseleave="scheduleClose"
      >
        <!-- Header with IP, copy button, and risk verdict -->
        <div :class="headerTintClass" class="border-b border-slate-200/80 px-3.5 py-2.5">
          <div class="flex items-center justify-between gap-2">
            <div class="flex items-center gap-1.5 min-w-0">
              <span v-if="flag" class="text-base leading-none">{{ flag }}</span>
              <span class="truncate font-mono text-sm font-semibold text-slate-900">{{ normalizedIp }}</span>
              <button
                type="button"
                :title="copied ? t('ipgeo.copied') : t('ipgeo.copyIp')"
                @click.stop="copyIp"
                class="rounded px-1.5 py-0.5 text-[11px] font-medium text-slate-500 hover:bg-white/80 hover:text-slate-900"
              >
                {{ copied ? t('ipgeo.copied') : t('ipgeo.copy') }}
              </button>
            </div>
            <span
              :class="verdictBadgeClass"
              class="shrink-0 inline-flex items-center rounded-full px-2 py-0.5 text-[11px] font-semibold ring-1 ring-inset"
            >
              {{ verdictLabel }}
            </span>
          </div>
          <div v-if="fullLocation" class="mt-1 truncate text-xs text-slate-600">
            {{ fullLocation }}
          </div>
        </div>

        <!-- Private / LAN explanation -->
        <div v-if="geo.is_private" class="px-3.5 py-3 text-xs text-slate-600">
          {{ t('ipgeo.privateDetail') }}
        </div>

        <!-- Full public IP intelligence -->
        <div v-else class="max-h-[70vh] overflow-y-auto divide-y divide-slate-100">
          <!-- Security / Privacy signals -->
          <div class="px-3.5 py-2.5">
            <div class="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
              {{ t('ipgeo.sections.security') }}
            </div>
            <div class="grid grid-cols-2 gap-1.5">
              <div
                v-for="sig in securitySignals"
                :key="sig.key"
                :class="sig.active ? sig.activeClass : 'bg-slate-50 text-slate-500 ring-slate-200/70'"
                class="flex items-center justify-between rounded-md px-2 py-1 text-[11px] ring-1 ring-inset"
              >
                <span class="truncate">{{ sig.label }}</span>
                <span :class="sig.active ? 'font-semibold' : 'text-slate-400'">
                  {{ sig.active ? t('ipgeo.yes') : t('ipgeo.no') }}
                </span>
              </div>
            </div>
          </div>

          <!-- Network & Organization -->
          <div class="px-3.5 py-2.5">
            <div class="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
              {{ t('ipgeo.sections.network') }}
            </div>
            <dl class="space-y-1">
              <div v-if="ispDisplay" class="grid grid-cols-[88px_1fr] gap-2">
                <dt class="text-slate-400">{{ t('ipgeo.fields.isp') }}</dt>
                <dd class="font-medium text-slate-800 break-words">{{ ispDisplay }}</dd>
              </div>
              <div v-if="companyDisplay" class="grid grid-cols-[88px_1fr] gap-2">
                <dt class="text-slate-400">{{ t('ipgeo.fields.company') }}</dt>
                <dd class="text-slate-700 break-words">
                  {{ companyDisplay }}
                  <span v-if="geo.company_domain" class="text-slate-400"> ({{ geo.company_domain }})</span>
                </dd>
              </div>
              <div v-if="networkTypeLabel" class="grid grid-cols-[88px_1fr] gap-2">
                <dt class="text-slate-400">{{ t('ipgeo.fields.usageType') }}</dt>
                <dd class="text-slate-700">{{ networkTypeLabel }}</dd>
              </div>
              <div v-if="asnDisplay" class="grid grid-cols-[88px_1fr] gap-2">
                <dt class="text-slate-400">{{ t('ipgeo.fields.asn') }}</dt>
                <dd class="font-mono text-[11px] text-slate-700 break-words">{{ asnDisplay }}</dd>
              </div>
              <div v-if="geo.asn_route" class="grid grid-cols-[88px_1fr] gap-2">
                <dt class="text-slate-400">{{ t('ipgeo.fields.route') }}</dt>
                <dd class="font-mono text-[11px] text-slate-700">{{ geo.asn_route }}</dd>
              </div>
              <div v-if="geo.hosting_provider" class="grid grid-cols-[88px_1fr] gap-2">
                <dt class="text-slate-400">{{ t('ipgeo.fields.hostingProvider') }}</dt>
                <dd class="text-slate-700 break-words">
                  {{ geo.hosting_provider }}
                  <span v-if="geo.hosting_domain" class="text-slate-400"> ({{ geo.hosting_domain }})</span>
                </dd>
              </div>
              <div v-if="geo.is_anycast || geo.is_satellite" class="grid grid-cols-[88px_1fr] gap-2">
                <dt class="text-slate-400">{{ t('ipgeo.fields.flags') }}</dt>
                <dd class="flex flex-wrap gap-1">
                  <span v-if="geo.is_anycast" class="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] font-medium text-slate-700">Anycast</span>
                  <span v-if="geo.is_satellite" class="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] font-medium text-slate-700">{{ t('ipgeo.badges.satellite') }}</span>
                </dd>
              </div>
            </dl>
          </div>

          <!-- Location & Timezone -->
          <div class="px-3.5 py-2.5">
            <div class="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
              {{ t('ipgeo.sections.location') }}
            </div>
            <dl class="space-y-1">
              <div v-if="geo.country || geo.country_code" class="grid grid-cols-[88px_1fr] gap-2">
                <dt class="text-slate-400">{{ t('ipgeo.fields.country') }}</dt>
                <dd class="text-slate-700">
                  {{ geo.country || geo.country_code }}
                  <span v-if="geo.country_code" class="text-slate-400"> ({{ geo.country_code }})</span>
                  <span v-if="geo.is_eu" class="ml-1 rounded bg-blue-50 px-1 py-0.5 text-[10px] font-medium text-blue-700">EU</span>
                </dd>
              </div>
              <div v-if="regionCityDisplay" class="grid grid-cols-[88px_1fr] gap-2">
                <dt class="text-slate-400">{{ t('ipgeo.fields.regionCity') }}</dt>
                <dd class="text-slate-700">{{ regionCityDisplay }}</dd>
              </div>
              <div v-if="geo.postal_code" class="grid grid-cols-[88px_1fr] gap-2">
                <dt class="text-slate-400">{{ t('ipgeo.fields.postal') }}</dt>
                <dd class="font-mono text-[11px] text-slate-700">{{ geo.postal_code }}</dd>
              </div>
              <div v-if="geo.time_zone" class="grid grid-cols-[88px_1fr] gap-2">
                <dt class="text-slate-400">{{ t('ipgeo.fields.timezone') }}</dt>
                <dd class="text-slate-700">
                  {{ geo.time_zone }}
                  <span v-if="localTimeInZone" class="ml-1 font-mono text-[11px] text-slate-500">({{ localTimeInZone }})</span>
                </dd>
              </div>
              <div v-if="coordsDisplay" class="grid grid-cols-[88px_1fr] gap-2">
                <dt class="text-slate-400">{{ t('ipgeo.fields.coords') }}</dt>
                <dd class="font-mono text-[11px] text-slate-600">{{ coordsDisplay }}</dd>
              </div>
            </dl>
          </div>

          <!-- Abuse contact (if reported) -->
          <div v-if="hasAbuseContact" class="px-3.5 py-2.5">
            <div class="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
              {{ t('ipgeo.sections.abuse') }}
            </div>
            <dl class="space-y-1">
              <div v-if="geo.abuse_name" class="grid grid-cols-[88px_1fr] gap-2">
                <dt class="text-slate-400">{{ t('ipgeo.fields.abuseName') }}</dt>
                <dd class="text-slate-700 break-words">{{ geo.abuse_name }}</dd>
              </div>
              <div v-if="geo.abuse_email" class="grid grid-cols-[88px_1fr] gap-2">
                <dt class="text-slate-400">{{ t('ipgeo.fields.abuseEmail') }}</dt>
                <dd class="font-mono text-[11px] text-slate-700 break-all">{{ geo.abuse_email }}</dd>
              </div>
              <div v-if="geo.abuse_phone" class="grid grid-cols-[88px_1fr] gap-2">
                <dt class="text-slate-400">{{ t('ipgeo.fields.abusePhone') }}</dt>
                <dd class="font-mono text-[11px] text-slate-700">{{ geo.abuse_phone }}</dd>
              </div>
            </dl>
          </div>
        </div>

        <!-- Footer -->
        <div class="flex items-center justify-between border-t border-slate-100 bg-slate-50/70 px-3.5 py-1.5 text-[10px] text-slate-400">
          <span>IPLocate.io</span>
          <span v-if="!geo.is_private">
            {{ geo.cached ? t('ipgeo.cacheHit') : t('ipgeo.liveLookup') }}
            <template v-if="fetchedTimeLabel"> · {{ fetchedTimeLabel }}</template>
          </span>
        </div>
      </div>
    </Teleport>
  </div>
</template>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref } from 'vue'
import { t } from '@/i18n'
import {
  classifyIpRisk,
  countryFlag,
  formatIpFullLocation,
  formatIpGeoLabel,
  formatLocalTimeInZone,
  getIpGeo,
  normalizeIp,
} from '@/utilities/ip'

const props = defineProps<{
  ip?: string | null
  version?: string | null
}>()

const triggerRef = ref<HTMLElement | null>(null)
const popoverRef = ref<HTMLElement | null>(null)
const isOpen = ref(false)
const copied = ref(false)
const popoverStyle = ref<Record<string, string>>({ top: '0px', left: '0px' })

let openTimer: number | null = null
let closeTimer: number | null = null
let copyTimer: number | null = null

const normalizedIp = computed(() => normalizeIp(props.ip))
const geo = computed(() => getIpGeo(props.ip))
const flag = computed(() => countryFlag(geo.value?.country_code))
const compactLabel = computed(() => formatIpGeoLabel(geo.value, t('ipgeo.lan')))
const fullLocation = computed(() => formatIpFullLocation(geo.value, t('ipgeo.lan')))
const riskLevel = computed(() => classifyIpRisk(geo.value))

const headerTintClass = computed(() => {
  switch (riskLevel.value) {
    case 'high':
      return 'bg-rose-50/80'
    case 'medium':
      return 'bg-amber-50/80'
    case 'hosting':
      return 'bg-indigo-50/60'
    case 'private':
      return 'bg-slate-50'
    default:
      return 'bg-emerald-50/50'
  }
})

const verdictBadgeClass = computed(() => {
  switch (riskLevel.value) {
    case 'high':
      return 'bg-rose-100 text-rose-800 ring-rose-600/30'
    case 'medium':
      return 'bg-amber-100 text-amber-800 ring-amber-600/30'
    case 'hosting':
      return 'bg-indigo-100 text-indigo-800 ring-indigo-600/25'
    case 'private':
      return 'bg-slate-200/80 text-slate-700 ring-slate-500/20'
    default:
      return 'bg-emerald-100 text-emerald-800 ring-emerald-600/25'
  }
})

const verdictLabel = computed(() => t(`ipgeo.verdict.${riskLevel.value}`))

const securitySignals = computed(() => {
  const g = geo.value
  return [
    {
      key: 'abuser',
      label: t('ipgeo.signals.abuser'),
      active: !!g?.is_abuser,
      activeClass: 'bg-rose-50 text-rose-700 ring-rose-600/25',
    },
    {
      key: 'tor',
      label: t('ipgeo.signals.tor'),
      active: !!g?.is_tor,
      activeClass: 'bg-rose-50 text-rose-700 ring-rose-600/25',
    },
    {
      key: 'vpn',
      label: t('ipgeo.signals.vpn'),
      active: !!g?.is_vpn,
      activeClass: 'bg-amber-50 text-amber-800 ring-amber-600/25',
    },
    {
      key: 'proxy',
      label: t('ipgeo.signals.proxy'),
      active: !!g?.is_proxy,
      activeClass: 'bg-amber-50 text-amber-800 ring-amber-600/25',
    },
    {
      key: 'anonymous',
      label: t('ipgeo.signals.anonymous'),
      active: !!g?.is_anonymous,
      activeClass: 'bg-amber-50 text-amber-800 ring-amber-600/25',
    },
    {
      key: 'hosting',
      label: t('ipgeo.signals.hosting'),
      active: !!g?.is_hosting,
      activeClass: 'bg-indigo-50 text-indigo-700 ring-indigo-600/25',
    },
    {
      key: 'icloud',
      label: t('ipgeo.signals.icloudRelay'),
      active: !!g?.is_icloud_relay,
      activeClass: 'bg-sky-50 text-sky-700 ring-sky-600/25',
    },
    {
      key: 'bogon',
      label: t('ipgeo.signals.bogon'),
      active: !!g?.is_bogon,
      activeClass: 'bg-amber-50 text-amber-800 ring-amber-600/25',
    },
  ]
})

const ispDisplay = computed(() => geo.value?.asn_name || geo.value?.org || '')
const companyDisplay = computed(() => {
  const name = geo.value?.company_name?.trim()
  if (!name) return ''
  if (name.toLowerCase() === ispDisplay.value.toLowerCase() && !geo.value?.company_domain) {
    return ''
  }
  return name
})

const networkTypeLabel = computed(() => {
  const raw = (geo.value?.asn_type || geo.value?.company_type || '').trim().toLowerCase()
  if (!raw) return ''
  const known = ['isp', 'hosting', 'business', 'education', 'government', 'banking']
  return known.includes(raw) ? t(`ipgeo.netTypes.${raw}`) : raw
})

const asnDisplay = computed(() => {
  const parts = [geo.value?.asn, geo.value?.asn_netname, geo.value?.asn_rir].filter(Boolean)
  return parts.join(' · ')
})

const regionCityDisplay = computed(() => {
  const parts: string[] = []
  for (const val of [geo.value?.subdivision, geo.value?.city]) {
    const v = val?.trim()
    if (v && !parts.some((p) => p.toLowerCase() === v.toLowerCase())) {
      parts.push(v)
    }
  }
  return parts.join(' · ')
})

const localTimeInZone = computed(() => formatLocalTimeInZone(geo.value?.time_zone))

const coordsDisplay = computed(() => {
  const lat = geo.value?.latitude
  const lon = geo.value?.longitude
  if (typeof lat !== 'number' || typeof lon !== 'number') return ''
  return `${lat.toFixed(4)}, ${lon.toFixed(4)}`
})

const hasAbuseContact = computed(() =>
  !!(geo.value?.abuse_name || geo.value?.abuse_email || geo.value?.abuse_phone),
)

const fetchedTimeLabel = computed(() => {
  const ts = geo.value?.fetched_at
  if (!ts) return ''
  try {
    return new Intl.DateTimeFormat(undefined, {
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    }).format(new Date(ts * 1000))
  } catch {
    return ''
  }
})

function updatePosition() {
  const trigger = triggerRef.value
  if (!trigger) return
  const rect = trigger.getBoundingClientRect()
  const margin = 12
  const gap = 8
  const popWidth = Math.min(372, window.innerWidth - margin * 2)
  const popHeight = popoverRef.value?.offsetHeight ?? 360

  let left = rect.left
  if (left + popWidth > window.innerWidth - margin) {
    left = Math.max(margin, window.innerWidth - popWidth - margin)
  }
  if (left < margin) {
    left = margin
  }

  let top = rect.bottom + gap
  if (top + popHeight > window.innerHeight - margin) {
    const above = rect.top - popHeight - gap
    if (above >= margin) {
      top = above
    } else {
      top = Math.max(margin, window.innerHeight - popHeight - margin)
    }
  }

  popoverStyle.value = {
    top: `${Math.round(top)}px`,
    left: `${Math.round(left)}px`,
  }
}

function clearTimers() {
  if (openTimer !== null) {
    window.clearTimeout(openTimer)
    openTimer = null
  }
  if (closeTimer !== null) {
    window.clearTimeout(closeTimer)
    closeTimer = null
  }
}

async function openNow() {
  if (!normalizedIp.value || !geo.value) return
  isOpen.value = true
  await nextTick()
  updatePosition()
}

function openImmediately() {
  clearTimers()
  void openNow()
}

function scheduleOpen() {
  if (!normalizedIp.value || !geo.value) return
  if (closeTimer !== null) {
    window.clearTimeout(closeTimer)
    closeTimer = null
  }
  if (isOpen.value) {
    updatePosition()
    return
  }
  openTimer = window.setTimeout(() => {
    openTimer = null
    void openNow()
  }, 110)
}

function cancelClose() {
  if (closeTimer !== null) {
    window.clearTimeout(closeTimer)
    closeTimer = null
  }
}

function scheduleClose() {
  if (openTimer !== null) {
    window.clearTimeout(openTimer)
    openTimer = null
  }
  closeTimer = window.setTimeout(() => {
    closeTimer = null
    isOpen.value = false
  }, 160)
}

async function copyIp() {
  if (!normalizedIp.value) return
  try {
    await navigator.clipboard.writeText(normalizedIp.value)
    copied.value = true
    if (copyTimer !== null) window.clearTimeout(copyTimer)
    copyTimer = window.setTimeout(() => {
      copied.value = false
      copyTimer = null
    }, 1500)
  } catch {
    // Ignore clipboard failure in non-secure contexts
  }
}

onBeforeUnmount(() => {
  clearTimers()
  if (copyTimer !== null) window.clearTimeout(copyTimer)
})
</script>
