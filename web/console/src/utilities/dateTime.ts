import { computed } from 'vue'
import { t } from '@/i18n'
import { useProfileStore } from '@/stores/profileStore'

/** SQLite timestamps without a zone are UTC. Keep any explicit RFC 3339 offset. */
export function timestampMs(value: string | number | null | undefined): number {
  if (typeof value === 'number') return new Date(value * 1000).getTime()
  const iso = value?.trim().replace(' ', 'T')
  if (!iso || !/^\d{4}-\d\d-\d\dT\d\d:\d\d/.test(iso)) return NaN
  return Date.parse(/(?:Z|[+-]\d\d:?\d\d)$/i.test(iso) ? iso : iso + 'Z')
}

const formats = computed(() => {
  const { dateLocale, timeZone } = useProfileStore()
  const date: Intl.DateTimeFormatOptions = {
    timeZone: timeZone || undefined, year: 'numeric', month: '2-digit', day: '2-digit',
  }
  return {
    date: new Intl.DateTimeFormat(dateLocale, date),
    dateTime: new Intl.DateTimeFormat(dateLocale, {
      ...date, hour: '2-digit', minute: '2-digit', second: '2-digit', timeZoneName: 'short',
    }),
    compact: new Intl.DateTimeFormat(dateLocale, {
      ...date, year: undefined, hour: '2-digit', minute: '2-digit',
    }),
  }
})

export function formatTimestamp(value: string | number | null | undefined, style: 'dateTime' | 'date' | 'compact' = 'dateTime'): string {
  const ms = timestampMs(value)
  if (!Number.isFinite(ms)) return typeof value === 'string' && value.trim() ? value : '—'
  return formats.value[style].format(ms)
}

export function formatLastSeen(raw: string): string {
  if (!raw || raw.startsWith('2011-11-16') || raw.startsWith('1901-')) {
    return t('devices.neverSeen')
  }
  return formatTimestamp(raw)
}
