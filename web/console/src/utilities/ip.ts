import { reactive } from 'vue'
import { useProfileStore } from '@/stores/profileStore'
import { apiRequest } from '@/utilities/http'

export interface IpGeoRecord {
  ip: string
  is_private: boolean
  country: string
  country_code: string
  subdivision: string
  city: string
  org: string
  asn: string
  is_vpn: boolean
  is_proxy: boolean
  is_hosting: boolean
  fetched_at: number
  cached: boolean
  // Extended IPLocate intelligence fields
  continent?: string
  postal_code?: string
  time_zone?: string
  latitude?: number | null
  longitude?: number | null
  is_eu?: boolean
  calling_code?: string
  currency_code?: string
  is_anycast?: boolean
  is_satellite?: boolean
  asn_name?: string
  asn_netname?: string
  asn_route?: string
  asn_type?: string
  asn_domain?: string
  asn_rir?: string
  company_name?: string
  company_domain?: string
  company_type?: string
  is_abuser?: boolean
  is_anonymous?: boolean
  is_bogon?: boolean
  is_tor?: boolean
  is_icloud_relay?: boolean
  hosting_provider?: string
  hosting_domain?: string
  abuse_name?: string
  abuse_email?: string
  abuse_phone?: string
  abuse_address?: string
}

export type IpRiskLevel = 'private' | 'high' | 'medium' | 'hosting' | 'clean'

interface IpGeoLookupResponse {
  enabled: boolean
  cache_ttl_hours: number
  results: Record<string, IpGeoRecord>
}

const IPV4_MAPPED_DOTTED = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i
const IPV4_MAPPED_HEX = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i
const IPV4_WITH_PORT = /^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/
const BRACKETED_HOST = /^\[([^\]]+)\](?::\d+)?$/

/** Normalize IPv4-mapped IPv6 addresses (e.g. `::ffff:1.2.3.4`) and socket addresses to plain IP strings. */
export function normalizeIp(raw?: string | null): string {
  if (!raw) return ''
  let s = raw.trim()
  if (!s) return ''

  const bracketed = BRACKETED_HOST.exec(s)
  if (bracketed) {
    s = bracketed[1]
  } else {
    const v4Port = IPV4_WITH_PORT.exec(s)
    if (v4Port) {
      s = v4Port[1]
    }
  }

  const zoneIdx = s.indexOf('%')
  if (zoneIdx > 0) {
    s = s.slice(0, zoneIdx)
  }

  const mappedDotted = IPV4_MAPPED_DOTTED.exec(s)
  if (mappedDotted) {
    return mappedDotted[1]
  }

  const mappedHex = IPV4_MAPPED_HEX.exec(s)
  if (mappedHex) {
    const hi = parseInt(mappedHex[1], 16)
    const lo = parseInt(mappedHex[2], 16)
    if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
      return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`
    }
  }

  return s
}

/** Convert an ISO 3166-1 alpha-2 country code (e.g. "US", "CN") into a flag emoji. */
export function countryFlag(code?: string | null): string {
  if (!code || code.length !== 2) return ''
  const upper = code.toUpperCase()
  const a = upper.charCodeAt(0)
  const b = upper.charCodeAt(1)
  if (a < 65 || a > 90 || b < 65 || b > 90) return ''
  return String.fromCodePoint(0x1f1e6 + (a - 65), 0x1f1e6 + (b - 65))
}

/** Classify an IP record into an overall risk/network tier for quick visual assessment. */
export function classifyIpRisk(geo: IpGeoRecord | undefined): IpRiskLevel {
  if (!geo || geo.is_private) return 'private'
  if (geo.is_abuser || geo.is_tor) return 'high'
  if (geo.is_vpn || geo.is_proxy || geo.is_anonymous || geo.is_bogon) return 'medium'
  if (geo.is_hosting) return 'hosting'
  return 'clean'
}

/** Compact location label for table cells, e.g. "🇨🇳 Guangzhou, Guangdong" or "LAN". */
export function formatIpGeoLabel(geo: IpGeoRecord | undefined, lanLabel: string): string {
  if (!geo) return ''
  if (geo.is_private) return lanLabel

  const parts: string[] = []
  const pushUnique = (val?: string) => {
    const v = val?.trim()
    if (!v) return
    if (!parts.some((existing) => existing.toLowerCase() === v.toLowerCase())) {
      parts.push(v)
    }
  }

  pushUnique(geo.city)
  pushUnique(geo.subdivision)
  if (parts.length < 2) {
    pushUnique(geo.country)
  }
  if (parts.length === 0) {
    pushUnique(geo.country || geo.country_code || geo.org)
  }

  const flag = countryFlag(geo.country_code)
  const text = parts.join(', ')
  if (flag && text) return `${flag} ${text}`
  return text || flag
}

/** Full location line for the IP popover header. */
export function formatIpFullLocation(geo: IpGeoRecord | undefined, lanLabel: string): string {
  if (!geo) return ''
  if (geo.is_private) return lanLabel
  const parts: string[] = []
  for (const val of [geo.city, geo.subdivision, geo.country]) {
    const v = val?.trim()
    if (v && !parts.some((existing) => existing.toLowerCase() === v.toLowerCase())) {
      parts.push(v)
    }
  }
  const base = parts.join(', ')
  if (geo.continent) {
    return base ? `${base} · ${geo.continent}` : geo.continent
  }
  return base
}

/** Current local wall-clock time for an IANA time zone (e.g. "Asia/Shanghai"). */
export function formatLocalTimeInZone(timeZone?: string): string {
  if (!timeZone) return ''
  try {
    return new Intl.DateTimeFormat(useProfileStore().dateLocale, {
      timeZone,
      hour: '2-digit',
      minute: '2-digit',
    }).format(new Date())
  } catch {
    return ''
  }
}

export const ipGeoCache = reactive<Record<string, IpGeoRecord>>({})
const inflight = new Set<string>()

export function clearClientIpGeoCache(): void {
  for (const key of Object.keys(ipGeoCache)) {
    delete ipGeoCache[key]
  }
  inflight.clear()
}

export function getIpGeo(raw?: string | null): IpGeoRecord | undefined {
  const ip = normalizeIp(raw)
  return ip ? ipGeoCache[ip] : undefined
}

/** Batch-lookup geolocation for a list of IP strings via the server's 24h-cached IPLocate endpoint. */
export async function lookupIpGeo(rawIps: Iterable<string | null | undefined>): Promise<void> {
  const pending: string[] = []
  const seen = new Set<string>()
  for (const raw of rawIps) {
    const ip = normalizeIp(raw)
    if (!ip || seen.has(ip) || ipGeoCache[ip] || inflight.has(ip)) continue
    seen.add(ip)
    pending.push(ip)
  }
  if (pending.length === 0) return

  for (let i = 0; i < pending.length; i += 50) {
    const batch = pending.slice(i, i + 50)
    batch.forEach((ip) => inflight.add(ip))
    try {
      const res = await apiRequest<IpGeoLookupResponse>('post', '/api/ip-geo/lookup', {
        data: { ips: batch },
      })
      const results = res.data?.results ?? {}
      for (const [ip, rec] of Object.entries(results)) {
        ipGeoCache[normalizeIp(ip)] = rec
      }
    } catch {
      // Geolocation enrichment is best-effort and must never break device/connection tables.
    } finally {
      batch.forEach((ip) => inflight.delete(ip))
    }
  }
}
