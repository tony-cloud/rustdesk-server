import { reactive } from 'vue'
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
}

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

  // Strip IPv6 scope/zone suffix if present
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

/** Compact location label for table cells, e.g. "🇨🇳 Shenzhen, Guangdong" or "LAN". */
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

/** Rich tooltip text including country, region, city, ISP/org, ASN and privacy flags. */
export function formatIpGeoTooltip(geo: IpGeoRecord | undefined, lanLabel: string): string {
  if (!geo) return ''
  if (geo.is_private) return `${geo.ip} — ${lanLabel}`

  const lines: string[] = []
  const locParts: string[] = []
  for (const part of [geo.city, geo.subdivision, geo.country]) {
    const v = part?.trim()
    if (v && !locParts.some((p) => p.toLowerCase() === v.toLowerCase())) {
      locParts.push(v)
    }
  }
  if (locParts.length > 0) {
    lines.push(locParts.join(', '))
  }
  const net = [geo.org, geo.asn].filter(Boolean).join(' · ')
  if (net) {
    lines.push(net)
  }
  const flags: string[] = []
  if (geo.is_vpn) flags.push('VPN')
  if (geo.is_proxy) flags.push('Proxy')
  if (geo.is_hosting) flags.push('Hosting')
  if (flags.length > 0) {
    lines.push(flags.join(' / '))
  }
  return lines.join('\n')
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
