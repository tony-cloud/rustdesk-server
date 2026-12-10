import { apiRequest } from '@/utilities/http'

export type PolicyValue = boolean | string | number
export type Mode = 'defaults' | 'enforced'
export type Rules = Record<Mode, Record<string, PolicyValue>>
export type ScopeKind = 'global' | 'template' | 'group' | 'device'
export type Scope = { kind: ScopeKind; id: string }
export type Resolved = { value: PolicyValue; scope: Scope }
export type CatalogEntry = {
  key: string
  label: string
  category: string
  domain: string
  value_type: 'boolean' | 'string' | 'enum' | 'integer' | 'decimal'
  allowed_values: PolicyValue[]
  numeric_range?: { min: number; max: number; scale: number }
  platforms: string[]
  modes: ('default' | 'enforced')[]
  effect: string
  classification: string
  reason: string
}
export type CatalogReply = {
  catalog: { schema_version: number; sha256: string; entries: CatalogEntry[] }
  delivery: { authority: string; fingerprint: string } | null
}
export type EffectiveSource = 'fixed' | 'enforced' | 'local' | 'default' | 'permission_ceiling' | 'session_dependent' | 'unsupported'
export type EffectiveReport = { revision: string; at: number; sources: Record<string, EffectiveSource> }
export type ScopeReply = {
  revision: string
  group_id: string | null
  template_id: string | null
  effective_template_id: string | null
  scope: Scope
  rules: Rules
  inherited: Record<Mode, Record<string, Resolved>>
  effective_report: EffectiveReport | null
  history: { revision: string; actor?: string; at?: number }[]
}
export type Group = { id: string; name: string; devices: number }
export type Template = {
  id: string
  name: string
  description: string
  is_default: boolean
  devices: number
  rule_count: number
}
export type Device = {
  guid: string
  group_id: string | null
  template_id: string | null
  effective_template_id: string | null
  peer_id?: string | null
  peer_guid?: string | null
  hostname?: string | null
  enrolled?: boolean
}
export type DeviceStatus = {
  revision: string
  group_id: string | null
  template_id: string | null
  effective_template_id: string | null
  ticket_pending: boolean
  enrollment: {
    fingerprint: string
    authority: string
    platform: string
    disposition: 'active' | 'revoked'
    status: 'pending' | 'applied' | 'revoked' | 'unsupported' | 'catalog_mismatch'
    target_revision: string
    delivered_revision: string | null
    applied_revision: string | null
    last_sync_at: number | null
    unsupported: string[]
    effective_report: EffectiveReport | null
  } | null
}
export type AuditEvent = {
  revision: string
  actor: string
  action: string
  target_kind: ScopeKind
  target_id: string
  outcome: string
  at: number
}

export const modes: Mode[] = ['defaults', 'enforced']
export const modeLabels: Record<Mode, string> = { defaults: 'Default', enforced: 'Enforced' }
export const sourceLabels: Record<EffectiveSource, string> = {
  fixed: 'Fixed build or system setting',
  enforced: 'Enforced policy',
  local: 'Saved local setting',
  default: 'Policy default',
  permission_ceiling: 'Host permission restriction',
  session_dependent: 'Depends on the session',
  unsupported: 'Unsupported in this build',
}
export const classes: Record<string, string> = {
  runtime: 'Runtime setting',
  'restrict-only': 'Restriction only',
  'local-admin-only': 'Local administrator',
  'build-only': 'Build only',
  unsupported: 'Unsupported',
}
export const effects: Record<string, string> = {
  'next-connection': 'Next connection',
  'next-use': 'Next use',
  'next-app-start': 'Next app start',
}
export const platforms: Record<string, string> = {
  windows: 'Windows', macos: 'macOS', linux: 'Linux', android: 'Android', ios: 'iOS', web: 'Web',
}

export const emptyRules = (): Rules => ({ defaults: {}, enforced: {} })

export function scopePath(scope: Scope): string {
  return `/scopes/${scope.kind}/${encodeURIComponent(scope.id)}`
}

export function devicePath(guid: string): string {
  return `/devices/${encodeURIComponent(guid)}`
}

export async function request<T>(
  method: 'get' | 'post' | 'put' | 'delete', path: string, data?: object,
): Promise<T> {
  const response = await apiRequest<T | { error?: string; current_revision?: string }>(
    method, `/api/policy/v1${path}`, { data, accept: [401, 403, 404, 409, 422, 503] },
  )
  if (response.status >= 400) {
    const body = response.data as { error?: string; current_revision?: string } | undefined
    throw new PolicyRequestError(
      body?.error ?? `Managed settings request failed (${response.status}).`,
      response.status === 409 && !!body?.current_revision,
    )
  }
  return response.data as T
}

export class PolicyRequestError extends Error {
  constructor(message: string, readonly conflict: boolean) {
    super(message)
  }
}

export function showError(error: unknown): string {
  return error instanceof PolicyRequestError ? error.message : 'Could not reach the managed settings API.'
}

export function isFreeText(entry: CatalogEntry): boolean {
  return entry.value_type === 'string' && entry.allowed_values.length === 0
}

export function deviceLabel(device: Device): string {
  if (device.hostname && device.peer_id) return `${device.hostname} (${device.peer_id})`
  if (device.peer_id) return device.peer_id
  return device.guid
}

export function formatValue(value: PolicyValue, entry?: CatalogEntry): string {
  if (value === false && entry?.classification === 'restrict-only') return 'Deny'
  if (entry?.key === 'relay-fallback-delay') return `${value} s`
  if (entry?.key === 'auto-disconnect-timeout') return `${value} min`
  if (entry?.key === 'peer-card-ui-type') {
    return { '0': 'Big tiles', '1': 'Small tiles', '2': 'List' }[String(value)] ?? String(value)
  }
  if (typeof value === 'string' && value === '') return '(empty)'
  return typeof value === 'boolean' ? (value ? 'On' : 'Off') : String(value)
}

export function allowsValue(entry: CatalogEntry, value: unknown): value is PolicyValue {
  if (entry.value_type === 'integer' && entry.numeric_range) {
    const { min, max, scale } = entry.numeric_range
    return scale === 1 && typeof value === 'number' && Number.isInteger(value)
      && value >= min && value <= max
  }
  if (isFreeText(entry)) {
    return typeof value === 'string' && value.length <= 1024 && !/[\0\r\n]/.test(value)
  }
  if (entry.value_type !== 'decimal') return entry.allowed_values.includes(value as PolicyValue)
  const range = entry.numeric_range
  if (!range || typeof value !== 'number' || !Number.isFinite(value)) return false
  const units = Math.round(value * range.scale)
  return Number.isFinite(units) && units >= range.min && units <= range.max && units / range.scale === value
}

export function time(value: number | null | undefined): string {
  return value ? new Date(value * 1000).toLocaleString() : '—'
}
