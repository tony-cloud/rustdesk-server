import { t, tMap } from '@/i18n'
import { formatTimestamp } from '@/utilities/dateTime'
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
  aliases?: { id: string; hostname: string | null }[]
  peer_id?: string | null
  peer_guid?: string | null
  hostname?: string | null
  enrolled?: boolean
  pending_approval?: boolean
  pending_peer_ids?: string[]
  pending_shared?: boolean
}
export type EnrollmentSettings = { auto_approve_verified: boolean; revision: string }
export type BootstrapRequest = {
  request_id: string
  fingerprint: string
  platform: 'windows' | 'macos' | 'linux'
  requires_peer?: boolean
  verified_peer_id?: string | null
  managed_password_requested?: boolean
  approved: boolean
  expires_at: number
}
export type RecoveryRequest = {
  current_peer_id: string
  request_id: string
  peer_id: string
  platform: string
  fingerprint: string
  peer_fingerprint: string
  registered_fingerprint: string
  can_replace: boolean
  state: 'pending' | 'conflict' | 'rejected' | 'independent'
  reason: 'identity_changed' | 'unverified_host' | 'instance_overlap'
  expires_at: number
}
export type DeviceStatus = {
  host_verification?: {
    invalid?: boolean
    choices: { peer_id: string; peer_fingerprint: string; selection: string }[]
    pending: { peer_id: string; expires_at: number } | null
  } | null
  recovery_requests?: RecoveryRequest[]
  revision: string
  group_id: string | null
  template_id: string | null
  effective_template_id: string | null
  ticket_pending: boolean
  bootstrap_requests?: BootstrapRequest[]
  managed_password?: {
    state: 'active' | 'unbound' | 'not_issued' | 'pending' | 'expired' | 'inactive'
    peer_id?: string | null
    expires_at?: number | null
    tenant_access?: boolean
  }
  registrations?: {
    peers: { id: string; enabled: boolean; selectable?: boolean; host_check?: string }[]
    same_team: boolean
    reason: 'unique' | 'duplicate' | 'disabled' | 'team_mismatch' | 'missing'
  }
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
    pending_restart?: boolean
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
export const classKeys = ['runtime', 'restrict-only', 'local-admin-only', 'build-only', 'unsupported'] as const
export const platforms: Record<string, string> = {
  windows: 'Windows', macos: 'macOS', linux: 'Linux', android: 'Android', ios: 'iOS', web: 'Web',
}

export function modeLabel(mode: Mode): string {
  return t(`policy.modes.${mode}`)
}

export function sourceLabel(source: EffectiveSource): string {
  return tMap('policy.sources', source, source)
}

export function classLabel(classification: string): string {
  return tMap('policy.classes', classification, classification)
}

export function effectLabel(effect: string): string {
  return effect === 'unavailable' ? '' : tMap('policy.effects', effect, '')
}

export function categoryLabel(category: string): string {
  return tMap('policy.categories', category, category)
}

export function entryLabel(entry: Pick<CatalogEntry, 'key' | 'label'>): string {
  return tMap('policy.entries', entry.key, entry.label)
}

export function entryReason(reason: string): string {
  return reason ? tMap('policy.reasons', reason, reason) : ''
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
      body?.error ?? t('policy.errors.requestFailed', { status: response.status }),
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
  return error instanceof PolicyRequestError ? error.message : t('policy.errors.unreachable')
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
  if (value === false && entry?.classification === 'restrict-only') return t('policy.values.deny')
  if (entry?.key === 'relay-fallback-delay') return t('policy.values.seconds', { value: String(value) })
  if (entry?.key === 'auto-disconnect-timeout') return t('policy.values.minutes', { value: String(value) })
  if (entry?.key === 'peer-card-ui-type') {
    const uiMap: Record<string, string> = {
      '0': t('policy.values.bigTiles'),
      '1': t('policy.values.smallTiles'),
      '2': t('policy.values.list'),
    }
    return uiMap[String(value)] ?? String(value)
  }
  if (typeof value === 'string' && value === '') return t('policy.values.empty')
  if (entry && isFreeText(entry) && typeof value === 'string') {
    return entry.key.endsWith('password') ? t('policy.values.hidden') : value
  }
  if (typeof value === 'boolean') return value ? t('policy.values.on') : t('policy.values.off')
  if (typeof value === 'string' && entry && entry.key !== 'lang') {
    return tMap('policy.values.enums', value, value)
  }
  if (entry?.key === 'lang' && value === 'default') {
    return tMap('policy.values.enums', 'default', 'default')
  }
  return String(value)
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
  return value ? formatTimestamp(value) : '—'
}
