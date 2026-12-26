import { apiRequest } from '@/utilities/http'
import { t } from '@/i18n'

export interface PasswordScope {
  scope_kind: 'tenant' | 'group'
  scope_id: string
  name: string
  effect: 'inherit' | 'allow' | 'deny'
  interval_seconds: number | null
  activated: boolean
}

export type PasswordChange = Pick<PasswordScope, 'scope_kind' | 'scope_id' | 'effect' | 'interval_seconds'> & {
  activate: boolean
  base_revision: string
}

export interface PasswordHost {
  peer_guid: string
  peer_id: string
  enrollment_id: string
  tenant_guid: string | null
  group_id: string | null
  enabled: boolean
  source: string
  interval_seconds: number | null
  password_epoch: number
  confirmed_epoch: number | null
  offered_epoch: number | null
  rotation_pending: boolean
  password_deadline: number | null
  delivery_revision: string
  delivery_status: 'pending' | 'acknowledged' | 'disabled' | 'legacy'
  last_contact: number | null
  local_blocked: boolean
  lease_expires_at: number | null
  legacy_expires_at: number | null
  can_reveal: boolean
  owner: { user_guid: string; username: string; verified: boolean } | null
}

export interface PasswordInventory {
  revision: string
  scopes: PasswordScope[]
  hosts: PasswordHost[]
}

export interface PasswordPreview {
  preview: string
  hosts: (PasswordHost & { revoke: boolean })[]
  revocations: number
}

const path = '/api/policy/v2/passwords'

export const passwords = {
  async read() {
    return (await apiRequest<PasswordInventory>('get', path, { redirect: 'error' })).data
  },
  async preview(change: PasswordChange) {
    return (await apiRequest<PasswordPreview>('post', path + '/preview', { data: change, redirect: 'error' })).data
  },
  async apply(change: PasswordChange, preview: string) {
    await apiRequest('post', path + '/apply', { data: { ...change, preview }, redirect: 'error' })
  },
  async setOwner(host: PasswordHost, user_guid: string, verified: boolean, base_revision: string) {
    await apiRequest('post', path + '/owner', {
      data: { peer_guid: host.peer_guid, enrollment_id: host.enrollment_id, user_guid, verified, base_revision },
      redirect: 'error',
    })
  },
  async rotate(host: PasswordHost, revoke: boolean) {
    await apiRequest('post', path + '/rotate', {
      data: {
        peer_guid: host.peer_guid,
        base_revision: host.delivery_revision,
        expected_epoch: host.password_epoch,
        revoke_access: revoke,
      },
      redirect: 'error',
    })
  },
}

export const units = [
  { seconds: 86400, key: 'days' },
  { seconds: 3600, key: 'hours' },
  { seconds: 60, key: 'minutes' },
  { seconds: 1, key: 'seconds' },
]

export function intervalUnit(seconds: number | null) {
  return seconds ? units.find(unit => seconds % unit.seconds === 0)! : units[1]
}

export function intervalLabel(seconds: number | null) {
  if (!seconds) return t('policy.passwords.unspecified')
  const unit = intervalUnit(seconds)
  return t('policy.passwords.duration.' + unit.key, { count: seconds / unit.seconds })
}
