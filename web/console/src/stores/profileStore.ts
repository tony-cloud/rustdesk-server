/*!
=========================================================
* © 2024-2026 Ronan LE MEILLAT for SCTG Development
=========================================================
The profile of the signed-in user that the server stores for them: avatar, language, role, tenant,
and workspace capabilities.
*/
import { defineStore } from 'pinia'
import { apiRequest } from '@/utilities/http'
import { generateAvatar } from '@/utilities/avatar'
import { isLocale, setLocale } from '@/i18n'
import { useUserStore } from '@/stores/sctgDeskStore'

/** What `GET/PUT /api/user/profile` returns. */
export interface Profile {
  name: string
  email?: string | null
  admin: boolean
  avatar: string | null
  language: string | null
  /** 0 = member, 1 = system admin, 2 = tenant admin, 3 = external user. */
  role?: number
  team_guid?: string
  team_name?: string
  group_name?: string
  capabilities?: string[]
}

export const ROLE_MEMBER = 0
export const ROLE_SYSTEM_ADMIN = 1
export const ROLE_TENANT_ADMIN = 2
export const ROLE_EXTERNAL = 3

function validTimeZone(zone: string): boolean {
  if (!zone || /^[+-]/.test(zone)) return false
  try {
    new Intl.DateTimeFormat(undefined, { timeZone: zone })
    return true
  } catch {
    return false
  }
}

function timeZoneKey(): string | undefined {
  const name = useUserStore().user?.name
  return name ? 'sctgdesk.timeZone.' + name : undefined
}

export const useProfileStore = defineStore('profile', {
  state: () => ({
    avatar: null as string | null,
    webClientUrl: null as string | null,
    role: ROLE_MEMBER as number,
    teamGuid: '' as string,
    teamName: 'Default' as string,
    groupName: 'Default' as string,
    capabilities: [] as string[],
    loaded: false,
    dateLocale: undefined as string | undefined,
    timeZone: '',
  }),
  getters: {
    avatarUrl(state): string {
      return state.avatar || generateAvatar(useUserStore().user?.name ?? 'unknown')
    },
    isSystemAdmin(state): boolean {
      return state.role === ROLE_SYSTEM_ADMIN || (!state.loaded && !!useUserStore().user?.admin)
    },
    isTenantAdmin(state): boolean {
      return state.role === ROLE_TENANT_ADMIN
    },
    isAdminOrTenantAdmin(state): boolean {
      return (
        state.role === ROLE_SYSTEM_ADMIN ||
        state.role === ROLE_TENANT_ADMIN ||
        (!state.loaded && !!useUserStore().user?.admin)
      )
    },
    isExternal(state): boolean {
      return state.role === ROLE_EXTERNAL
    },
    roleLabelKey(state): string {
      switch (state.role) {
        case ROLE_SYSTEM_ADMIN:
          return 'roles.systemAdmin'
        case ROLE_TENANT_ADMIN:
          return 'roles.tenantAdmin'
        case ROLE_EXTERNAL:
          return 'roles.external'
        default:
          return 'roles.member'
      }
    },
  },
  actions: {
    hasCapability(cap: string): boolean {
      if (this.capabilities.length > 0) {
        return this.capabilities.includes(cap)
      }
      // Fallback before profile finishes loading.
      const admin = !!useUserStore().user?.admin
      if (admin) return true
      return ['dashboard', 'devices', 'addressBooks', 'connections', 'apiKeys'].includes(cap)
    },
    async load(): Promise<boolean> {
      try {
        const profile = (await apiRequest<Profile>('get', '/api/user/profile')).data
        this.avatar = profile.avatar ?? null
        this.role =
          typeof profile.role === 'number'
            ? profile.role
            : profile.admin
              ? ROLE_SYSTEM_ADMIN
              : ROLE_MEMBER
        this.teamGuid = profile.team_guid ?? ''
        this.teamName = profile.team_name || 'Default'
        this.groupName = profile.group_name || 'Default'
        this.capabilities = Array.isArray(profile.capabilities) ? profile.capabilities : []
        this.loaded = true
        const userStore = useUserStore()
        if (userStore.user) {
          userStore.user = {
            ...userStore.user,
            name: profile.name || userStore.user.name,
            email: profile.email ?? userStore.user.email,
            admin: profile.admin,
          }
          userStore.persistSession()
        }
        this.dateLocale = isLocale(profile.language) ? profile.language : undefined
        if (isLocale(profile.language)) {
          setLocale(profile.language)
        }
      } catch (err: any) {
        const status = err?.response?.status
        if (status === 401 || status === 403) {
          this.reset()
          return false
        }
        this.avatar = null
        this.loaded = true
      }
      try {
        const key = timeZoneKey()
        const zone = key && localStorage.getItem(key)
        this.timeZone = zone && validTimeZone(zone) ? zone : ''
      } catch {
        this.timeZone = ''
      }
      try {
        const reply = (await apiRequest<{ url: string | null }>('get', '/api/webclient')).data
        this.webClientUrl = reply.url || null
      } catch {
        this.webClientUrl = null
      }
      return true
    },
    async saveAvatar(avatar: string | null): Promise<void> {
      const profile = (await apiRequest<Profile>('put', '/api/user/profile', { data: { avatar } })).data
      this.avatar = profile.avatar ?? null
    },
    async saveLanguage(language: string): Promise<void> {
      setLocale(language)
      if (isLocale(language)) this.dateLocale = language
      await apiRequest('put', '/api/user/profile', { data: { language } })
    },
    saveTimeZone(zone: string): boolean {
      if (zone && !validTimeZone(zone)) return false
      this.timeZone = zone
      const key = timeZoneKey()
      if (!key) return true
      try {
        if (zone) localStorage.setItem(key, zone)
        else localStorage.removeItem(key)
      } catch {
        // The selection still applies to this session if storage is blocked.
      }
      return true
    },
    reset(): void {
      this.dateLocale = undefined
      this.timeZone = ''
      this.avatar = null
      this.webClientUrl = null
      this.role = ROLE_MEMBER
      this.teamGuid = ''
      this.teamName = 'Default'
      this.groupName = 'Default'
      this.capabilities = []
      this.loaded = false
    },
  },
})
