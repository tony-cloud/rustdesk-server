/*!
=========================================================
* © 2024-2026 Ronan LE MEILLAT for SCTG Development
=========================================================
Opens the separate web client and hands off the active console login session so users
do not have to sign in a second time.
*/
import { t } from '@/i18n'
import { useProfileStore } from '@/stores/profileStore'
import { useUserStore } from '@/stores/sctgDeskStore'
import { apiRequest } from '@/utilities/http'
import { tcDeskLogo } from '@/utilities/viteHelper'

interface HandoffResponse {
  code?: string
  issuer?: string | null
  rendezvous?: string | null
  relay?: string | null
  key?: string | null
  webclient_url?: string | null
}

/** True when the server has a web client configured: the "connect" buttons are only shown then. */
export function webClientAvailable(): boolean {
  return !!useProfileStore().webClientUrl
}

export function webClientUrl(deviceId?: string): string | null {
  const base = useProfileStore().webClientUrl
  if (!base || base.includes('{token}') || base.includes('{user}')) {
    return null
  }
  try {
    const usesTemplate = base.includes('{id}')
    const replaced = base.replaceAll('{id}', encodeURIComponent(deviceId ?? ''))
    const url = new URL(replaced, window.location.origin)
    const loopback = url.hostname === 'localhost' || /^127(?:\.\d{1,3}){3}$/.test(url.hostname) || url.hostname === '[::1]'
    if (url.username || url.password || (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback))) {
      return null
    }
    if (deviceId && !usesTemplate) {
      url.searchParams.set('id', deviceId)
    }
    return url.toString()
  } catch {
    return null
  }
}

/** Opens the device in the installed TcDesk client. */
export function nativeClientUrl(deviceId: string): string {
  return `tcdesk://${encodeURIComponent(deviceId)}`
}

function seedSameOriginWebClientStorage(info: HandoffResponse): void {
  const userStore = useUserStore()
  const token = typeof userStore.api_configuration?.accessToken === 'string'
    ? userStore.api_configuration.accessToken
    : ''
  if (!token) return

  const issuer = (info.issuer || window.location.origin).replace(/\/$/, '')
  const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
  const rendezvous = info.rendezvous || `${wsProto}//${window.location.host}/ws/id`
  const key = info.key || ''

  try {
    localStorage.setItem('api-server', issuer)
    localStorage.setItem('custom-rendezvous-server', rendezvous)
    if (info.relay) {
      localStorage.setItem('relay-server', info.relay)
    }
    if (key) {
      localStorage.setItem('key', key)
    }
    localStorage.setItem('web-account-credential', JSON.stringify({
      issuer,
      rendezvous,
      key,
      token,
    }))
    if (userStore.user) {
      localStorage.setItem('option:local:user_info', JSON.stringify({
        name: userStore.user.name,
        email: (userStore.user as any).email || '',
        status: 1,
        is_admin: !!(userStore.user as any).admin,
      }))
    }
  } catch {
    // Ignore storage quota or private-mode restrictions.
  }
}

export function clearWebClientCredential(): void {
  try {
    localStorage.removeItem('web-account-credential')
    localStorage.removeItem('option:local:access_token')
    localStorage.removeItem('option:local:user_info')
  } catch {
    // Ignore storage errors.
  }
}

function showWebClientLoading(popup: Window): void {
  try {
    const doc = popup.document
    doc.title = 'TcDesk Web'
    doc.documentElement.style.colorScheme = 'light dark'
    doc.body.style.cssText = `
      margin: 0; min-height: 100vh; font: 14px system-ui, sans-serif;
      display: flex; flex-direction: column; gap: 12px;
      align-items: center; justify-content: center;
    `
    const logo = doc.createElement('img')
    logo.src = new URL(tcDeskLogo, window.location.href).href
    logo.alt = ''
    logo.width = logo.height = 44
    const heading = doc.createElement('h1')
    heading.textContent = doc.title
    heading.style.cssText = 'margin: 0; font-size: 20px'
    const label = doc.createElement('label')
    label.textContent = t('common.loading')
    label.style.textAlign = 'center'
    const progress = doc.createElement('progress')
    progress.style.cssText = 'display: block; margin-top: 8px'
    label.append(progress)
    doc.body.append(logo, heading, label)
  } catch {
    // Continue the handoff if the browser restricts popup document access.
  }
}

export function openWebClient(deviceId?: string): void {
  const baseUrl = webClientUrl(deviceId)
  if (!baseUrl) return

  const userStore = useUserStore()
  const hasSession = !!(userStore.api_configuration?.accessToken && userStore.user)
  if (!hasSession) {
    window.open(baseUrl, '_blank', 'noopener,noreferrer')
    return
  }

  // Open the target window synchronously inside the click gesture so pop-up blockers allow it,
  // then hand off the login session via same-origin storage and a 60s single-use #handoff code.
  const popup = window.open('about:blank', '_blank')
  if (popup) showWebClientLoading(popup)
  const navigate = (target: string) => {
    if (popup) {
      try {
        popup.opener = null
      } catch {
        // Ignore cross-origin opener errors.
      }
      popup.location.replace(target)
    } else {
      window.open(target, '_blank', 'noopener,noreferrer')
    }
  }

  void (async () => {
    const controller = new AbortController()
    const timeout = setTimeout(() => controller.abort(), 10_000)
    try {
      const response = await apiRequest<HandoffResponse>('post', '/api/webclient/handoff', {
        accept: [401, 403, 404],
        signal: controller.signal,
      })
      if (popup?.closed) return
      const target = new URL(baseUrl)
      if (response.status === 200 && response.data) {
        if (target.origin === window.location.origin) {
          seedSameOriginWebClientStorage(response.data)
        }
        if (response.data.code) {
          const hashParams = new URLSearchParams(target.hash.replace(/^#/, ''))
          hashParams.set('handoff', response.data.code)
          target.hash = hashParams.toString()
        }
      } else if (target.origin === window.location.origin) {
        seedSameOriginWebClientStorage({})
      }
      navigate(target.toString())
    } catch {
      if (popup?.closed) return
      try {
        const target = new URL(baseUrl)
        if (target.origin === window.location.origin) {
          seedSameOriginWebClientStorage({})
        }
      } catch {
        // Ignore URL parsing fallback errors.
      }
      navigate(baseUrl)
    } finally {
      clearTimeout(timeout)
    }
  })()
}
