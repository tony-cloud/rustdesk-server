/*!
=========================================================
* © 2024-2026 Ronan LE MEILLAT for SCTG Development
=========================================================
Opens the separate web client. A device can be passed in the query or through an `{id}` placeholder.
*/
import { useProfileStore } from '@/stores/profileStore'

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

export function openWebClient(deviceId?: string): void {
  const url = webClientUrl(deviceId)
  if (url) {
    window.open(url, '_blank', 'noopener,noreferrer')
  }
}
