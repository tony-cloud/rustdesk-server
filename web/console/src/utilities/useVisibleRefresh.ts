import { onBeforeUnmount, onMounted } from 'vue'

// Limit how long authenticated polls can extend an unattended session.
const IDLE_MS = 6 * 60_000
const activityEvents = ['pointerdown', 'keydown', 'wheel']

export function useVisibleRefresh(load: (signal: AbortSignal, background: boolean) => Promise<void>) {
  let pending: AbortController | undefined
  let timer: number | undefined
  let mounted = false
  let initial = true
  let lastActivity = Date.now()

  async function refresh(background = false) {
    if (!mounted || (background && (document.hidden || pending))) return
    pending?.abort()
    const controller = new AbortController()
    pending = controller
    const timeout = window.setTimeout(() => controller.abort(), 30_000)
    const isPoll = background && !initial
    initial = false
    try {
      await load(controller.signal, isPoll)
    } finally {
      window.clearTimeout(timeout)
      controller.abort()
      if (pending === controller) pending = undefined
    }
  }

  function poll() {
    if (Date.now() - lastActivity < IDLE_MS) void refresh(true)
  }

  function onActivity(event: Event) {
    if (document.hidden || !event.isTrusted) return
    const now = Date.now()
    const idle = now - lastActivity >= IDLE_MS
    lastActivity = now
    if (idle || event.type === 'visibilitychange') poll()
  }

  onMounted(() => {
    mounted = true
    poll()
    timer = window.setInterval(poll, 30_000)
    document.addEventListener('visibilitychange', onActivity)
    for (const type of activityEvents) {
      document.addEventListener(type, onActivity, { capture: true, passive: true })
    }
  })
  onBeforeUnmount(() => {
    mounted = false
    pending?.abort()
    window.clearInterval(timer)
    document.removeEventListener('visibilitychange', onActivity)
    for (const type of activityEvents) {
      document.removeEventListener(type, onActivity, true)
    }
  })

  return refresh
}
