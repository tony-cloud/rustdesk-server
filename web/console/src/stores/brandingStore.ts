import { computed, ref, watch, watchEffect } from 'vue'
import { defineStore } from 'pinia'
import { useProfileStore } from '@/stores/profileStore'
import { useUserStore } from '@/stores/sctgDeskStore'
import { basePath } from '@/utilities/api'
import { type Branding, DEFAULT_COLOR, DEFAULT_TITLE, palette, requestBranding, validColor } from '@/utilities/branding'

export const useBrandingStore = defineStore('branding', () => {
  const profile = useProfileStore()
  const session = useUserStore()
  const brand = ref<Branding | null>(null)
  const personal = ref('')
  const loading = ref(false)
  const scope = computed(() => {
    const name = session.user?.name
    if (!profile.loaded || !name || !session.api_configuration?.accessToken) return ''
    return 'tcdesk.color.' + JSON.stringify([session.api_configuration.basePath || basePath, profile.teamGuid, name])
  })
  const accent = computed(() => personal.value || brand.value?.accent_color || DEFAULT_COLOR)
  const colors = computed(() => palette(accent.value))
  const title = computed(() => brand.value?.web_title || DEFAULT_TITLE)

  watch([scope, () => session.api_configuration?.accessToken], async ([key], _, onCleanup) => {
    let current = true
    onCleanup(() => { current = false })
    personal.value = ''
    brand.value = null
    loading.value = !!key
    if (!key) return
    try {
      const saved = localStorage.getItem(key)
      if (validColor(saved)) personal.value = saved
    } catch {
      // Private browsing can disable local storage.
    }
    try {
      const result = await requestBranding(null)
      if (current && result.tenant_guid === (profile.teamGuid || null)) brand.value = result
    } catch {
      // Older servers have no branding endpoint. Personal colors still work.
    } finally {
      if (current) loading.value = false
    }
  }, { immediate: true })

  watchEffect(() => {
    document.title = scope.value ? title.value : 'TcDesk Console'
    for (const [property, value] of Object.entries(colors.value)) {
      document.documentElement.style.setProperty(property, value)
    }
  })

  function setPersonal(color: string): boolean {
    if (!scope.value || (color && !validColor(color))) return false
    personal.value = color
    try {
      if (color) localStorage.setItem(scope.value, color)
      else localStorage.removeItem(scope.value)
      return true
    } catch {
      return false
    }
  }

  return { accent, brand, colors, loading, personal, scope, setPersonal, title }
})
