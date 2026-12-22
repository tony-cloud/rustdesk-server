<!--
=========================================================
* © 2024-2026 Ronan LE MEILLAT for SCTG Development
* Redesigned modern left-sidebar multi-tenant console shell.
=========================================================
-->
<template>
  <div class="min-h-screen bg-slate-50 text-slate-900 flex">
    <!-- Mobile backdrop -->
    <div
      v-if="mobileMenuOpen"
      class="fixed inset-0 z-40 bg-slate-900/40 backdrop-blur-[1px] lg:hidden"
      @click="mobileMenuOpen = false"
    />

    <!-- Left Sidebar -->
    <aside
      :class="[
        'fixed inset-y-0 left-0 z-50 flex w-64 flex-col border-r border-slate-200 bg-white transition-transform duration-200 ease-out lg:sticky lg:top-0 lg:h-screen lg:shrink-0 lg:translate-x-0',
        mobileMenuOpen ? 'translate-x-0' : '-translate-x-full',
      ]"
    >
      <!-- Brand + Workspace Badge -->
      <div class="flex shrink-0 items-start justify-between border-b border-slate-100 px-4 py-4">
        <div class="min-w-0 flex-1">
          <img class="mb-2 aspect-[4/1] w-40 max-w-full object-contain" :src="logoUrl(branding.brand?.logo_png)"
            :alt="branding.brand?.logo_png ? branding.title : 'Tonycloud'" />
          <div class="min-w-0">
            <div class="truncate text-sm font-semibold tracking-tight text-slate-900" :title="branding.title">{{ branding.title }}</div>
            <div class="flex items-center gap-1.5">
              <span class="truncate text-xs text-slate-500">{{ profileStore.teamName }}</span>
              <span
                :class="roleBadgeClass"
                class="inline-flex shrink-0 items-center rounded-full px-1.5 py-0.5 text-[10px] font-medium"
              >
                {{ t(profileStore.roleLabelKey) }}
              </span>
            </div>
          </div>
        </div>
        <button
          type="button"
          class="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-600 lg:hidden"
          @click="mobileMenuOpen = false"
        >
          <span class="sr-only">{{ t('common.close') }}</span>
          <XMarkIcon class="h-5 w-5" />
        </button>
      </div>

      <!-- Navigation Sections -->
      <nav class="flex-1 overflow-y-auto px-3 py-4 space-y-6" aria-label="Sidebar">
        <div v-for="section in navSections" :key="section.id">
          <p class="px-2.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            {{ t(section.labelKey) }}
          </p>
          <ul class="mt-2 space-y-0.5">
            <li v-for="item in section.items" :key="item.key">
              <button
                type="button"
                @click="selectPage(item.key)"
                :aria-current="currentPage === item.key ? 'page' : undefined"
                :class="[
                  currentPage === item.key
                    ? 'bg-indigo-50 text-indigo-700 font-semibold'
                    : 'text-slate-600 hover:bg-slate-100/80 hover:text-slate-900 font-medium',
                  'group flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm transition-colors',
                ]"
              >
                <component
                  :is="item.icon"
                  :class="[
                    currentPage === item.key
                      ? 'text-indigo-600'
                      : 'text-slate-400 group-hover:text-slate-600',
                    'h-4 w-4 shrink-0',
                  ]"
                  aria-hidden="true"
                />
                <span class="truncate">{{ t('nav.' + item.key) }}</span>
              </button>
            </li>
          </ul>
        </div>

        <!-- Quick External Tools -->
        <div v-if="webClientAvailable() || profileStore.isSystemAdmin" class="border-t border-slate-100 pt-4 space-y-1">
          <button
            v-if="webClientAvailable()"
            type="button"
            @click="openWebClient()"
            class="group flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm font-medium text-indigo-600 hover:bg-indigo-50 transition-colors"
          >
            <GlobeAltIcon class="h-4 w-4 shrink-0" aria-hidden="true" />
            <span class="truncate">{{ t('nav.webClient') }}</span>
            <ArrowTopRightOnSquareIcon class="ml-auto h-3.5 w-3.5 opacity-60" aria-hidden="true" />
          </button>
          <a
            v-if="profileStore.isSystemAdmin"
            href="/api/doc/"
            target="_blank"
            rel="noopener"
            data-test="api-doc-link"
            class="group flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm font-medium text-slate-600 hover:bg-slate-100 hover:text-slate-900 transition-colors"
          >
            <BookOpenIcon class="h-4 w-4 shrink-0 text-slate-400 group-hover:text-slate-600" aria-hidden="true" />
            <span class="truncate">{{ t('nav.apiDocs') }}</span>
            <ArrowTopRightOnSquareIcon class="ml-auto h-3.5 w-3.5 opacity-50" aria-hidden="true" />
          </a>
        </div>
      </nav>

      <!-- Sidebar User Footer -->
      <div class="shrink-0 border-t border-slate-100 p-3">
        <Menu as="div" class="relative">
          <MenuButton
            class="flex w-full items-center gap-2.5 rounded-lg px-2 py-2 text-left hover:bg-slate-100/80 transition-colors focus:outline-none"
          >
            <img class="h-8 w-8 shrink-0 rounded-full object-cover ring-1 ring-slate-200" :src="user.imageUrl" alt="" />
            <div class="min-w-0 flex-1">
              <div class="truncate text-sm font-medium text-slate-900">{{ user.name }}</div>
              <div class="truncate text-xs text-slate-500">{{ user.email || t(profileStore.roleLabelKey) }}</div>
            </div>
            <ChevronUpDownIcon class="h-4 w-4 shrink-0 text-slate-400" aria-hidden="true" />
          </MenuButton>
          <transition
            enter-active-class="transition ease-out duration-100"
            enter-from-class="transform opacity-0 scale-95"
            enter-to-class="transform opacity-100 scale-100"
            leave-active-class="transition ease-in duration-75"
            leave-from-class="transform opacity-100 scale-100"
            leave-to-class="transform opacity-0 scale-95"
          >
            <MenuItems
              class="absolute bottom-full left-0 right-0 z-50 mb-2 rounded-xl border border-slate-200 bg-white py-1.5 shadow-lg focus:outline-none"
            >
              <MenuItem v-slot="{ active }">
                <button
                  type="button"
                  @click="selectPage('userSettings')"
                  :class="[active ? 'bg-slate-100' : '', 'flex w-full items-center gap-2 px-3.5 py-2 text-sm text-slate-700']"
                >
                  <UserCircleIcon class="h-4 w-4 text-slate-400" />
                  {{ t('userMenu.settings') }}
                </button>
              </MenuItem>
              <MenuItem v-slot="{ active }">
                <button
                  type="button"
                  @click="copyToken"
                  :class="[active ? 'bg-slate-100' : '', 'flex w-full items-center gap-2 px-3.5 py-2 text-sm text-slate-700']"
                >
                  <ClipboardDocumentIcon class="h-4 w-4 text-slate-400" />
                  {{ t('userMenu.copyToken') }}
                </button>
              </MenuItem>
              <div class="my-1 border-t border-slate-100" />
              <MenuItem v-slot="{ active }">
                <button
                  type="button"
                  @click="logout"
                  :class="[active ? 'bg-red-50' : '', 'flex w-full items-center gap-2 px-3.5 py-2 text-sm text-red-600']"
                >
                  <ArrowRightOnRectangleIcon class="h-4 w-4" />
                  {{ t('userMenu.signOut') }}
                </button>
              </MenuItem>
            </MenuItems>
          </transition>
        </Menu>
      </div>
    </aside>

    <!-- Main Column -->
    <div class="flex min-w-0 flex-1 flex-col">
      <!-- Slim Top Utility Bar -->
      <header class="sticky top-0 z-30 flex h-16 shrink-0 items-center justify-between gap-4 border-b border-slate-200/80 bg-white/90 px-4 backdrop-blur sm:px-6 lg:px-8">
        <div class="flex items-center gap-3 min-w-0">
          <button
            type="button"
            class="rounded-lg p-2 text-slate-500 hover:bg-slate-100 hover:text-slate-900 lg:hidden"
            @click="mobileMenuOpen = true"
          >
            <span class="sr-only">{{ t('nav.openMenu') }}</span>
            <Bars3Icon class="h-5 w-5" />
          </button>
          <div class="min-w-0">
            <p class="truncate text-xs font-medium text-indigo-700 lg:hidden">{{ branding.title }}</p>
            <h1 class="truncate text-lg font-semibold tracking-tight text-slate-900">{{ pageTitle }}</h1>
          </div>
        </div>

        <div class="flex items-center gap-2.5">
          <!-- Language Switcher -->
          <select
            :value="locale"
            @change="switchLanguage(($event.target as HTMLSelectElement).value)"
            :aria-label="t('login.language')"
            class="rounded-lg border border-slate-200 bg-white py-1.5 pl-2.5 pr-7 text-xs font-medium text-slate-700 shadow-2xs hover:border-slate-300 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/20"
          >
            <option v-for="loc in locales" :key="loc.code" :value="loc.code">
              {{ loc.label }}
            </option>
          </select>

          <button
            v-if="webClientAvailable()"
            type="button"
            @click="openWebClient()"
            class="hidden sm:inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white shadow-2xs hover:bg-indigo-500 transition-colors"
          >
            <GlobeAltIcon class="h-4 w-4" aria-hidden="true" />
            {{ t('nav.webClient') }}
          </button>
        </div>
      </header>

      <UpdateBanner />

      <main class="flex-1 px-4 py-6 sm:px-6 lg:px-8">
        <div class="mx-auto w-full max-w-7xl min-w-0">
          <DashboardCard v-if="currentPage === 'dashboard'" @navigate="selectPage" />
          <AppearanceCard v-else-if="currentPage === 'appearance'" :key="branding.scope" />
          <DevicesCard v-else-if="currentPage === 'devices'" />
          <UsersCard v-else-if="currentPage === 'users' && profileStore.hasCapability('users')" />
          <GroupsCard v-else-if="currentPage === 'groups' && profileStore.hasCapability('groups')" />
          <TenantsCard v-else-if="currentPage === 'tenants' && profileStore.isSystemAdmin" />
          <AccessibleAddressBooks v-else-if="currentPage === 'addressBooks'" />
          <ConnectionsCard v-else-if="currentPage === 'connections'" />
          <PolicyCard v-else-if="currentPage === 'policy' && profileStore.hasCapability('policy')" />
          <ApiKeysCard v-else-if="currentPage === 'apiKeys'" />
          <BackupCard v-else-if="currentPage === 'backup' && profileStore.isSystemAdmin" />
          <SettingsCard v-else-if="currentPage === 'settings' && profileStore.isSystemAdmin" />
          <div v-else-if="currentPage === 'userSettings'" class="mx-auto max-w-3xl">
            <UserSettings @signed-out="finishLogout" />
          </div>
        </div>
      </main>

      <MainFooter />
    </div>

    <!-- Floating Toast -->
    <p
      v-if="toast"
      role="status"
      data-test="toast"
      class="fixed bottom-5 right-5 z-50 rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-medium text-white shadow-lg"
    >
      {{ toast }}
    </p>
  </div>
</template>

<script setup lang="ts">
import { logoUrl } from '@/utilities/branding'
import { useBrandingStore } from '@/stores/brandingStore'
import { Menu, MenuButton, MenuItem, MenuItems } from '@headlessui/vue'
import {
  ArrowRightOnRectangleIcon,
  ArrowTopRightOnSquareIcon,
  Bars3Icon,
  BookOpenIcon,
  PaintBrushIcon,
  BuildingOffice2Icon,
  ChevronUpDownIcon,
  ClipboardDocumentIcon,
  CloudArrowDownIcon,
  Cog6ToothIcon,
  ComputerDesktopIcon,
  GlobeAltIcon,
  KeyIcon,
  LinkIcon,
  RectangleGroupIcon,
  ShieldCheckIcon,
  Squares2X2Icon,
  UserCircleIcon,
  UserGroupIcon,
  UsersIcon,
  XMarkIcon,
} from '@heroicons/vue/24/outline'
import { useRouter } from 'vue-router'
import { useUserStore } from '@/stores/sctgDeskStore'
import { LoginApi } from '@/api'
import DevicesCard from '@/components/DevicesCard.vue'
import UsersCard from '@/components/UsersCard.vue'
import DashboardCard from '@/components/DashboardCard.vue'
import MainFooter from '@/footers/mainfooter.vue'
import UpdateBanner from '@/components/UpdateBanner.vue'
import { computed, defineAsyncComponent, onMounted, ref } from 'vue'
import { t, useI18n } from '@/i18n'
import { ROLE_EXTERNAL, ROLE_SYSTEM_ADMIN, ROLE_TENANT_ADMIN, useProfileStore } from '@/stores/profileStore'
import SettingsCard from '@/components/SettingsCard.vue'
import UserSettings from '@/components/UserSettings.vue'
import GroupsCard from '@/components/GroupsCard.vue'
import AccessibleAddressBooks from '@/components/AccessibleAddressBooks.vue'
import ConnectionsCard from '@/components/ConnectionsCard.vue'
import BackupCard from '@/components/BackupCard.vue'
import TenantsCard from '@/components/TenantsCard.vue'
import ApiKeysCard from '@/components/ApiKeysCard.vue'
import { openWebClient, webClientAvailable } from '@/utilities/webclient'

const AppearanceCard = defineAsyncComponent(() => import('@/components/AppearanceCard.vue'))
const branding = useBrandingStore()
const PolicyCard = defineAsyncComponent(() => import('@/components/policy/PolicyCard.vue'))
const userStore = useUserStore()
const router = useRouter()
const profileStore = useProfileStore()
const { locale, locales } = useI18n()

const VALID_PAGES = new Set([
  'dashboard',
  'appearance',
  'devices',
  'addressBooks',
  'connections',
  'users',
  'groups',
  'tenants',
  'policy',
  'apiKeys',
  'backup',
  'settings',
  'userSettings',
])

function initialPage(): string {
  try {
    const saved = sessionStorage.getItem('sctgdesk.currentPage')
    if (saved && VALID_PAGES.has(saved)) return saved
  } catch {
    // Ignore storage error.
  }
  return 'dashboard'
}

const mobileMenuOpen = ref(false)
const currentPage = ref(initialPage())

onMounted(() => {
  if (!profileStore.loaded) {
    profileStore.load().then((ok) => {
      if (!ok) {
        finishLogout()
      }
    })
  }
})

const user = computed(() => ({
  name: userStore.user?.name || t('common.unknown'),
  email: userStore.user?.email || '',
  imageUrl: profileStore.avatarUrl,
}))

const roleBadgeClass = computed(() => {
  switch (profileStore.role) {
    case ROLE_SYSTEM_ADMIN:
      return 'bg-indigo-100 text-indigo-700'
    case ROLE_TENANT_ADMIN:
      return 'bg-sky-100 text-sky-700'
    case ROLE_EXTERNAL:
      return 'bg-amber-100 text-amber-800'
    default:
      return 'bg-slate-100 text-slate-600'
  }
})

const navSections = computed(() => {
  const sections = [
    {
      id: 'workspace',
      labelKey: 'nav.workspaceSection',
      items: [
        { key: 'dashboard', icon: Squares2X2Icon, show: true },
        { key: 'devices', icon: ComputerDesktopIcon, show: true },
        { key: 'addressBooks', icon: RectangleGroupIcon, show: true },
        { key: 'connections', icon: LinkIcon, show: true },
        { key: 'appearance', icon: PaintBrushIcon, show: true },
      ],
    },
    {
      id: 'admin',
      labelKey: 'nav.adminSection',
      items: [
        { key: 'users', icon: UsersIcon, show: profileStore.hasCapability('users') },
        { key: 'groups', icon: UserGroupIcon, show: profileStore.hasCapability('groups') },
        { key: 'tenants', icon: BuildingOffice2Icon, show: profileStore.isSystemAdmin },
        { key: 'policy', icon: ShieldCheckIcon, show: profileStore.hasCapability('policy') },
      ],
    },
    {
      id: 'developer',
      labelKey: 'nav.developerSection',
      items: [{ key: 'apiKeys', icon: KeyIcon, show: profileStore.hasCapability('apiKeys') }],
    },
    {
      id: 'system',
      labelKey: 'nav.systemSection',
      items: [
        { key: 'backup', icon: CloudArrowDownIcon, show: profileStore.isSystemAdmin },
        { key: 'settings', icon: Cog6ToothIcon, show: profileStore.isSystemAdmin },
      ],
    },
  ]
  return sections
    .map((s) => ({ ...s, items: s.items.filter((i) => i.show) }))
    .filter((s) => s.items.length > 0)
})

const pageTitle = computed(() => {
  if (currentPage.value === 'userSettings') {
    return t('userMenu.settings')
  }
  return t('nav.' + currentPage.value)
})

function selectPage(page: string): void {
  currentPage.value = page
  mobileMenuOpen.value = false
  try {
    sessionStorage.setItem('sctgdesk.currentPage', page)
  } catch {
    // Ignore storage error.
  }
}

async function switchLanguage(code: string): Promise<void> {
  try {
    await profileStore.saveLanguage(code)
  } catch {
    // Locale already applied locally by saveLanguage.
  }
}

const toast = ref('')
let toastTimer: ReturnType<typeof setTimeout> | undefined

function showToast(msg: string): void {
  toast.value = msg
  clearTimeout(toastTimer)
  toastTimer = setTimeout(() => (toast.value = ''), 3000)
}

async function copyToken(): Promise<void> {
  const token = String(userStore.api_configuration?.accessToken ?? '')
  let copied = false
  try {
    await navigator.clipboard.writeText(token)
    copied = true
  } catch {
    const area = document.createElement('textarea')
    area.value = token
    area.style.position = 'fixed'
    area.style.opacity = '0'
    document.body.appendChild(area)
    area.select()
    copied = token !== '' && document.execCommand('copy')
    document.body.removeChild(area)
  }
  showToast(copied ? t('userMenu.tokenCopied') : t('userMenu.tokenCopyFailed'))
}

function logout(): void {
  const loginApi = new LoginApi(userStore.api_configuration)
  loginApi
    .logout({ id: userStore.user?.name ?? '', uuid: '' })
    .then(() => {
      finishLogout()
    })
    .catch((err) => {
      if (err?.response?.status === 401) {
        finishLogout()
      } else {
        alert(t('userMenu.unableToLogout'))
      }
    })
}

function finishLogout(): void {
  userStore.clearSession()
  profileStore.reset()
  router.replace({ name: 'login' })
}
</script>
