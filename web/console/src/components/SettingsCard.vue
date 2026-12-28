<!--
=========================================================
* © 2024-2026 Ronan LE MEILLAT for SCTG Development
=========================================================
Server settings page (administrators only): the S3 download configuration and the OAuth2 providers.
The server refuses these endpoints to non-administrators; the check here only avoids showing a page that
cannot work.
-->
<template>
  <section class="rounded-xl border border-slate-200/80 bg-white p-6 text-slate-600 shadow-2xs">
    <p v-if="!isAdmin" class="text-sm text-gray-600">{{ t('settings.adminOnly') }}</p>
    <template v-else>
      <div class="mb-6 border-b border-gray-200" role="tablist">
        <button v-for="tab in tabs" :key="tab.key" type="button" role="tab" :aria-selected="current === tab.key"
          @click="current = tab.key"
          :class="current === tab.key ? 'border-indigo-600 text-indigo-600' : 'border-transparent text-gray-500 hover:text-gray-700'"
          class="-mb-px mr-4 border-b-2 px-1 pb-3 text-sm font-medium">{{ t(tab.label) }}</button>
      </div>
      <!-- keyed by tab: switching tabs reloads a fresh editor instead of mixing two files' state -->
      <ServerUpdatePanel v-if="current === 'update'" />
      <WebClientPanel v-else-if="current === 'webclient'" />
      <SessionSettingsPanel v-else-if="current === 'session'" />
      <EnrollmentSettingsPanel v-else-if="current === 'enrollment'" />
      <IpLocateSettingsPanel v-else-if="current === 'ipgeo'" />
      <ConfigEditor v-else :key="current" :kind="current" />
    </template>
  </section>
</template>
<script setup lang="ts">
import { computed, ref } from 'vue'
import { t } from '@/i18n'
import { useUserStore } from '@/stores/sctgDeskStore'
import ConfigEditor from '@/components/settings/ConfigEditor.vue'
import EnrollmentSettingsPanel from '@/components/settings/EnrollmentSettingsPanel.vue'
import IpLocateSettingsPanel from '@/components/settings/IpLocateSettingsPanel.vue'
import ServerUpdatePanel from '@/components/settings/ServerUpdatePanel.vue'
import SessionSettingsPanel from '@/components/settings/SessionSettingsPanel.vue'
import WebClientPanel from '@/components/settings/WebClientPanel.vue'

const isAdmin = computed(() => !!(useUserStore().user as any)?.admin)
const tabs = [
  { key: 's3' as const, label: 'settings.tabS3' },
  { key: 'oauth2' as const, label: 'settings.tabOauth2' },
  { key: 'session' as const, label: 'settings.tabSession' },
  { key: 'enrollment' as const, label: 'settings.enrollment.tab' },
  { key: 'ipgeo' as const, label: 'settings.tabIpGeo' },
  { key: 'webclient' as const, label: 'settings.tabWebClient' },
  { key: 'update' as const, label: 'settings.tabUpdate' },
]
const current = ref<'s3' | 'oauth2' | 'session' | 'enrollment' | 'ipgeo' | 'webclient' | 'update'>('s3')
</script>
