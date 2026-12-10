<!--
=========================================================
* Clean, consistent connect buttons for Native TcDesk client and self-hosted Web Client.
=========================================================
-->
<template>
  <span class="inline-flex items-center gap-1.5 align-middle">
    <button
      v-if="webClientAvailable()"
      type="button"
      :title="webTitle"
      :aria-label="webTitle"
      data-test="connect-web"
      @click="openWebClient(deviceId)"
      class="inline-flex items-center justify-center gap-1.5 rounded-lg bg-indigo-600 px-2.5 py-1.5 text-xs font-medium text-white shadow-2xs hover:bg-indigo-500 transition-colors"
    >
      <svg
        viewBox="0 0 24 24"
        class="h-4 w-4 shrink-0"
        fill="none"
        stroke="currentColor"
        stroke-width="1.8"
        stroke-linecap="round"
        aria-hidden="true"
      >
        <circle cx="12" cy="12" r="9" />
        <ellipse cx="12" cy="12" rx="4" ry="9" />
        <path d="M3 12h18" />
      </svg>
      <span v-if="showLabels">{{ t('devices.webConnect') }}</span>
    </button>
    <a
      :href="nativeClientUrl(deviceId)"
      :title="nativeTitle"
      :aria-label="nativeTitle"
      data-test="connect-native"
      class="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 shadow-2xs hover:bg-slate-50 transition-colors"
    >
      <img :src="tcDeskLogo" alt="" class="h-4 w-4 shrink-0" />
      <span v-if="showLabels">{{ t('devices.nativeConnect') }}</span>
    </a>
  </span>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { t } from '@/i18n'
import { tcDeskLogo } from '@/utilities/viteHelper'
import { nativeClientUrl, openWebClient, webClientAvailable } from '@/utilities/webclient'

const props = withDefaults(
  defineProps<{
    deviceId: string
    deviceName?: string
    showLabels?: boolean
  }>(),
  { showLabels: false },
)

const label = computed(() => props.deviceName || props.deviceId)
const nativeTitle = computed(() => t('connect.nativeTitle', { device: label.value }))
const webTitle = computed(() => t('connect.webTitle', { device: label.value }))
</script>
