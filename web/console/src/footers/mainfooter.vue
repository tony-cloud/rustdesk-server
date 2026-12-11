<!--
=========================================================
* © 2024-2026 Ronan LE MEILLAT for SCTG Development
=========================================================
This website use:
- Vite, Vue3, FontAwesome 6, TailwindCss 3
- And many others
-->
<template>
    <footer
    id="footer"
    class="mt-4 w-full bg-white p-4 sm:p-6"
  >
    <div class="flex flex-col items-center justify-center text-center mx-auto">
      <div class="text-sm text-gray-600">
        {{ t('footer.line', { serverVersion, clientVersion }) }}
      </div>
      <div class="mt-2 flex flex-wrap justify-center gap-4">
        <a :href="`${REPO_URL}/releases`" target="_blank" rel="noopener noreferrer"
          class="text-sm text-indigo-600 hover:underline">{{ t('footer.github') }}</a>
        <a href="https://github.com/tony-cloud/rustdesk/releases/latest" target="_blank" rel="noopener noreferrer"
          class="text-sm text-indigo-600 hover:underline">{{ t('footer.clientReleases') }}</a>
      </div>
    </div>
    </footer>
</template>
<script setup lang="ts">
import { useVersionsStore } from '@/stores/versionsStore';
import { computed } from 'vue';
import { t } from '@/i18n';
import { REPO_URL } from '@/utilities/updateCheck';
const versions = useVersionsStore();
// computed, not a one-time copy: the versions are fetched asynchronously and may arrive after the first render
const serverVersion = computed(() => (versions.serverVersion || '').replace(/^v/i, ''));
const clientVersion = computed(() => versions.clientVersion);
</script>