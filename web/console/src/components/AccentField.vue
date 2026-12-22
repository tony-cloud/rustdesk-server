<template>
  <div class="flex flex-wrap items-center gap-2">
    <input type="color" :value="validColor(color) ? color : DEFAULT_COLOR" :aria-label="label"
      class="h-10 w-12 cursor-pointer rounded-lg border border-slate-300 bg-white p-1"
      @input="color = ($event.target as HTMLInputElement).value.toUpperCase()" />
    <input v-model="color" :aria-label="label + ' (#RRGGBB)'" placeholder="#007ACC" type="text" maxlength="7"
      required pattern="#[0-9a-fA-F]{6}" spellcheck="false"
      class="w-28 rounded-lg border-slate-300 font-mono text-sm uppercase invalid:border-red-500" />
    <slot />
  </div>
</template>

<script setup lang="ts">
import { DEFAULT_COLOR, validColor } from '@/utilities/branding'
defineProps<{ label: string }>()
const color = defineModel<string>({ required: true })
</script>
