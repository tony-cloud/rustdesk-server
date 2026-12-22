<template>
  <div>
    <div class="flex flex-wrap items-center gap-3">
      <input ref="fileInput" type="file" accept="image/png,image/jpeg,image/webp" hidden @change="openImage" />
      <button type="button" class="rounded-lg border border-slate-300 px-3 py-2 font-medium hover:bg-slate-50"
        :disabled="loading" @click="fileInput?.click()">{{ t('branding.chooseLogo') }}</button>
      <button type="button" class="font-medium text-indigo-600 hover:underline" :disabled="loading"
        @click="close(); emit('change', null)">{{ t('branding.resetLogo') }}</button>
    </div>
    <p class="mt-2 text-xs text-slate-500">{{ t('branding.fileHint') }}</p>
    <p v-if="error" role="alert" class="mt-2 text-red-700">{{ t(error) }}</p>
    <div v-if="image" class="mt-4 space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-4">
      <p id="crop-hint" class="text-slate-600">{{ t('branding.cropHint') }}</p>
      <canvas ref="canvas" width="1024" height="256" tabindex="0" role="img"
        :aria-label="t('branding.crop')" aria-describedby="crop-hint"
        class="block w-full touch-none cursor-grab bg-white ring-1 ring-slate-300 active:cursor-grabbing"
        @pointerdown="startDrag" @pointermove="drag" @lostpointercapture="pointer = null"
        @keydown="nudge" />
      <label class="flex items-center gap-3">
        {{ t('branding.zoom') }}
        <input v-model.number="zoom" class="min-w-0 flex-1" type="range" :min="minZoom" max="4" step="any" />
        <span class="w-12 text-right tabular-nums">{{ Math.round(zoom * 100) }}%</span>
      </label>
      <div class="flex flex-wrap items-center gap-3">
        <button type="button" class="rounded-lg bg-indigo-600 px-3 py-2 font-medium text-white"
          @click="apply">{{ t('branding.applyCrop') }}</button>
        <button type="button" class="text-indigo-600 hover:underline" @click="center">{{ t('branding.center') }}</button>
        <button type="button" class="ml-auto text-slate-700 hover:underline" @click="close">{{ t('common.cancel') }}</button>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, ref, shallowRef, watchEffect } from 'vue'
import { t } from '@/i18n'
import { logoSize, oversized } from '@/utilities/logoSize'

const emit = defineEmits<{ change: [value: string | null], editing: [value: boolean] }>()
const fileInput = ref<HTMLInputElement>()
const canvas = ref<HTMLCanvasElement>()
const image = shallowRef<HTMLImageElement>()
const loading = ref(false)
const error = ref('')
const zoom = ref(1)
const x = ref(0)
const y = ref(0)
let pointer: { id: number, x: number, y: number } | null = null

const width = 1024
const height = 256
const cover = computed(() => image.value ? Math.max(width / image.value.naturalWidth, height / image.value.naturalHeight) : 1)
const minZoom = computed(() => image.value ? Math.min(width / image.value.naturalWidth, height / image.value.naturalHeight) / cover.value : 1)
const drawWidth = computed(() => (image.value?.naturalWidth ?? 0) * cover.value * zoom.value)
const drawHeight = computed(() => (image.value?.naturalHeight ?? 0) * cover.value * zoom.value)

function center() {
  x.value = y.value = 0
  zoom.value = 1
}

function close() {
  image.value = undefined
  error.value = ''
  emit('editing', false)
}

async function openImage() {
  const file = fileInput.value?.files?.[0]
  if (!file) return
  fileInput.value!.value = ''
  error.value = ''
  if (!['image/png', 'image/jpeg', 'image/webp'].includes(file.type) || file.size > 8 * 1024 * 1024) {
    error.value = 'branding.fileError'
    return
  }
  loading.value = true
  emit('editing', true)
  let url: string | undefined
  try {
    const [w, h] = await logoSize(file)
    if (!w || !h) {
      error.value = 'branding.fileError'
      return
    }
    if (oversized(w, h)) {
      error.value = 'branding.sizeError'
      return
    }
    url = URL.createObjectURL(file)
    const source = new Image()
    source.src = url
    await source.decode()
    if (oversized(source.naturalWidth, source.naturalHeight)) {
      error.value = 'branding.sizeError'
      return
    }
    center()
    image.value = source
  } catch {
    error.value = 'branding.fileError'
  } finally {
    if (url) URL.revokeObjectURL(url)
    loading.value = false
    emit('editing', !!image.value)
  }
}

function clamp(offset: number, delta: number) {
  const limit = Math.abs(delta) / 2
  return Math.max(-limit, Math.min(limit, offset))
}

watchEffect(() => {
  const ctx = canvas.value?.getContext('2d')
  if (!ctx || !image.value) return
  const dx = width - drawWidth.value
  const dy = height - drawHeight.value
  x.value = clamp(x.value, dx)
  y.value = clamp(y.value, dy)
  ctx.clearRect(0, 0, width, height)
  ctx.imageSmoothingQuality = 'high'
  ctx.drawImage(image.value, dx / 2 + x.value, dy / 2 + y.value, drawWidth.value, drawHeight.value)
})

function startDrag(event: PointerEvent) {
  if (!event.isPrimary || event.button !== 0) return
  canvas.value?.setPointerCapture(event.pointerId)
  pointer = { id: event.pointerId, x: event.clientX, y: event.clientY }
}

function drag(event: PointerEvent) {
  if (!pointer || pointer.id !== event.pointerId || !canvas.value) return
  const scale = width / canvas.value.getBoundingClientRect().width
  x.value += (event.clientX - pointer.x) * scale
  y.value += (event.clientY - pointer.y) * scale
  pointer.x = event.clientX
  pointer.y = event.clientY
}

function nudge(event: KeyboardEvent) {
  const step = event.shiftKey ? 32 : 4
  if (event.key === 'ArrowUp') y.value -= step
  else if (event.key === 'ArrowDown') y.value += step
  else if (event.key === 'ArrowLeft') x.value -= step
  else if (event.key === 'ArrowRight') x.value += step
  else return
  event.preventDefault()
}

function apply() {
  const png = canvas.value?.toDataURL('image/png').split(',')[1]
  if (!png || png.length * 3 / 4 - (png.match(/=*$/)?.[0].length ?? 0) > 1024 * 1024) {
    error.value = 'branding.cropError'
    return
  }
  emit('change', png)
  close()
}
</script>
