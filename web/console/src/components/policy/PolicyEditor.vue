<template>
  <section class="space-y-5" :aria-label="t('policy.editor.ariaLabel')">
    <div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
      <label class="grid gap-1 text-sm font-medium">
        {{ t('policy.editor.search') }}
        <input v-model="search" type="search" :placeholder="t('policy.editor.searchPlaceholder')" class="field" />
      </label>
      <label class="grid gap-1 text-sm font-medium">
        {{ t('policy.editor.category') }}
        <select v-model="category" class="field">
          <option value="">{{ t('policy.editor.allCategories') }}</option>
          <option v-for="value in categories" :key="value" :value="value">{{ categoryLabel(value) }}</option>
        </select>
      </label>
      <label class="grid gap-1 text-sm font-medium">
        {{ t('policy.editor.platform') }}
        <select v-model="platform" class="field">
          <option value="">{{ t('policy.editor.allPlatforms') }}</option>
          <option v-for="value in platformOptions" :key="value" :value="value">{{ platforms[value] ?? value }}</option>
        </select>
      </label>
      <label class="grid gap-1 text-sm font-medium">
        {{ t('policy.editor.availability') }}
        <select v-model="availability" class="field">
          <option value="available">{{ t('policy.editor.canBeManaged') }}</option>
          <option value="all">{{ t('policy.editor.allSettings') }}</option>
          <option v-for="value in classKeys" :key="value" :value="value">{{ classLabel(value) }}</option>
        </select>
      </label>
    </div>

    <p class="text-sm text-gray-600">
      {{ t('policy.editor.defaultsHelp') }}
      <span v-if="scope.kind === 'group'">{{ t('policy.editor.groupHelp') }}</span>
    </p>
    <div class="overflow-x-auto rounded-lg border border-gray-200">
      <table class="w-full divide-y divide-gray-200 text-sm">
        <thead class="bg-gray-50 text-left text-gray-600">
          <tr>
            <th class="px-4 py-3 font-semibold">{{ t('policy.editor.settingCol') }}</th>
            <th class="px-4 py-3 font-semibold">{{ t('policy.editor.availabilityCol') }}</th>
            <th v-for="mode in modes" :key="mode" class="px-4 py-3 font-semibold">{{ modeLabel(mode) }}</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-gray-100">
          <tr v-for="entry in filtered" :key="entry.key" class="align-top">
            <th scope="row" class="min-w-52 px-4 py-3 text-left">
              {{ entryLabel(entry) }}
              <code class="mt-1 block break-all text-xs font-normal text-gray-600">{{ entry.key }}</code>
              <p v-if="entry.modes.length" class="mt-1 break-words text-xs font-normal text-gray-700">
                {{ t('policy.editor.clientDefault', { value: clientDefault(entry) }) }}
              </p>
            </th>
            <td class="min-w-40 px-4 py-3">
              <div>{{ classLabel(entry.classification) }}</div>
              <div class="mt-1 text-xs text-gray-600">
                {{ entry.platforms.map(value => platforms[value] ?? value).join(', ') || t('policy.editor.noPlatform') }}
                <span v-if="effectLabel(entry.effect)"> · {{ effectLabel(entry.effect) }}</span>
              </div>
              <p v-if="entryHelp(entry)" class="mt-1 text-xs text-gray-600">{{ entryHelp(entry) }}</p>
            </td>
            <td v-for="mode in modes" :key="mode" class="min-w-52 px-4 py-3">
              <template v-if="entry.modes.includes(mode === 'defaults' ? 'default' : 'enforced')">
                <input
                  v-if="entry.numeric_range"
                  type="number"
                  :min="entry.numeric_range.min / entry.numeric_range.scale"
                  :max="entry.numeric_range.max / entry.numeric_range.scale"
                  :step="1 / entry.numeric_range.scale"
                  :value="rules[mode][entry.key] ?? ''"
                  :aria-label="t('policy.editor.modeFor', { mode: modeLabel(mode), label: entryLabel(entry) })"
                  :placeholder="inheritLabel(entry, mode)"
                  :disabled="busy"
                  class="field w-full"
                  @change="setNumber(entry, mode, $event)"
                >
                <div v-else-if="isFreeText(entry)" class="flex items-center gap-1">
                  <input
                    type="text"
                    maxlength="1024"
                    :value="rules[mode][entry.key] ?? ''"
                    :aria-label="t('policy.editor.modeFor', { mode: modeLabel(mode), label: entryLabel(entry) })"
                    :placeholder="entry.key in rules[mode] ? t('policy.values.empty') : inheritLabel(entry, mode)"
                    :disabled="busy"
                    class="field w-full min-w-0"
                    @change="setText(entry, mode, $event)"
                  >
                  <button
                    v-if="entry.key in rules[mode]"
                    type="button"
                    :disabled="busy"
                    :title="t('policy.editor.clearToInherit')"
                    class="rounded border border-gray-300 px-1.5 py-1 text-xs text-gray-600 hover:bg-gray-100"
                    @click="clearRule(entry, mode)"
                  >
                    ×
                  </button>
                </div>
                <select
                  v-else
                  :value="selectValue(entry, mode)"
                  :aria-label="t('policy.editor.modeFor', { mode: modeLabel(mode), label: entryLabel(entry) })"
                  :disabled="busy"
                  class="field w-full min-w-max"
                  @change="setValue(entry, mode, $event)"
                >
                  <option value="inherit">{{ inheritLabel(entry, mode) }}</option>
                  <option v-for="(value, index) in entry.allowed_values" :key="index" :value="String(index)">
                    {{ formatValue(value, entry) }}
                  </option>
                </select>
                <div v-if="inherited[mode][entry.key]" class="mt-1 break-all text-xs text-gray-600">
                  {{ t(parentLabel(entry, mode), {
                    value: formatValue(inherited[mode][entry.key].value, entry),
                    source: sourceName(inherited[mode][entry.key].scope),
                  }) }}
                </div>
              </template>
              <span v-else class="text-gray-400">—</span>
            </td>
          </tr>
          <tr v-if="!filtered.length"><td colspan="4" class="px-4 py-6 text-gray-600">{{ t('policy.editor.noMatch') }}</td></tr>
        </tbody>
      </table>
    </div>

    <details open class="rounded-lg border border-gray-200 p-4">
      <summary class="cursor-pointer font-semibold">{{ t('policy.editor.previewTitle') }}</summary>
      <p class="mt-2 text-sm text-gray-600">{{ t('policy.editor.previewHelp') }}</p>
      <p v-if="report" class="mt-2 text-sm text-gray-600">
        {{ t('policy.editor.lastReported', { rev: report.revision, time: time(report.at) }) }}
      </p>
      <ul v-if="preview.length" class="mt-3 divide-y divide-gray-100 text-sm">
        <li v-for="item in preview" :key="`${item.mode}-${item.key}`" class="grid gap-x-4 gap-y-1 py-2 sm:grid-cols-3">
          <span>{{ labels[item.key] ? entryLabel(labels[item.key]) : item.key }}</span>
          <span>
            {{ modeLabel(item.mode) }} · {{ formatValue(item.value, labels[item.key]) }}
            <span v-if="item.shadowed" class="block text-xs text-gray-600">{{ t('policy.editor.shadowed') }}</span>
          </span>
          <span class="text-gray-600">
            {{ sourceName(item.scope) }}
            <span v-if="item.reported" class="block text-xs">{{ t('policy.editor.desktopReports', { source: sourceLabel(item.reported) }) }}</span>
          </span>
        </li>
      </ul>
      <p v-else class="mt-3 text-sm text-gray-600">{{ t('policy.editor.previewEmpty') }}</p>
    </details>
  </section>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { t, tMap } from '@/i18n'
import { clientDefault } from './clientDefaults'
import {
  allowsValue, categoryLabel, classKeys, classLabel, effectLabel, entryLabel, entryReason,
  formatValue, isFreeText, modeLabel, modes, platforms, sourceLabel, time,
  type CatalogEntry, type EffectiveReport, type Group, type Mode, type Resolved, type Rules, type Scope, type Template,
} from './policy'

const props = defineProps<{
  entries: CatalogEntry[]
  groups: Group[]
  templates: Template[]
  inherited: Record<Mode, Record<string, Resolved>>
  scope: Scope
  busy: boolean
  report: EffectiveReport | null
}>()
const rules = defineModel<Rules>({ required: true })
const search = ref('')
const category = ref('')
const platform = ref('')
const availability = ref('available')

const labels = computed(() => Object.fromEntries(props.entries.map(entry => [entry.key, entry])))
const categories = computed(() => [...new Set(props.entries.map(entry => entry.category))].sort())
const platformOptions = computed(() => [...new Set(props.entries.flatMap(entry => entry.platforms))].sort())
const filtered = computed(() => {
  const query = search.value.trim().toLowerCase()
  return props.entries.filter(entry =>
    (!query || `${entryLabel(entry)} ${entry.label} ${entry.key}`.toLowerCase().includes(query)) &&
    (!category.value || category.value === entry.category) &&
    (!platform.value || entry.platforms.includes(platform.value)) &&
    (availability.value === 'all' ||
      (availability.value === 'available' ? entry.modes.length > 0 : availability.value === entry.classification)),
  )
})

const preview = computed(() => modes.flatMap(mode => {
  const resolved = { ...props.inherited[mode] }
  for (const [key, value] of Object.entries(rules.value[mode])) {
    resolved[key] = { value, scope: props.scope }
  }
  return Object.entries(resolved).sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => {
      const shadowed = mode === 'defaults' && (key in rules.value.enforced || key in props.inherited.enforced)
      return { key, mode, ...value, shadowed, reported: shadowed ? undefined : props.report?.sources[key] }
    })
}))

function sourceName(scope: Scope): string {
  if (scope.kind === 'global') return t('policy.scopes.globalPolicy')
  if (scope.kind === 'device') return t('policy.scopes.device')
  if (scope.kind === 'template') {
    const template = props.templates.find(item => item.id === scope.id)
    if (!template) return t('policy.scopes.template')
    return template.is_default
      ? t('policy.scopes.templatePrefixDefault', { name: template.name })
      : t('policy.scopes.templatePrefix', { name: template.name })
  }
  return props.groups.find(group => group.id === scope.id)?.name ?? t('policy.scopes.groupShort')
}

function entryHelp(entry: CatalogEntry): string {
  return tMap('policy.help', entry.key, entryReason(entry.reason))
}

function parentLabel(entry: CatalogEntry, mode: Mode): string {
  if (entry.key in rules.value[mode]) return 'policy.editor.overrides'
  return props.scope.kind === 'group' ? 'policy.editor.globalFallback' : 'policy.editor.inheritedFrom'
}

function inheritLabel(entry: CatalogEntry, mode: Mode): string {
  if (props.scope.kind === 'group') return t('policy.editor.inheritByDevice')
  const parent = props.inherited[mode][entry.key]
  if (!parent && mode === 'enforced') return t('policy.editor.inheritEnforced')
  // Long text and platform-specific defaults are shown in the row.
  if (isFreeText(entry) || (!parent && entry.key === 'use-texture-render')) return t('policy.editor.inherit')
  const value = parent ? formatValue(parent.value, entry) : clientDefault(entry)
  return t('policy.editor.inheritValue', { value })
}

function selectValue(entry: CatalogEntry, mode: Mode): string {
  const index = entry.allowed_values.indexOf(rules.value[mode][entry.key])
  return index < 0 ? 'inherit' : String(index)
}

function setValue(entry: CatalogEntry, mode: Mode, event: Event): void {
  const selected = (event.target as HTMLSelectElement).value
  const next = { ...rules.value[mode] }
  if (selected === 'inherit') delete next[entry.key]
  else next[entry.key] = entry.allowed_values[Number(selected)]
  rules.value = { ...rules.value, [mode]: next }
}

function setText(entry: CatalogEntry, mode: Mode, event: Event): void {
  const input = event.target as HTMLInputElement
  const next = { ...rules.value[mode] }
  if (input.value === '') {
    delete next[entry.key]
  } else if (allowsValue(entry, input.value)) {
    next[entry.key] = input.value
  } else {
    input.reportValidity()
    input.value = String(next[entry.key] ?? '')
    return
  }
  rules.value = { ...rules.value, [mode]: next }
}

function clearRule(entry: CatalogEntry, mode: Mode): void {
  const next = { ...rules.value[mode] }
  delete next[entry.key]
  rules.value = { ...rules.value, [mode]: next }
}

function setNumber(entry: CatalogEntry, mode: Mode, event: Event): void {
  const input = event.target as HTMLInputElement
  const next = { ...rules.value[mode] }
  if (!input.validity.badInput && input.value === '') {
    delete next[entry.key]
  } else if (allowsValue(entry, input.valueAsNumber)) {
    next[entry.key] = input.valueAsNumber
  } else {
    input.reportValidity()
    input.value = String(next[entry.key] ?? '')
    return
  }
  rules.value = { ...rules.value, [mode]: next }
}
</script>

<style scoped>
.field {
  border-color: #d1d5db;
  border-radius: 0.375rem;
  font-size: 0.875rem;
}
</style>
