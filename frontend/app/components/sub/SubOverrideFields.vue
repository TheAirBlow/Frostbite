<template>
  <div class="flex flex-col gap-3">
    <PlaceholderHelp v-if="schema" :names="schema.placeholders" :grouping="subPlaceholderGroups" title="Placeholders for texts, headers and app options" />
    <FormField label="Title" name="title" hint="Shown by apps as the name of the profile. Happ cuts it at 25 characters."><input v-model="model.title" class="input w-full"></FormField>
    <FormField label="Announcement" name="announce" hint="A short message some apps show at the top. Happ cuts it at 200 characters."><textarea v-model="model.announce" class="textarea w-full" rows="2" :placeholder="'{traffic_limit} / {reset_days}d, {reset_date}'" /></FormField>
    <div class="grid gap-4 sm:grid-cols-2">
      <FormField label="Support link" name="support_url"><input v-model="model.support_url" class="input w-full" :placeholder="$t('https://t.me/…')"></FormField>
      <FormField label="Web page link" name="web_page_url" hint="Apps with a button for it open this."><input v-model="model.web_page_url" class="input w-full"></FormField>
    </div>
    <SchemaForm :fields="headerFields" :model-value="{ headers: model.headers ?? {} }" @update:model-value="model.headers = $event.headers as Record<string, string>" />
    <template v-if="schema">
      <p class="text-base-content/50 text-xs">{{ $t('Most Happ options past the profile need a Provider ID.') }}</p>
      <SchemaForm :fields="schema.params" prefix="params." :model-value="params" @update:model-value="model.params = $event as Record<string, string>" />
    </template>
  </div>
</template>

<script setup lang="ts">
import type { SchemaField, SubOverrides, SubSchema } from '~/types/api'

const model = defineModel<SubOverrides>({ required: true })
const { data: schema } = useAsyncData('sub-schema', () => useApi<SubSchema>('/sub/schema'))
const headerFields: SchemaField[] = [{ path: 'headers', label: 'Custom headers', type: 'map', hint: 'One "Name: value" per line, sent with the subscription.' }]

// JSON options are edited as objects
const params = computed(() => {
  const out: Record<string, unknown> = { ...model.value.params }
  for (const f of schema.value?.params ?? []) {
    const v = out[f.path]
    if (f.type === 'json' && typeof v === 'string' && v.startsWith('{')) out[f.path] = JSON.parse(v)
  }
  return out
})
</script>
