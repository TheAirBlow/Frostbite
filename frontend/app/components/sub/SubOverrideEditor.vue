<template>
  <FormScope :form="formApi">
    <form class="flex flex-col gap-3" novalidate @submit.prevent="save()">
      <Section :title="$t('Subscription overrides')" hint="Anything filled in here replaces the panel wide setting. Empty keeps it.">
        <SubOverrideFields v-model="draft" />
      </Section>
      <FormBanner />
      <button class="btn btn-primary self-end" :disabled="saving">{{ $t('Save overrides') }}</button>
    </form>
  </FormScope>
</template>

<script setup lang="ts">
import type { SubOverrides } from '~/types/api'

const props = defineProps<{ url: string, value: SubOverrides }>()
// copied once, so a background refresh keeps what is being typed
const draft = ref<SubOverrides>(structuredClone(toRaw(props.value)))
const formApi = useForm(draft, () => problems({}), { provide: false })
const { loading: saving, run: save } = useAsyncAction(async () => {
  await useApi(props.url, { method: 'PUT', body: overridesBody(draft.value) })
}, 'Saved.', formApi)
</script>
