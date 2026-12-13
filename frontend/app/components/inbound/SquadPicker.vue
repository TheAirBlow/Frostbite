<template>
  <fieldset class="fieldset min-w-0">
    <legend class="fieldset-legend">{{ $t('Who may use it') }}</legend>
    <div class="flex flex-wrap gap-1.5">
      <button type="button" class="btn btn-xs" :class="{ 'btn-primary': !model.length }" :aria-pressed="!model.length" @click="model = []">{{ $t('Everyone on the inbound') }}</button>
      <button v-for="s in choices" :key="s.id" type="button" class="btn btn-xs" :class="{ 'btn-primary': model.includes(s.id) }" :aria-pressed="model.includes(s.id)" @click="toggle(s.id)">
        {{ s.name ?? $t('Deleted squad') }}
      </button>
    </div>
    <p class="text-base-content/60 text-xs">{{ $t('Pick squads to limit it to their members. They still need access to the inbound.') }}</p>
  </fieldset>
</template>

<script setup lang="ts">
import type { Squad } from '~/types/api'

const model = defineModel<number[]>({ required: true })
const { data: squads } = useAsyncData('squads', () => useApi<Squad[]>('/squads'))

// a squad that was deleted stays listed, so the restriction it leaves behind can be seen and removed
const choices = computed<{ id: number, name?: string }[]>(() => {
  const all = squads.value ?? []
  const gone = squads.value ? model.value.filter(id => !all.some(s => s.id === id)) : []
  return [...all, ...gone.map(id => ({ id }))]
})

function toggle(id: number) {
  model.value = model.value.includes(id) ? model.value.filter(i => i !== id) : [...model.value, id]
}
</script>
