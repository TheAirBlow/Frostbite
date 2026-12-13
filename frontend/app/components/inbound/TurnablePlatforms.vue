<template>
  <section class="surface flex flex-col gap-3 p-4">
    <header class="flex items-start justify-between gap-3">
      <div>
        <h4 class="text-base-content/70 text-sm font-semibold tracking-wide uppercase">{{ $t('Call platforms') }}</h4>
        <p class="text-base-content/60 mt-0.5 text-xs">{{ $t('The calls the tunnel can hide in. Apps can switch between them when one stops working.') }}</p>
      </div>
      <button type="button" class="btn btn-sm shrink-0" @click="add"><Icon name="fa6-solid:plus" size="11" /> {{ $t('Add') }}</button>
    </header>

    <p v-if="rootError" class="text-error text-sm" data-field="options.t_platforms" data-field-error role="alert">{{ $t(rootError) }}</p>

    <article v-for="(p, i) in model" :key="i" class="bg-base-100 border-line flex flex-col gap-3 rounded-xl border p-3">
      <div class="flex items-center gap-2">
        <span class="badge badge-primary badge-soft font-mono">{{ p.id || '?' }}</span>
        <span class="text-base-content/60 min-w-0 flex-1 truncate text-sm">{{ labels[p.platform] ?? p.platform }}<template v-if="p.signaling_only"> · {{ $t('signaling only') }}</template></span>
        <button type="button" class="btn btn-ghost btn-xs btn-square text-error" :disabled="model.length === 1" :title="model.length === 1 ? $t('A tunnel needs at least one platform') : $t('Remove')" :aria-label="$t('Remove')" @click="remove(i)">
          <Icon name="fa6-solid:trash" size="12" />
        </button>
      </div>

      <div class="grid gap-3 sm:grid-cols-2">
        <FormField label="Platform" :name="`options.t_platforms.${i}.platform`">
          <select class="select w-full" :value="p.platform" @change="setPlatform(p, ($event.target as HTMLSelectElement).value)">
            <option v-for="(label, value) in labels" :key="value" :value="value">{{ label }}</option>
          </select>
        </FormField>
        <FormField label="Peer connections per session" :name="`options.t_platforms.${i}.peers`" hint="More connections are faster. 10 to 20 works well.">
          <input v-model.number="p.peers" type="number" min="1" max="255" class="input w-full" placeholder="10">
        </FormField>
      </div>

      <SquadPicker :model-value="p.squads ?? []" @update:model-value="p.squads = $event" />

      <Advanced title="Id, name and priority">
        <div class="grid gap-3 sm:grid-cols-2">
          <FormField label="Id" :name="`options.t_platforms.${i}.id`" hint="Apps refer to the platform by this. Lowercase letters, digits, - and _." required>
            <input :value="p.id" class="input w-full font-mono" autocomplete="off" @input="p.id = ($event.target as HTMLInputElement).value.toLowerCase()">
          </FormField>
          <FormField label="Priority" :name="`options.t_platforms.${i}.priority`" hint="Apps try higher numbers first.">
            <input v-model.number="p.priority" type="number" class="input w-full" placeholder="0">
          </FormField>
        </div>
        <div class="flex flex-col gap-1">
          <FormField label="Name" :name="`options.t_platforms.${i}.name`" hint="Shown in the app. Empty shows the id.">
            <input v-model="p.name" class="input w-full" :placeholder="p.id">
          </FormField>
          <PlaceholderHelp class="-mt-1" :names="platformNamePlaceholders" title="Name placeholders" :insert="tok => p.name = appendPlaceholder(p.name, tok)" />
        </div>
        <ToggleRow :model-value="!!p.signaling_only" label="Signaling only" hint="Carries the handshake for other platforms and never any traffic." @update:model-value="p.signaling_only = $event" />
      </Advanced>
    </article>
  </section>
</template>

<script setup lang="ts">
import type { TurnablePlatform } from '~/types/api'

const model = defineModel<TurnablePlatform[]>({ required: true })
const ctx = inject(formKey, null)
const rootError = computed(() => ctx?.error('options.t_platforms') ?? '')

const labels: Record<string, string> = { vkteams: 'VK Teams', vk: 'VK' }

// an id that still names the platform follows it
function setPlatform(p: TurnablePlatform, platform: string) {
  if (p.id === p.platform && !model.value.some(o => o !== p && o.id === platform)) p.id = platform
  p.platform = platform
}

function add() {
  const taken = new Set(model.value.map(p => p.id))
  const platform = Object.keys(labels).find(k => !model.value.some(p => p.platform === k)) ?? 'vkteams'
  let id = platform
  for (let n = 2; taken.has(id); n++) id = `${platform}-${n}`
  model.value = [...model.value, { id, platform, peers: 10 }]
}

function remove(i: number) {
  if (model.value.length > 1) model.value = model.value.filter((_, idx) => idx !== i)
}
</script>
