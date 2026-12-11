<template>
  <div class="flex flex-col gap-4">
    <div class="surface flex items-center gap-4 p-5">
      <span class="grid size-14 shrink-0 place-items-center rounded-2xl bg-gradient-to-br from-primary/90 to-secondary/90 text-primary-content"><Icon name="fa6-solid:snowflake" size="26" /></span>
      <div><p class="font-display text-2xl font-semibold">Frostbite</p><p class="text-base-content/60 text-sm">{{ $t('Multi node VPN panel') }}</p></div>
    </div>

    <Section :title="$t('Addresses')" hint="Set the base URL under Network when the panel is behind a proxy.">
      <div class="flex flex-col gap-3">
        <div v-for="a in addresses" :key="a.label">
          <p class="text-base-content/60 mb-1 text-xs">{{ $t(a.label) }}</p>
          <div class="bg-base-100 border-line flex items-center gap-2 rounded-lg border py-1 ps-3 pe-1">
            <span class="min-w-0 flex-1 truncate font-mono text-xs">{{ a.value }}</span>
            <CopyButton :value="a.value" />
          </div>
        </div>
      </div>
    </Section>

    <Section :title="$t('Cores')">
      <div class="flex flex-wrap gap-2">
        <span v-for="c in cores" :key="c.kind" class="badge badge-primary badge-soft">{{ c.display_name }}</span>
      </div>
    </Section>
  </div>
</template>

<script setup lang="ts">
import type { CoreInfo } from '~/types/api'

const origin = import.meta.client ? window.location.origin + withBase('/').replace(/\/$/, '') : ''
const addresses = [{ label: 'Panel address', value: origin }, { label: 'Daemons connect to', value: `${origin}/api/link` }]
const { data: cores } = useAsyncData('cores', () => useApi<CoreInfo[]>('/cores'), { default: () => [] })
</script>
