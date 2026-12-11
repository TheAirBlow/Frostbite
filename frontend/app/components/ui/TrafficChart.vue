<template>
  <AreaChart :data="series" :categories="categories" :height="height" :x-formatter="xFormatter" :y-formatter="(v: number) => formatBytes(v)" :curve-type="CurveType.MonotoneX" :duration="0">
    <template #tooltip="{ values }">
      <div v-if="values" class="vc-tooltip">
        <p class="vc-tooltip__label">{{ formatDateTime(values.hour) }}</p>
        <ul class="vc-tooltip__list">
          <li v-for="(c, key) in categories" :key="key" class="vc-tooltip__item">
            <span class="vc-tooltip__dot" :style="{ background: c.color }" />
            <span class="vc-tooltip__name">{{ t(c.name) }}</span>
            <span class="vc-tooltip__value ps-4">{{ formatBytes(values[key]) }}</span>
          </li>
        </ul>
      </div>
    </template>
  </AreaChart>
</template>

<script setup lang="ts">
import type { TrafficPoint } from '~/types/api'

const props = defineProps<{ points: TrafficPoint[], range: string, height: number }>()
const { t } = useT()

const series = computed(() => props.points.map(p => ({ hour: p.hour, Download: p.down, Upload: p.up })))
const categories = { Download: { name: 'Download', color: 'var(--color-primary)' }, Upload: { name: 'Upload', color: 'var(--color-secondary)' } }

function xFormatter(_tick: number, i?: number) {
  const p = i !== undefined ? series.value[i] : undefined
  if (!p) return ''
  const d = new Date(p.hour)
  return props.range === '24h' ? d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }) : d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
}
</script>
