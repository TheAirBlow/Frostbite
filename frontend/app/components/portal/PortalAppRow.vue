<template>
  <div class="bg-base-100 border-line flex items-center gap-3 rounded-xl border p-3">
    <p class="min-w-0 flex-1 truncate font-medium">{{ app.name }}</p>
    <a :href="app.download" target="_blank" rel="noopener" class="btn btn-sm">{{ t('portal.getApp') }}</a>
    <a v-if="link" :href="link" class="btn btn-sm btn-soft btn-primary">{{ t('portal.add') }}</a>
    <CopyButton v-else :value="url" label="portal.copyLink" />
  </div>
</template>

<script setup lang="ts">
import type { PortalApp } from '~/types/api'

defineProps<{ app: PortalApp, link?: string, url: string }>()
const { t } = useT()
</script>
