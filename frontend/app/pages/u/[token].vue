<template>
  <div class="bg-base-100 text-base-content relative isolate min-h-dvh" :style="accentStyle">
    <div class="glow pointer-events-none absolute inset-x-0 top-0 -z-10 h-[40rem]" />
    <div class="mx-auto flex max-w-2xl flex-col gap-4 px-4 pt-8 pb-16 sm:pt-12">
      <Skeleton v-if="pending && !data" :rows="3" :height="140" />
      <EmptyState v-else-if="!data" icon="fa6-solid:link-slash" :title="t('portal.badLink')" :text="t('portal.badLinkText')" />
      <template v-else>
        <header class="flex flex-wrap items-center gap-3">
          <img v-if="brand.logo_url" :src="brand.logo_url" alt="" class="size-11 rounded-2xl object-contain">
          <span v-else class="grid size-11 place-items-center rounded-2xl bg-gradient-to-br from-primary/90 to-secondary/90 text-primary-content shadow-lg shadow-primary/20"><Icon name="fa6-solid:snowflake" size="20" /></span>
          <div class="min-w-0 flex-1"><h1 class="font-display truncate text-2xl font-semibold">{{ data.title }}</h1><p class="text-base-content/60 flex flex-wrap items-center gap-x-2 text-sm"><span>{{ t('portal.hello', { name: data.user.username }) }}</span><StatusBadge :status="data.user.status" /></p></div>
          <div class="flex items-center">
            <ClientOnly>
              <button v-if="!brand.page_theme" type="button" class="btn btn-ghost btn-sm btn-square" :title="t('portal.theme')" @click="toggleTheme"><Icon :name="colorMode.value === 'frost' ? 'fa6-solid:moon' : 'fa6-solid:sun'" size="14" /></button>
            </ClientOnly>
            <LanguageSwitcher />
          </div>
        </header>

        <div v-if="inactive" class="alert alert-error alert-soft"><Icon name="fa6-solid:circle-exclamation" size="14" /><span class="text-sm">{{ inactive }}</span></div>
        <div v-if="data.announce" class="alert alert-info alert-soft"><Icon name="fa6-solid:bullhorn" size="14" /><span class="text-sm whitespace-pre-line">{{ data.announce }}</span></div>
        <p v-if="brand.page_intro" class="text-base-content/80 text-sm whitespace-pre-line">{{ brand.page_intro }}</p>
        <nav v-if="brand.page_links?.length" class="flex flex-wrap gap-2">
          <a v-for="l in brand.page_links" :key="l.url" :href="l.url" target="_blank" rel="noopener" class="btn btn-sm flex-1">{{ l.label }}</a>
        </nav>

        <section class="surface flex flex-col items-center gap-5 p-5 sm:flex-row sm:gap-6">
          <div class="relative grid size-32 shrink-0 place-items-center rounded-full" :style="ring">
            <div class="bg-base-200 grid size-[6.4rem] place-items-center rounded-full text-center">
              <div><p class="font-display text-3xl leading-none font-semibold">{{ data.user.traffic_limit ? `${pct}%` : '∞' }}</p><p class="text-base-content/60 mt-1 text-xs">{{ t('portal.used') }}</p></div>
            </div>
          </div>
          <div class="w-full min-w-0 flex-1">
            <dl class="grid grid-cols-2 gap-2 text-sm">
              <div v-for="s in stats" :key="s.label" class="bg-base-100 border-line rounded-xl border px-3 py-2">
                <dt class="text-base-content/60 text-xs">{{ t(s.label) }}</dt><dd class="font-medium">{{ s.value }}</dd>
              </div>
            </dl>
            <p v-if="notes.length" class="text-base-content/60 mt-2 text-xs">{{ notes.join(' · ') }}</p>
          </div>
        </section>

        <section class="surface p-5">
          <h2 class="font-display text-xl font-semibold">{{ t('portal.connect') }}</h2>
          <p class="text-base-content/60 mb-3 text-sm">{{ t('portal.connectText') }}</p>
          <div class="grid auto-cols-fr grid-flow-col gap-1" role="group">
            <button v-for="p in platforms" :key="p" type="button" class="btn btn-sm min-w-0 px-1 text-xs" :class="{ 'btn-primary': p === platform }" @click="chosen = p">{{ platformLabels[p] }}</button>
          </div>

          <template v-if="featured">
            <ol class="mt-4 flex flex-col gap-3">
              <li class="flex flex-wrap items-center gap-3">
                <span class="badge badge-primary badge-soft">1</span>
                <p class="min-w-0 flex-1 text-sm font-medium">{{ t('portal.stepInstall', { app: featured.name }) }}</p>
                <a :href="featured.download" target="_blank" rel="noopener" class="btn btn-sm"><Icon name="fa6-solid:download" size="11" /> {{ t('portal.getApp') }}</a>
              </li>
              <li class="flex flex-wrap items-center gap-3">
                <span class="badge badge-primary badge-soft">2</span>
                <p class="min-w-0 flex-1 text-sm font-medium">{{ featured.import ? t('portal.stepAdd') : t('portal.stepPaste', { app: featured.name }) }}</p>
                <a v-if="featured.import" :href="deepLink(featured)" class="btn btn-sm btn-primary"><Icon name="fa6-solid:plus" size="11" /> {{ t('portal.addTo', { app: featured.name }) }}</a>
                <button v-else type="button" class="btn btn-sm btn-primary" @click="copyText(data.sub_url)"><Icon name="fa6-regular:copy" size="12" /> {{ t('portal.copyLink') }}</button>
              </li>
              <li class="flex items-center gap-3">
                <span class="badge badge-primary badge-soft">3</span>
                <p class="text-sm font-medium">{{ t('portal.stepConnect') }}</p>
              </li>
            </ol>
          </template>

          <template v-if="others.length">
            <button type="button" class="btn btn-ghost btn-sm mt-3" :aria-expanded="showApps" @click="showApps = !showApps">
              {{ t('portal.moreApps') }} <span class="badge badge-sm badge-ghost">{{ others.length }}</span>
              <Icon :name="showApps ? 'fa6-solid:chevron-up' : 'fa6-solid:chevron-down'" size="11" />
            </button>
            <div v-if="showApps" class="mt-2 flex flex-col gap-2">
              <PortalAppRow v-for="a in others" :key="a.id" :app="a" :link="a.import ? deepLink(a) : undefined" :url="data.sub_url" />
            </div>
          </template>
        </section>

        <section class="surface p-5">
          <h2 class="font-display text-xl font-semibold">{{ t('portal.manual') }}</h2>
          <p class="text-base-content/60 mb-3 text-sm">{{ t('portal.manualText') }}</p>
          <div class="flex flex-col items-center gap-4 sm:flex-row">
            <QrCode :value="shownUrl" :size="170" class="shrink-0" />
            <div class="w-full min-w-0 flex-1">
              <div class="bg-base-100 border-line flex items-center gap-1 rounded-lg border py-1 pr-1 pl-3"><span dir="ltr" class="min-w-0 flex-1 truncate font-mono text-xs">{{ shownUrl }}</span><CopyButton :value="shownUrl" /></div>
              <FormField :label="t('portal.format')" class="mt-2"><select v-model="format" class="select select-sm w-full"><option value="">{{ t('portal.formatAuto') }}</option><option v-for="(u, f) in data.formats" :key="f" :value="f">{{ formatNames[f] ?? f }}</option></select></FormField>
              <ClientOnly><button v-if="canShare" type="button" class="btn btn-sm mt-2 w-full" @click="share"><Icon name="fa6-solid:share-nodes" size="12" /> {{ t('portal.share') }}</button></ClientOnly>
            </div>
          </div>
        </section>

        <section v-if="data.links.length && !brand.page_hide_connections" class="surface p-5">
          <button type="button" class="flex w-full items-center justify-between text-start" :aria-expanded="showLinks" @click="showLinks = !showLinks">
            <span class="font-display text-xl font-semibold">{{ t('portal.single') }} <span class="badge badge-sm badge-ghost align-middle">{{ data.links.length }}</span></span>
            <Icon :name="showLinks ? 'fa6-solid:chevron-up' : 'fa6-solid:chevron-down'" size="13" />
          </button>
          <div v-if="showLinks" class="mt-3 flex flex-col gap-2">
            <button type="button" class="btn btn-sm self-end" @click="copyText(data.links.map(l => l.link).join('\n'))"><Icon name="fa6-regular:copy" size="12" /> {{ t('portal.copyAll') }}</button>
            <div v-for="l in data.links" :key="l.link" class="bg-base-100 border-line rounded-xl border p-3">
              <div class="flex items-center gap-3">
                <span class="text-xl">{{ flag(l.country) }}</span>
                <div class="min-w-0 flex-1"><p class="truncate font-medium">{{ l.name }}</p><p class="text-base-content/60 text-xs">{{ protocolLabels[l.protocol] ?? l.protocol }}<template v-if="l.via"> · {{ l.via === 'turnable' ? t('Turnable app') : t('through Turnable') }}</template></p></div>
                <button v-if="l.config" type="button" class="btn btn-ghost btn-xs btn-square" :title="t('.conf')" @click="downloadText(`${l.name}.conf`, l.config)"><Icon name="fa6-solid:file-arrow-down" size="13" /></button>
                <button type="button" class="btn btn-ghost btn-xs btn-square" :title="t('portal.showQr')" @click="qrOf = qrOf === l.link ? '' : l.link"><Icon name="fa6-solid:qrcode" size="13" /></button>
                <CopyButton :value="l.link" />
              </div>
              <div v-if="qrOf === l.link" class="mt-3 flex justify-center"><QrCode :value="l.link" :size="220" /></div>
            </div>
          </div>
        </section>

        <section v-if="data.telegram_bot" class="surface flex items-center gap-3 p-4">
          <Icon name="fa6-brands:telegram" size="26" class="text-info shrink-0" />
          <div class="min-w-0 flex-1"><p class="font-medium">{{ t('portal.tgTitle') }}</p><p class="text-base-content/60 text-xs">{{ t('portal.tgText') }}</p></div>
          <a :href="`https://t.me/${data.telegram_bot}?start=${data.token}`" target="_blank" rel="noopener" class="btn btn-sm btn-info">{{ t('portal.tgButton') }}</a>
        </section>

        <footer class="flex flex-col items-center gap-2">
          <a v-if="data.support_url" :href="data.support_url" target="_blank" rel="noopener" class="btn btn-sm"><Icon name="fa6-solid:life-ring" size="13" /> {{ t('portal.help') }}</a>
          <p v-if="brand.footer" class="text-base-content/60 text-center text-xs whitespace-pre-line">{{ brand.footer }}</p>
        </footer>
      </template>
    </div>
    <ToastHost />
  </div>
</template>

<script setup lang="ts">
import type { Portal, PortalApp } from '~/types/api'

definePageMeta({ layout: false })

const route = useRoute()
const { t } = useT()
const toast = useToast()
const load = () => useApi<Portal>(`/portal/${route.params.token}`)
const { data, pending } = useAsyncData(`portal-${route.params.token}`, load)

const brand = computed(() => data.value?.brand ?? {} as Partial<Portal['brand']>)
useHead({
  title: () => data.value?.title ?? 'Your subscription',
  // the operator's theme beats the visitor's
  bodyAttrs: { 'data-theme': () => brand.value.page_theme || undefined },
})
const accentStyle = computed(() => (brand.value.accent ? { '--color-primary': brand.value.accent, '--color-primary-content': contrastOf(brand.value.accent) } : {}))

const visibility = useDocumentVisibility()
// a failed refresh keeps what is on screen
async function refresh() {
  if (visibility.value === 'visible') data.value = await load().catch(() => data.value)
}
useIntervalFn(refresh, 60_000)
watch(visibility, refresh)

const colorMode = useColorMode()
function toggleTheme() {
  colorMode.preference = colorMode.value === 'frost' ? 'frostbite' : 'frost'
}

const { copy } = useClipboard()
async function copyText(text: string) {
  await copy(text)
  toast.info('Copied to the clipboard.')
}

const pct = computed(() => percent(data.value?.user.traffic_used ?? 0, data.value?.user.traffic_limit ?? 0))
const ring = computed(() => ({
  background: data.value?.user.traffic_limit
    ? `conic-gradient(${pct.value >= 95 ? 'var(--color-error)' : pct.value >= 80 ? 'var(--color-warning)' : 'var(--color-primary)'} ${pct.value}%, color-mix(in oklab, var(--color-base-content) 14%, transparent) 0)`
    : 'conic-gradient(color-mix(in oklab, var(--color-primary) 35%, transparent) 100%, transparent 0)',
}))

const stats = computed(() => {
  const u = data.value!.user
  const left = daysLeft(u.expire_at)
  return [
    { label: 'portal.traffic', value: u.traffic_limit ? `${formatBytes(u.traffic_used)} ${t('portal.of', { limit: formatBytes(u.traffic_limit) })}` : formatBytes(u.traffic_used) },
    { label: 'portal.remaining', value: u.traffic_limit ? formatBytes(Math.max(0, u.traffic_limit - u.traffic_used)) : t('portal.unlimited') },
    { label: 'portal.validUntil', value: u.expire_at ? formatDate(u.expire_at) : u.status === 'on_hold' ? t('portal.startsFirstUse') : t('portal.noEnd') },
    { label: 'portal.timeLeft', value: left === null ? '—' : left < 0 ? t('portal.expiredShort') : left === 0 ? t('portal.today') : t('portal.days', { n: left }) },
  ]
})
const notes = computed(() => {
  const u = data.value!.user
  const reset = daysLeft(u.next_reset)
  const out: string[] = []
  if (u.traffic_limit && reset !== null) out.push(reset <= 0 ? t('portal.resetsToday') : t('portal.resetsIn', { n: reset }))
  if (u.device_limit) out.push(t('portal.devices', { n: u.device_limit }))
  return out
})

const reasons: Record<string, string> = { disabled: 'portal.msgDisabled', expired: 'portal.msgExpired', limited: 'portal.msgLimited' }
const inactive = computed(() => (reasons[data.value?.user.status ?? ''] ? t(reasons[data.value!.user.status]!) : ''))

const platformLabels: Record<string, string> = { android: 'Android', ios: 'iOS', windows: 'Windows', macos: 'macOS', linux: 'Linux' }
const formatNames: Record<string, string> = { links: 'Share links', raw: 'Plain links', clash: 'Clash / Mihomo', singbox: 'sing-box', xray: 'Xray JSON' }
const platforms = computed(() => Object.keys(platformLabels).filter(p => data.value?.apps.some(a => a.platforms.includes(p))))

const agent = (import.meta.server ? useRequestHeaders(['user-agent'])['user-agent'] ?? '' : navigator.userAgent).toLowerCase()
const detected = /iphone|ipad|ipod/.test(agent) ? 'ios' : /android/.test(agent) ? 'android' : /windows/.test(agent) ? 'windows' : /mac/.test(agent) ? 'macos' : /linux/.test(agent) ? 'linux' : ''
const chosen = ref('')
const platform = computed(() => [chosen.value, detected].find(p => platforms.value.includes(p)) ?? platforms.value[0] ?? '')

const forPlatform = computed(() => (data.value?.apps ?? []).filter(a => a.platforms.includes(platform.value)))
const featured = computed(() => forPlatform.value[0])
const others = computed(() => forPlatform.value.slice(1))
const showApps = ref(false)

const format = ref('')
const shownUrl = computed(() => (format.value ? data.value?.formats[format.value] : data.value?.sub_url) ?? '')
const canShare = import.meta.client && !!navigator.share
function share() {
  navigator.share({ title: data.value?.title, url: shownUrl.value }).catch(() => {})
}

const showLinks = ref(false)
const qrOf = ref('')

function deepLink(a: PortalApp): string {
  const url = data.value!.sub_url
  const name = data.value?.title ?? 'Frostbite'
  return (a.import ?? '').replace('{url}', url).replace('{urlenc}', encodeURIComponent(url)).replace('{name}', encodeURIComponent(name)).replace('{b64}', btoa(url))
}
</script>
