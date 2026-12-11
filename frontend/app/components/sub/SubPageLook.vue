<template>
  <div class="grid gap-6 lg:grid-cols-2">
    <div class="flex min-w-0 flex-col gap-3">
      <FormField label="Logo" name="logo_url" hint="Upload an image or paste an https address. Empty keeps the snowflake.">
        <div
          class="border-line flex flex-wrap items-center gap-3 rounded-xl border border-dashed p-3"
          :class="{ 'border-primary': dragging }"
          @dragover.prevent="dragging = true"
          @dragleave="dragging = false"
          @drop.prevent="onDrop"
        >
          <img v-if="sub.logo_url" :src="sub.logo_url" alt="" class="size-12 rounded-xl object-contain">
          <label class="btn btn-sm">
            <Icon name="fa6-solid:upload" size="12" /> {{ $t('Upload image') }}
            <input type="file" accept="image/*" class="sr-only" @change="onPick">
          </label>
          <button v-if="sub.logo_url" type="button" class="btn btn-sm btn-ghost text-error" @click="sub.logo_url = ''">{{ $t('Remove') }}</button>
          <p class="text-base-content/60 text-xs">{{ uploaded ? $t('Uploaded image') : $t('or drop one here') }}</p>
        </div>
        <input v-if="!uploaded" v-model="sub.logo_url" class="input input-sm mt-2 w-full font-mono text-xs" :placeholder="$t('https://example.com/logo.png')" :aria-label="$t('Logo')">
      </FormField>

      <FormField label="Theme" name="page_theme" hint="Left to the visitor, they get a light and dark switch.">
        <select v-model="sub.page_theme" class="select w-full capitalize">
          <option value="">{{ $t("Visitor's choice") }}</option>
          <option v-for="th in schema?.themes ?? []" :key="th" :value="th">{{ th }}</option>
        </select>
      </FormField>
      <FormField label="Accent colour" name="accent">
        <div class="flex items-center gap-2">
          <input type="color" class="size-9 cursor-pointer rounded-lg border-0 bg-transparent" :value="sub.accent || '#7cc8f7'" :aria-label="$t('Accent colour')" @input="sub.accent = ($event.target as HTMLInputElement).value">
          <input v-model="sub.accent" class="input input-sm w-28 font-mono" :placeholder="$t('#7cc8f7')">
          <button v-if="sub.accent" type="button" class="btn btn-sm" @click="sub.accent = ''">{{ $t('Reset') }}</button>
        </div>
      </FormField>
      <FormField label="Welcome text" name="page_intro"><textarea v-model="sub.page_intro" rows="3" class="textarea w-full" maxlength="1000" /></FormField>

    </div>

    <div class="flex min-w-0 flex-col gap-3">
      <div :data-theme="sub.page_theme || undefined" class="bg-base-100 text-base-content border-line flex flex-col items-center gap-3 rounded-xl border p-5 text-center" :style="accentStyle">
        <img v-if="sub.logo_url" :src="sub.logo_url" alt="" class="size-14 rounded-2xl object-contain">
        <span v-else class="grid size-14 place-items-center rounded-2xl bg-gradient-to-br from-primary/90 to-secondary/90 text-primary-content"><Icon name="fa6-solid:snowflake" size="26" /></span>
        <p class="font-display text-xl font-semibold">{{ sub.title || $t('Your title') }}</p>
        <p v-if="sub.page_intro" class="text-base-content/80 text-sm whitespace-pre-line">{{ sub.page_intro }}</p>
        <div v-if="sub.page_links.length" class="flex flex-wrap justify-center gap-2">
          <span v-for="(l, i) in sub.page_links" :key="i" class="btn btn-sm">{{ l.label || '…' }}</span>
        </div>
        <span class="btn btn-primary btn-sm">{{ $t('Add to app') }}</span>
        <p v-if="sub.footer" class="text-base-content/60 text-xs">{{ sub.footer }}</p>
      </div>

      <FormField label="Buttons" name="page_links" hint="Links under the welcome text: your site, a chat, the rules. Up to 8.">
        <div class="flex flex-col gap-2">
          <div v-for="(l, i) in sub.page_links" :key="i" class="flex gap-2">
            <input v-model="l.label" class="input input-sm w-32" maxlength="40" :placeholder="$t('Label')" :aria-label="$t('Label')">
            <input v-model="l.url" class="input input-sm min-w-0 flex-1 font-mono text-xs" placeholder="https://" :aria-label="$t('Address')">
            <button type="button" class="btn btn-sm btn-ghost btn-square" :title="$t('Remove')" @click="sub.page_links.splice(i, 1)"><Icon name="fa6-solid:xmark" size="12" /></button>
          </div>
          <button v-if="sub.page_links.length < 8" type="button" class="btn btn-sm self-start" @click="sub.page_links.push({ label: '', url: '' })"><Icon name="fa6-solid:plus" size="11" /> {{ $t('Add') }}</button>
        </div>
      </FormField>
      <FormField label="Footer" name="footer" hint="A line under the page: a link to your site, terms, a contact."><input v-model="sub.footer" class="input w-full" maxlength="500"></FormField>
      <ToggleRow v-model="sub.page_hide_connections" label="Hide single connections" hint="The page then offers only the subscription link." />
    </div>

    <div class="border-line flex min-w-0 flex-col gap-3 border-t pt-4 lg:col-span-2">
      <ToggleRow v-model="pickApps" label="Choose which apps are offered" hint="The first one for the visitor's system is shown with setup steps." />
      <FormField v-if="pickApps" label="Apps" name="page_apps">
        <ul class="gap-2 sm:columns-2 2xl:columns-3">
          <li v-for="(a, i) in chosen" :key="a.id" class="bg-base-100 border-line mb-1 flex break-inside-avoid items-center gap-2 rounded-lg border py-1 pr-1 pl-3">
            <span class="min-w-0 flex-1 truncate text-sm">{{ a.name }} <span class="text-base-content/60 text-xs">{{ a.platforms.join(', ') }}</span></span>
            <button type="button" class="btn btn-xs btn-ghost btn-square" :disabled="!i" :title="$t('Move up')" @click="move(i, -1)"><Icon name="fa6-solid:chevron-up" size="10" /></button>
            <button type="button" class="btn btn-xs btn-ghost btn-square" :disabled="i === chosen.length - 1" :title="$t('Move down')" @click="move(i, 1)"><Icon name="fa6-solid:chevron-down" size="10" /></button>
            <button type="button" class="btn btn-xs btn-ghost btn-square" :disabled="chosen.length === 1" :title="$t('Remove')" @click="sub.page_apps.splice(i, 1)"><Icon name="fa6-solid:xmark" size="11" /></button>
          </li>
        </ul>
        <div v-if="unchosen.length" class="mt-2 flex flex-wrap gap-1.5">
          <button v-for="a in unchosen" :key="a.id" type="button" class="btn btn-xs" @click="sub.page_apps.push(a.id)"><Icon name="fa6-solid:plus" size="9" /> {{ a.name }}</button>
        </div>
      </FormField>
    </div>
  </div>
</template>

<script setup lang="ts">
import type { SubSchema, SubSettings } from '~/types/api'

const sub = defineModel<SubSettings>({ required: true })
const { data: schema } = useAsyncData('sub-schema', () => useApi<SubSchema>('/sub/schema'))
const toast = useToast()
const { t } = useT()

const accentStyle = computed(() => (sub.value.accent ? { '--color-primary': sub.value.accent, '--color-primary-content': contrastOf(sub.value.accent) } : {}))
const uploaded = computed(() => sub.value.logo_url.startsWith('data:'))

const chosen = computed(() => sub.value.page_apps.flatMap(id => schema.value?.apps.find(a => a.id === id) ?? []))
const unchosen = computed(() => (schema.value?.apps ?? []).filter(a => !sub.value.page_apps.includes(a.id)))
const pickApps = computed({
  get: () => sub.value.page_apps.length > 0,
  set: on => (sub.value.page_apps = on ? (schema.value?.apps ?? []).map(a => a.id) : []),
})
function move(i: number, by: number) {
  const ids = sub.value.page_apps
  ids.splice(i + by, 0, ...ids.splice(i, 1))
}

const dragging = ref(false)
function onPick(e: Event) {
  const input = e.target as HTMLInputElement
  upload(input.files?.[0])
  input.value = ''
}
function onDrop(e: DragEvent) {
  dragging.value = false
  upload(e.dataTransfer?.files[0])
}

// the panel keeps the logo inside the settings, so a picture is scaled down before it is sent
async function upload(file: File | undefined) {
  if (!file) return
  try {
    const url = file.type === 'image/svg+xml' && file.size < 100_000 ? await readUrl(file) : await shrink(file, 256)
    if (url.length > 300_000) toast.error(t('That image is too large.'))
    else sub.value.logo_url = url
  }
  catch {
    toast.error(t('That file is not an image the browser can read.'))
  }
}
function readUrl(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const r = new FileReader()
    r.onload = () => resolve(r.result as string)
    r.onerror = () => reject(r.error)
    r.readAsDataURL(file)
  })
}
async function shrink(file: File, max: number): Promise<string> {
  const img = await createImageBitmap(file)
  const scale = Math.min(1, max / Math.max(img.width, img.height))
  const canvas = document.createElement('canvas')
  canvas.width = Math.max(1, Math.round(img.width * scale))
  canvas.height = Math.max(1, Math.round(img.height * scale))
  canvas.getContext('2d')!.drawImage(img, 0, 0, canvas.width, canvas.height)
  img.close()
  return canvas.toDataURL('image/png')
}
</script>
