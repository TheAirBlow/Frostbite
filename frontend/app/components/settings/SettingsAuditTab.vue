<template>
  <div class="flex flex-col gap-3">
    <div class="flex flex-wrap items-center gap-2">
      <label class="input input-sm flex min-w-40 flex-1 items-center gap-2">
        <Icon name="fa6-solid:magnifying-glass" size="12" class="opacity-50" />
        <input v-model="search" type="search" class="grow" :placeholder="$t('Search who, what or which')">
      </label>
      <select v-model="category" class="select select-sm w-auto" :aria-label="$t('Kind of change')">
        <option value="">{{ $t('Everything') }}</option>
        <option v-for="(label, key) in categories" :key="key" :value="key">{{ $t(label) }}</option>
      </select>
    </div>

    <Skeleton v-if="loading && !entries.length" :rows="8" :height="40" />
    <template v-else-if="entries.length">
      <section v-for="day in days" :key="day.date">
        <h3 class="text-base-content/60 mb-1.5 text-xs font-semibold tracking-wide uppercase">{{ day.date }}</h3>
        <div class="surface divide-line divide-y overflow-hidden">
          <div v-for="e in day.entries" :key="e.id">
            <button type="button" class="hover:bg-base-content/5 flex w-full items-center gap-3 px-4 py-2.5 text-left text-sm" :aria-expanded="open === e.id" @click="open = open === e.id ? 0 : e.id">
              <span class="text-base-content/60 w-11 shrink-0 text-xs">{{ formatTime(e.created_at) }}</span>
              <span class="badge badge-sm shrink-0 justify-start font-mono sm:w-32" :class="tone(e.action)">{{ e.action }}</span>
              <span class="min-w-0 flex-1 truncate">{{ e.target }}<span v-if="summary(e)" class="text-base-content/50 ms-2 text-xs">{{ summary(e) }}</span></span>
              <span class="text-base-content/60 shrink-0 text-xs max-sm:hidden">{{ e.admin_name }}</span>
              <Icon name="fa6-solid:chevron-down" size="10" class="text-base-content/40 shrink-0 transition-transform" :class="{ 'rotate-180': open === e.id }" />
            </button>

            <div v-if="open === e.id" class="bg-base-100 border-line border-t px-4 py-3 text-xs">
              <p class="text-base-content/60 mb-2">{{ formatDateTime(e.created_at) }} · {{ e.admin_name }} · {{ e.action }}<template v-if="e.target"> · {{ e.target }}</template></p>
              <dl v-if="rows(e).length" class="grid grid-cols-[minmax(0,12rem)_minmax(0,1fr)] gap-x-4 gap-y-1.5 font-mono">
                <template v-for="r in rows(e)" :key="r.field">
                  <dt class="text-base-content/60 break-all">{{ r.field }}</dt>
                  <dd class="flex flex-wrap items-center gap-x-1.5 gap-y-1 break-all">
                    <template v-if="r.change">
                      <span class="bg-error/10 text-error rounded px-1">{{ show(r.change[0]) }}</span>
                      <Icon name="fa6-solid:arrow-right" size="9" class="text-base-content/40" />
                      <span class="bg-success/10 text-success rounded px-1">{{ show(r.change[1]) }}</span>
                    </template>
                    <template v-else>{{ show(r.value) }}</template>
                  </dd>
                </template>
              </dl>
              <p v-else class="text-base-content/50">{{ $t('No further details were recorded.') }}</p>
            </div>
          </div>
        </div>
      </section>
      <div v-if="more" ref="sentinel" class="flex justify-center py-3"><span class="loading loading-spinner loading-sm" /></div>
    </template>
    <EmptyState v-else icon="fa6-solid:clock-rotate-left" :title="search || category ? 'Nothing matches' : 'Nothing yet'" />
  </div>
</template>

<script setup lang="ts">
import type { AuditEntry } from '~/types/api'

const pageSize = 50
const categories: Record<string, string> = {
  user: 'Users', node: 'Nodes', daemon: 'Daemons', inbound: 'Inbounds', host: 'Hosts', outbound: 'Outbounds', rule: 'Routing rules',
  squad: 'Squads', plan: 'Plans', settings: 'Settings', admin: 'Admins', token: 'API tokens', backup: 'Backups',
}
const { tag } = useT()

const search = ref('')
const debounced = refDebounced(search, 300)
const category = ref('')
const entries = ref<AuditEntry[]>([])
const more = ref(false)
const loading = ref(true)
const open = ref(0)
let generation = 0

function page(before = 0) {
  return useApi<AuditEntry[]>('/audit', { query: { limit: pageSize, before, search: debounced.value, category: category.value } })
}

async function reload() {
  const mine = ++generation
  loading.value = true
  try {
    const rows = await page()
    if (mine !== generation) return
    entries.value = rows
    more.value = rows.length === pageSize
  }
  catch (e) {
    useToast().error(errorMessage(e))
  }
  finally {
    if (mine === generation) loading.value = false
  }
}

async function loadMore() {
  const last = entries.value.at(-1)
  if (loading.value || !more.value || !last) return
  const mine = generation
  loading.value = true
  try {
    const rows = await page(last.id)
    if (mine !== generation) return
    entries.value = [...entries.value, ...rows]
    more.value = rows.length === pageSize
  }
  catch (e) {
    more.value = false
    useToast().error(errorMessage(e))
  }
  finally {
    if (mine === generation) loading.value = false
  }
}

watch([debounced, category], reload, { immediate: true })

useLive(['data'], async () => {
  if (loading.value) return
  const mine = generation
  const newest = entries.value[0]?.id ?? 0
  const fresh = (await page()).filter(e => e.id > newest)
  if (mine === generation && fresh.length) entries.value = [...fresh, ...entries.value]
})

const sentinel = useTemplateRef<HTMLElement>('sentinel')
const atEnd = ref(false)
useIntersectionObserver(sentinel, ([entry]) => { atEnd.value = !!entry?.isIntersecting })
watch([atEnd, loading], () => atEnd.value && loadMore())

const days = computed(() => {
  const out: { date: string, entries: AuditEntry[] }[] = []
  for (const e of entries.value) {
    const date = formatDate(e.created_at)
    if (out.at(-1)?.date !== date) out.push({ date, entries: [] })
    out.at(-1)!.entries.push(e)
  }
  return out
})

const formatTime = (iso: string) => new Date(iso).toLocaleTimeString(tag.value, { hour: '2-digit', minute: '2-digit' })

function tone(action: string) {
  if (/delete/.test(action)) return 'badge-error badge-soft'
  if (/create|register|import|batch/.test(action)) return 'badge-success badge-soft'
  return 'badge-ghost'
}

type Changes = Record<string, [unknown, unknown]>

function rows(e: AuditEntry) {
  const { changes, ...rest } = (e.detail ?? {}) as { changes?: Changes } & Record<string, unknown>
  return [
    ...Object.entries(changes ?? {}).sort(([a], [b]) => a.localeCompare(b)).map(([field, change]) => ({ field, change, value: undefined })),
    ...Object.entries(rest).map(([field, value]) => ({ field, value, change: undefined })),
  ]
}

function summary(e: AuditEntry) {
  const fields = Object.keys((e.detail?.changes ?? {}) as Changes)
  if (!fields.length) return ''
  return fields.length > 3 ? `${fields.slice(0, 3).join(', ')} +${fields.length - 3}` : fields.join(', ')
}

function show(v: unknown) {
  if (v === null || v === undefined || v === '') return '—'
  return typeof v === 'object' ? JSON.stringify(v) : String(v)
}
</script>
