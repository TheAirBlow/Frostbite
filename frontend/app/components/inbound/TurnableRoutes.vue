<template>
  <section class="surface flex flex-col gap-3 p-4">
    <header class="flex items-start justify-between gap-3">
      <div>
        <h4 class="text-base-content/70 text-sm font-semibold tracking-wide uppercase">{{ $t('Destinations') }}</h4>
        <p class="text-base-content/60 mt-0.5 text-xs">{{ $t('Where the tunnel can lead.') }}</p>
      </div>
      <button type="button" class="btn btn-sm shrink-0" @click="add"><Icon name="fa6-solid:plus" size="11" /> {{ $t('Add') }}</button>
    </header>

    <p v-if="!model.length" class="text-warning text-sm" data-field="options.t_routes" :data-field-error="rootError ? '' : undefined">{{ rootError ? $t(rootError) : $t('No destinations yet. Without one the tunnel leads nowhere.') }}</p>

    <article v-for="(r, i) in model" :key="i" class="bg-base-100 border-line flex flex-col gap-3 rounded-xl border p-3">
      <div class="flex items-center gap-2">
        <span class="badge badge-primary badge-soft font-mono">{{ r.id || '?' }}</span>
        <span class="text-base-content/60 min-w-0 flex-1 truncate text-sm">{{ r.name || displayTarget(r) || $t('New destination') }}</span>
        <button type="button" class="btn btn-ghost btn-xs btn-square text-error" :disabled="model.length === 1" :title="model.length === 1 ? $t('A tunnel needs at least one destination') : $t('Remove')" :aria-label="$t('Remove')" @click="remove(i)">
          <Icon name="fa6-solid:trash" size="12" />
        </button>
      </div>

      <div class="grid gap-3 sm:grid-cols-5">
        <FormField class="sm:col-span-3" label="Destination" :name="`options.t_routes.${i}.target`" :hint="kindOf(r) === 'inbound' ? 'Empty uses the inbound address.' : undefined" :required="kindOf(r) !== 'inbound'">
          <input :value="targetInputValue(r)" class="input w-full font-mono" :placeholder="targetPlaceholder(r)" inputmode="url" autocomplete="off" @input="setTarget(r, ($event.target as HTMLInputElement).value)">
        </FormField>
        <FormField class="sm:col-span-2" label="Network" :name="`options.t_routes.${i}.socket`" required>
          <select v-model="r.socket" class="select w-full">
            <option value="udp">{{ $t('UDP') }}</option>
            <option value="tcp">{{ $t('TCP') }}</option>
          </select>
        </FormField>
      </div>

      <div class="border-line flex flex-col gap-3 border-t pt-3">
        <FormField label="What other apps get" :name="`options.t_routes.${i}.kind`" hint="Which destination other VPN apps get.">
          <select class="select w-full" :value="kindOf(r)" @change="setKind(r, ($event.target as HTMLSelectElement).value as Kind)">
            <option value="external">{{ $t('Nothing, only Turnable apps see it') }}</option>
            <option value="inbound">{{ $t('One of my inbounds') }}</option>
            <option value="custom">{{ $t('A link I write myself') }}</option>
          </select>
        </FormField>

        <FormField v-if="kindOf(r) === 'inbound'" label="Inbound" :name="`options.t_routes.${i}.inbound_id`" required>
          <select class="select w-full" :value="r.inbound_id ?? ''" @change="pickInbound(r, Number(($event.target as HTMLSelectElement).value))">
            <option value="" disabled>{{ $t('Pick an inbound') }}</option>
            <optgroup v-for="g in candidateGroups" :key="g.node.id" :label="g.node.id === props.nodeId ? `${g.node.name} (${$t('this node')})` : g.node.name">
              <option v-for="c in g.inbounds" :key="c.id" :value="c.id">{{ c.remark || c.tag }} · {{ protocolLabels[c.protocol] ?? c.protocol }} :{{ effectivePort(c) }}</option>
            </optgroup>
          </select>
          <p v-if="!candidates.length" class="text-warning mt-1 text-xs">{{ $t('There is no other inbound to lead to yet.') }}</p>
        </FormField>

        <FormField v-if="kindOf(r) === 'custom'" label="Link" :name="`options.t_routes.${i}.url`" required>
          <textarea v-model="r.url" class="textarea w-full font-mono text-xs" rows="3" spellcheck="false" placeholder="vless://{uuid}@{host}:{port}?type=tcp&security=none#{name}" />
        </FormField>
        <PlaceholderHelp v-if="kindOf(r) === 'custom'" class="-mt-2" :names="routeUrlPlaceholders" title="Link placeholders" />

        <FormField label="Port on the device" :name="`options.t_routes.${i}.local_port`" :hint="kindOf(r) === 'external' ? 'Local port the Turnable app suggests. Empty leaves it to the app.' : 'Local port of the Turnable app.'" :required="kindOf(r) !== 'external'">
          <input :value="r.local_port || ''" type="number" min="1" max="65535" class="input w-full" placeholder="10800" @input="r.local_port = Number(($event.target as HTMLInputElement).value) || 0">
        </FormField>
      </div>

      <SquadPicker :model-value="r.squads ?? []" @update:model-value="r.squads = $event" />

      <Advanced title="Id and names">
        <div class="grid gap-3 sm:grid-cols-2">
          <FormField label="Id" :name="`options.t_routes.${i}.id`" hint="Apps refer to the destination by this. Lowercase letters, digits, - and _." required>
            <input :value="r.id" class="input w-full font-mono" placeholder="wg" autocomplete="off" @input="r.id = ($event.target as HTMLInputElement).value.toLowerCase()">
          </FormField>
          <div class="flex flex-col gap-1">
            <FormField label="Name" :name="`options.t_routes.${i}.name`" hint="Shown in Turnable. Placeholders work here.">
              <input v-model="r.name" class="input w-full" :placeholder="model.length > 1 ? '{remark} {route}' : '{remark}'">
            </FormField>
            <PlaceholderHelp class="-mt-1" :names="routeNamePlaceholders" title="Name placeholders" :insert="tok => r.name = appendPlaceholder(r.name, tok)" />
          </div>
          <div v-if="kindOf(r) !== 'external'" class="flex flex-col gap-1 sm:col-span-2">
            <FormField label="Remark for VPN apps" :name="`options.t_routes.${i}.vpn_remark`" hint="Shown in VPN apps. Empty uses the host's remark for VPN apps.">
              <input v-model="r.vpn_remark" class="input w-full" :placeholder="model.length > 1 ? '{remark} {route}' : '{remark}'">
            </FormField>
            <PlaceholderHelp class="-mt-1" :names="routeNamePlaceholders" title="Name placeholders" :insert="tok => r.vpn_remark = appendPlaceholder(r.vpn_remark, tok)" />
          </div>
        </div>

        <template v-if="model.length > 1">
          <FormField label="Name of a combined link" :name="`options.t_routes.${i}.combine.strategy`" hint="For a link with several destinations. The highest priority destination with a setting decides.">
            <select class="select w-full" :value="r.combine ? r.combine.strategy || 'concat' : ''" @change="setStrategy(r, ($event.target as HTMLSelectElement).value as Strategy)">
              <option value="">{{ $t('No say, leave it to others') }}</option>
              <option value="concat">{{ $t('Join all the names') }}</option>
              <option value="first">{{ $t('Name of the highest priority destination') }}</option>
              <option value="force">{{ $t('A fixed name') }}</option>
            </select>
          </FormField>
          <div v-if="r.combine" class="grid gap-3 sm:grid-cols-2">
            <FormField label="Priority" :name="`options.t_routes.${i}.combine.priority`" hint="Higher numbers decide and come first.">
              <input v-model.number="r.combine.priority" type="number" class="input w-full" placeholder="0">
            </FormField>
            <FormField v-if="(r.combine.strategy || 'concat') === 'concat'" label="Separator" :name="`options.t_routes.${i}.combine.delimiter`" hint="A comma and a space when empty.">
              <input v-model="r.combine.delimiter" class="input w-full" placeholder=", ">
            </FormField>
            <div v-if="r.combine.strategy === 'force'" class="flex flex-col gap-1 sm:col-span-2">
              <FormField label="Fixed name" :name="`options.t_routes.${i}.combine.override`" required>
                <input v-model="r.combine.override" class="input w-full" placeholder="{remark}">
              </FormField>
              <PlaceholderHelp class="-mt-1" :names="routeNamePlaceholders" title="Name placeholders" :insert="tok => r.combine!.override = appendPlaceholder(r.combine!.override, tok)" />
            </div>
          </div>
        </template>
      </Advanced>
    </article>
  </section>
</template>

<script setup lang="ts">
import type { Inbound, PanelNode, TurnableRoute } from '~/types/api'

type Kind = NonNullable<TurnableRoute['kind']>
type Strategy = NonNullable<TurnableRoute['combine']>['strategy'] | ''

// `nodeId` is the node this inbound runs on, used to sort this node's inbounds first and filter candidates
const props = defineProps<{ nodeId?: number }>()
const model = defineModel<TurnableRoute[]>({ required: true })
const ctx = inject(formKey, null)

const { data: nodes } = useAsyncData('nodes', () => useApi<PanelNode[]>('/nodes'))
const { data: inbounds } = useAsyncData('inbounds', () => useApi<Inbound[]>('/inbounds'))

const nodeByDaemon = computed(() => {
  const m = new Map<number, PanelNode>()
  for (const n of nodes.value ?? []) {
    for (const d of n.daemons) m.set(d.id, n)
  }
  return m
})

function isLoopback(listen: string): boolean {
  return listen === '127.0.0.1' || listen === '::1' || listen.startsWith('127.')
}

function formatHostPort(host: string, port: number): string {
  return `${host.includes(':') && !host.startsWith('[') ? `[${host}]` : host}:${port}`
}

function effectivePort(target: Inbound): number {
  const h = target.hosts.find(x => x.enabled && !x.bridge_inbound_id)
  return h?.port || (isLoopback(target.listen) && h?.security === 'tls' ? 443 : target.port)
}

function targetOf(target: Inbound): string {
  const port = effectivePort(target)
  const targetNode = nodeByDaemon.value.get(target.daemon_id)
  const h = target.hosts.find(x => x.enabled && !x.bridge_inbound_id)
  const host = h?.address || targetNode?.address || ''
  return host ? formatHostPort(host, port) : ''
}

function inboundTarget(r: TurnableRoute): string {
  if (kindOf(r) !== 'inbound' || !r.inbound_id) return ''
  const target = (inbounds.value ?? []).find(i => i.id === r.inbound_id)
  return target ? targetOf(target) : ''
}

function displayTarget(r: TurnableRoute): string {
  if (kindOf(r) === 'inbound') {
    return r.target_override ? r.target : (inboundTarget(r) || r.target)
  }
  return r.target
}

function targetInputValue(r: TurnableRoute): string {
  if (kindOf(r) === 'inbound') return r.target_override ? r.target : ''
  return r.target
}

function targetPlaceholder(r: TurnableRoute): string {
  if (kindOf(r) === 'inbound') return inboundTarget(r) || '127.0.0.1:51820'
  return '127.0.0.1:51820'
}

function setTarget(r: TurnableRoute, value: string) {
  r.target = value
  if (kindOf(r) === 'inbound') r.target_override = value.trim() !== ''
}

// inbounds a tunnel can lead to: not relays, not other tunnels; same-node excludes edge, remote excludes unreachable loopback
const candidates = computed(() => (inbounds.value ?? []).filter((i) => {
  if (['forward', 'turnable', 'shadowtls'].includes(i.protocol)) return false
  const n = nodeByDaemon.value.get(i.daemon_id)
  if (!n) return false
  if (n.id === props.nodeId) return !i.edge_daemon_id
  if (isLoopback(i.listen) && !i.hosts.some(h => h.enabled && !h.bridge_inbound_id && h.address)) return false
  return true
}))

// grouped by node with the current node first
const candidateGroups = computed(() => {
  const byNode = new Map<number, { node: PanelNode, inbounds: Inbound[] }>()
  for (const c of candidates.value) {
    const n = nodeByDaemon.value.get(c.daemon_id)!
    const g = byNode.get(n.id) ?? { node: n, inbounds: [] }
    g.inbounds.push(c)
    byNode.set(n.id, g)
  }
  return [...byNode.values()].sort((a, b) => {
    if (a.node.id === props.nodeId) return -1
    if (b.node.id === props.nodeId) return 1
    return a.node.sort - b.node.sort || a.node.id - b.node.id
  })
})

const kindOf = (r: TurnableRoute): Kind => r.kind || 'external'

function nextPort(): number {
  const used = new Set(model.value.map(r => r.local_port))
  let p = 10800
  while (used.has(p)) p++
  return p
}

function setKind(r: TurnableRoute, kind: Kind) {
  const prev = kindOf(r)
  const fallback = displayTarget(r)
  r.kind = kind
  if (kind === 'inbound' && prev !== 'inbound') {
    r.target = ''
    r.target_override = false
  }
  else if (kind !== 'inbound' && prev === 'inbound') {
    if (!r.target_override && fallback) r.target = fallback
    r.target_override = false
  }
  if (kind !== 'external' && !r.local_port) r.local_port = nextPort()
  if (kind === 'custom' && !r.url) r.url = ''
}

function setStrategy(r: TurnableRoute, strategy: Strategy) {
  r.combine = strategy ? { ...r.combine, strategy } : null
}

function pickInbound(r: TurnableRoute, id: number) {
  const target = candidates.value.find(c => c.id === id)
  r.inbound_id = id
  if (target) {
    // the network follows what the inbound speaks
    const udp = ['hysteria2', 'tuic', 'wireguard'].includes(target.protocol) || target.transport?.type === 'kcp'
    r.socket = udp ? 'udp' : 'tcp'
    if (!r.target_override) r.target = ''
  }
}
const rootError = computed(() => ctx?.error('options.t_routes') ?? '')

function add() {
  const taken = new Set(model.value.map(r => r.id))
  let n = model.value.length + 1
  while (taken.has(`route-${n}`)) n++
  model.value = [...model.value, { id: `route-${n}`, name: '', target: '', socket: 'udp', kind: 'external' }]
}

function remove(i: number) {
  if (model.value.length > 1) model.value = model.value.filter((_, idx) => idx !== i)
}
</script>
