<template>
  <Skeleton v-if="!form" :rows="3" :height="120" />
  <form v-else class="flex flex-col gap-5" novalidate @submit.prevent="save()">
    <Section :title="$t('Base URL')" hint="The address of the panel and its pages, path included. Trusted proxies can override it per request.">
      <FormField label="Address" name="base_url" hint="Leave empty to follow the address each request came in on.">
        <input v-model.trim="form.base_url" type="url" class="input w-full font-mono" :placeholder="form.public_url">
      </FormField>
    </Section>

    <Section :title="$t('This request')" hint="How the panel read the request that loaded this page.">
      <dl class="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[auto_1fr]">
        <dt class="text-base-content/60">{{ $t('Address in use') }}</dt>
        <dd class="font-mono break-all">{{ form.public_url }}</dd>
        <dt class="text-base-content/60">{{ $t('Your address') }}</dt>
        <dd class="font-mono">
          {{ form.request.client_ip || '—' }}
          <span v-if="form.request.ip_header" class="badge badge-ghost badge-sm ms-1">{{ form.request.ip_header }}</span>
        </dd>
        <dt class="text-base-content/60">{{ $t('Connected from') }}</dt>
        <dd class="flex flex-wrap items-center gap-2 font-mono">
          {{ form.request.peer || '—' }}
          <span class="badge badge-sm badge-soft" :class="form.request.peer_trusted ? 'badge-success' : 'badge-warning'">{{ form.request.peer_trusted ? $t('trusted') : $t('not trusted') }}</span>
          <button v-if="!form.request.peer_trusted && form.request.peer && !form.trusted_proxies.includes(form.request.peer)" type="button" class="btn btn-xs" @click="form.trusted_proxies = [...form.trusted_proxies, form.request.peer]">{{ $t('Trust it') }}</button>
        </dd>
      </dl>
    </Section>

    <Section :title="$t('Subscription address')" hint="Only if links should differ from the base URL.">
      <FormField label="Address" name="sub_url" >
        <input v-model.trim="form.sub_url" type="url" class="input w-full font-mono" :placeholder="form.base_url || form.public_url">
      </FormField>
      <p class="text-base-content/60 mt-2 text-xs">{{ $t('Links will look like this:') }} <span class="text-base-content font-mono break-all">{{ base }}/u/&lt;token&gt;</span></p>
      <Advanced v-if="snippet" title="nginx setup">
        <div class="relative">
          <pre class="bg-base-100 border-line overflow-x-auto rounded-lg border p-3 pe-10 text-xs" dir="ltr">{{ snippet }}</pre>
          <CopyButton class="absolute end-1 top-1" :value="snippet" />
        </div>
        <p class="text-base-content/60 mt-2 text-xs">{{ $t('If that proxy runs on another machine, add its address to the trusted proxies.') }}</p>
      </Advanced>
    </Section>

    <Section :title="$t('Trusted proxies')" hint="Headers are only believed when they come from these addresses.">
      <template #actions>
        <button type="button" class="btn btn-ghost btn-xs" @click="restore()"><Icon name="fa6-solid:rotate-left" size="11" /> {{ $t('Defaults') }}</button>
      </template>
      <div class="flex flex-col gap-3">
        <FormField label="Addresses and ranges" name="trusted_proxies">
          <ChipInput v-model="form.trusted_proxies" placeholder="203.0.113.7, 10.0.0.0/8" :check="checkRange" />
        </FormField>

        <ToggleRow v-model="form.trust_ip" label="Take the visitor address from a header" hint="Used for sessions and the audit log." />
        <FormField v-if="form.trust_ip" label="Address headers" name="ip_headers" hint="Tried in this order.">
          <ChipInput v-model="form.ip_headers" placeholder="X-Real-IP" :check="checkHeader" />
        </FormField>

        <ToggleRow v-model="form.trust_prefix" label="Take the path prefix from a header" hint="Overrides the path of the base URL." />
        <FormField v-if="form.trust_prefix" label="Prefix headers" name="prefix_headers">
          <ChipInput v-model="form.prefix_headers" placeholder="X-Forwarded-Prefix" :check="checkHeader" />
        </FormField>

        <ToggleRow v-model="form.trust_host" label="Take the host and scheme from headers" hint="Overrides the host and scheme of the base URL." />
        <div v-if="form.trust_host" class="grid gap-3 sm:grid-cols-2">
          <FormField label="Host headers" name="host_headers"><ChipInput v-model="form.host_headers" placeholder="X-Forwarded-Host" :check="checkHeader" /></FormField>
          <FormField label="Scheme headers" name="proto_headers"><ChipInput v-model="form.proto_headers" placeholder="X-Forwarded-Proto" :check="checkHeader" /></FormField>
        </div>
      </div>
    </Section>

    <FormBanner />
    <button class="btn btn-primary btn-sm self-end" :disabled="saving">{{ $t('Save') }}</button>
  </form>
</template>

<script setup lang="ts">
import type { NetworkSettings, NetworkView } from '~/types/api'

const form = ref<NetworkView | null>(null)
onMounted(async () => {
  form.value = await useApi<NetworkView>('/settings/network')
})

const base = computed(() => (form.value?.sub_url || form.value?.base_url || form.value?.public_url || '').replace(/\/+$/, '').replace(/\/u$/, ''))

// only an address that differs from the panel's needs a proxy of its own
const snippet = computed(() => {
  if (!form.value?.sub_url) return ''
  try {
    const sub = new URL(base.value)
    const panel = new URL(form.value.base_url || form.value.public_url)
    const prefix = sub.pathname.replace(/\/+$/, '')
    if (sub.host === panel.host && !prefix) return ''
    const { prefix_headers: [header], host_headers: [host], proto_headers: [proto] } = form.value
    return [
      `location ~ ^${prefix.replaceAll('.', '\\.')}/(u/|_nuxt/|api/portal/|api/_nuxt_icon/|favicon\\.svg$) {`,
      ...(prefix ? [`    rewrite ^${prefix.replaceAll('.', '\\.')}(/.*)$ $1 break;`] : []),
      `    proxy_pass ${panel.origin};`,
      `    proxy_set_header Host ${panel.host};`,
      ...(host ? [`    proxy_set_header ${host} ${sub.host};`] : []),
      ...(proto ? [`    proxy_set_header ${proto} ${sub.protocol.slice(0, -1)};`] : []),
      '    proxy_set_header X-Real-IP $remote_addr;',
      '    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;',
      ...(prefix && header ? [`    proxy_set_header ${header} ${prefix};`] : []),
      '    proxy_ssl_server_name on;',
      '}',
    ].join('\n')
  }
  catch {
    return ''
  }
})

const checkRange = (v: string) => (/^(\d{1,3}(\.\d{1,3}){3}|[0-9a-f]*:[0-9a-f:.]*)(\/\d{1,3})?$/i.test(v) ? undefined : 'Not an address or a range.')
const checkHeader = (v: string) => (/^[A-Za-z0-9-]+$/.test(v) ? undefined : 'Not a header name.')

function restore() {
  const { base_url, sub_url, ...proxy } = form.value!.defaults
  Object.assign(form.value!, structuredClone(toRaw(proxy)))
}

const network = useForm(form)

const { loading: saving, run: save } = useAsyncAction(async () => {
  const { defaults, request, public_url, ...body } = form.value!
  form.value = await useApi<NetworkView>('/settings/network', { method: 'PUT', body: body satisfies NetworkSettings })
}, 'Saved.', network)
</script>
