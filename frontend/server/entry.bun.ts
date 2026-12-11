// @ts-expect-error virtual module that only exists in the nitro build
import '#nitro-internal-pollyfills'
import { useNitroApp } from 'nitropack/runtime'
import wsAdapter from '#crossws-bun'
import { backendBase, proxyInfo } from './utils/backend'

/** Nitro's bun entry, plus the Bun server and request in the event context so the peer address is known. */
const nitroApp = useNitroApp()
// h3 types crossws through its .d.ts and the adapter through .d.mts, the same hooks either way
const ws = wsAdapter(nitroApp.h3App.websocket as Parameters<typeof wsAdapter>[0])

let basePath = { value: '', until: 0 }

/** Drops the base URL's path from a request that arrives with it still on. */
async function stripBasePath(req: Request) {
  if (Date.now() > basePath.until) basePath = { value: (await proxyInfo(backendBase())).basePath, until: Date.now() + 5000 }
  const url = new URL(req.url)
  const { value } = basePath
  if (!value || (url.pathname !== value && !url.pathname.startsWith(`${value}/`))) return url
  url.pathname = url.pathname.slice(value.length) || '/'
  // shadows the getter, as only the original request object can be upgraded to a websocket
  Object.defineProperty(req, 'url', { value: url.href })
  return url
}

const server = Bun.serve({
  port: process.env.NITRO_PORT || process.env.PORT || 3000,
  hostname: process.env.NITRO_HOST || process.env.HOST,
  idleTimeout: Number.parseInt(process.env.NITRO_BUN_IDLE_TIMEOUT ?? '') || undefined,
  websocket: ws.websocket,
  async fetch(req, server) {
    const url = await stripBasePath(req)
    if (req.headers.get('upgrade') === 'websocket') return ws.handleUpgrade(req, server)

    // localFetch buffers whole responses, so the event stream goes to the panel directly
    if (url.pathname === '/api/events') {
      server.timeout(req, 0)
      const headers = { cookie: req.headers.get('cookie') ?? '', authorization: req.headers.get('authorization') ?? '' }
      return fetch(`${backendBase()}${url.pathname}${url.search}`, { headers, signal: req.signal })
    }
    return nitroApp.localFetch(url.pathname + url.search, {
      host: url.hostname,
      protocol: url.protocol,
      headers: req.headers,
      method: req.method,
      redirect: req.redirect,
      body: req.body ? await req.arrayBuffer() : undefined,
      context: { _platform: { bun: { server, request: req } } },
    })
  },
})

console.log(`Listening on ${server.url}...`)
