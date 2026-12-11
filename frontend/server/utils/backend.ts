import type { H3Event } from 'h3'
import { getRequestHeader, proxyRequest } from 'h3'

/**
 * The panel is never published, every request reaches it through this server. These headers tell it who connected
 * here and to which host, and it decides from its network settings which forwarded headers to believe.
 */
export function originHeaders(event: H3Event) {
  const bun = event.context.bun as { server: Bun.Server<unknown>, request: Request } | undefined
  return {
    'x-frostbite-peer': bun?.server.requestIP(bun.request)?.address ?? event.node.req.socket.remoteAddress ?? '',
    'x-frostbite-host': getRequestHeader(event, 'host') ?? '',
  }
}

export function backendBase(event?: H3Event) {
  const { backendUrl } = useRuntimeConfig(event)
  return String(backendUrl).replace(/\/$/, '')
}

export function proxyToBackend(event: H3Event, path = event.path) {
  if (/(^|\/)\.\.?(\/|$)/.test(decodeURIComponent(path.split('?')[0] ?? ''))) {
    throw createError({ statusCode: 400, statusMessage: 'Bad Request' })
  }

  return proxyRequest(event, `${backendBase(event)}${path}`, { headers: originHeaders(event) })
}

/** The path pages are served under for these headers, and the path of the configured base URL. */
export async function proxyInfo(base: string, headers: Record<string, string> = {}) {
  const res = await fetch(`${base}/api/proxy`, { headers }).catch(() => null)
  const body = res?.ok ? await res.json() as { prefix?: string, base_path?: string } : {}
  return { prefix: body.prefix ?? '', basePath: body.base_path ?? '' }
}
