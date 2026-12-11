import type { SubOverrides } from '~/types/api'

// the panel takes every app option and header as a string
function strings(map: Record<string, unknown> | null): Record<string, string> {
  return Object.fromEntries(Object.entries(map ?? {})
    .filter(([, v]) => v !== '' && v != null)
    .map(([k, v]) => [k, typeof v === 'object' ? JSON.stringify(v) : String(v)]))
}

export function overridesBody(o: SubOverrides): SubOverrides {
  return {
    title: o.title, announce: o.announce, support_url: o.support_url, web_page_url: o.web_page_url,
    headers: strings(o.headers), params: strings(o.params),
  }
}
