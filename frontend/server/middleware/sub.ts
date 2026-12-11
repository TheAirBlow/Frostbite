/** `/u/<token>` is the page in a browser and the subscription for everything else, the panel serves the latter. */
export default defineEventHandler((event) => {
  const [path = '', query = ''] = event.path.split('?')
  const match = /^\/u\/[^/]+(\/[a-z]+)?\/?$/.exec(path)
  if (!match) return

  setResponseHeader(event, 'vary', 'Accept, User-Agent')
  // the same rule as wantsPage in the panel
  const browser = !match[1] && !new URLSearchParams(query).get('format')
    && !getRequestHeader(event, 'x-hwid')
    && (getRequestHeader(event, 'user-agent') ?? '').startsWith('Mozilla/')
    && (getRequestHeader(event, 'accept') ?? '').includes('text/html')
  if (!browser) return proxyToBackend(event)
})
