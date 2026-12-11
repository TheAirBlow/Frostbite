import type { H3Event } from 'h3'
import { getProxyRequestHeaders } from 'h3'

/** Serves every page under the path of the base URL, or the prefix a trusted proxy forwarded. */
export default defineNitroPlugin((nitro) => {
  nitro.hooks.hook('render:response', async (response, { event }) => {
    if (typeof response.body !== 'string') return
    const { prefix } = await askPanel(event)
    if (!prefix) return
    response.body = response.body
      .replace(/((?:href|src)="|"#entry":")(?=\/(?:_nuxt\/|favicon\.svg))/g, `$1${prefix}`)
      // the client router, the api and lazy chunks all start from this
      .replace('app:{baseURL:"/"', `app:{baseURL:"${prefix}/"`)
  })
})

function askPanel(event: H3Event) {
  return proxyInfo(backendBase(event), { ...getProxyRequestHeaders(event), ...originHeaders(event) })
}
