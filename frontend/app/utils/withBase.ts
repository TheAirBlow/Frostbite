/** A root path moved under the base URL's path, for links and requests the router does not handle. */
export function withBase(path: string) {
  return useRuntimeConfig().app.baseURL + path.slice(1)
}
