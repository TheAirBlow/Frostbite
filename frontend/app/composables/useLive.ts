export type LiveTopic = 'nodes' | 'usage' | 'data'

interface Listener { topics: LiveTopic[], run: () => void }

const listeners = new Set<Listener>()
let source: EventSource | null = null
let subscribed = ''
let missed = false
let retry: ReturnType<typeof setTimeout> | undefined

// one stream for the whole app, asking only for what the mounted components show
function connect() {
  const wanted = document.hidden ? '' : [...new Set([...listeners].flatMap(l => l.topics))].sort().join(',')
  if (wanted === subscribed) return
  clearTimeout(retry)
  source?.close()
  source = null
  subscribed = wanted
  if (!wanted) return
  source = new EventSource(withBase(`/api/events?topics=${wanted}`))
  source.onopen = () => {
    if (missed) listeners.forEach(l => l.run())
    missed = false
  }
  source.onmessage = (e) => {
    listeners.forEach(l => l.topics.includes(e.data) && l.run())
  }
  source.onerror = () => {
    missed = true
    // the browser retries dropped streams itself, but gives up on an error status
    if (source?.readyState !== EventSource.CLOSED) return
    subscribed = ''
    retry = setTimeout(connect, 5000)
  }
}

if (import.meta.client) {
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) missed = true
    connect()
  })
}

/** Calls refresh whenever the panel reports a change to one of the topics, at most once a second. */
export function useLive(topics: LiveTopic[], refresh: () => unknown) {
  if (!import.meta.client) return
  const listener: Listener = { topics, run: useThrottleFn(() => refresh(), 1000, true) }
  listeners.add(listener)
  // a stream swallowed by a proxy still leaves the page fresh enough
  useIntervalFn(() => !document.hidden && refresh(), 60000)
  queueMicrotask(connect)
  onScopeDispose(() => {
    listeners.delete(listener)
    queueMicrotask(connect)
  })
}
