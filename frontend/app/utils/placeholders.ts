// Template placeholders for remarks, Turnable destination names and links. Mirrors internal/spec/placeholders.go.

export const placeholderHints: Record<string, string> = {
  node: 'Node name',
  country: 'Two letter country code of the node, like SE',
  flag: 'Flag of the node\'s country, like 🇸🇪',
  country_name: 'Country name in English. {country_name:ru} gives it in another language',
  inbound: 'Inbound tag',
  protocol: 'Protocol, like vless',
  transport: 'Transport, like ws',
  security: 'tls, reality or none',
  user: 'Username',
  host: 'Address the app connects to',
  port: 'Port the app connects to',
  remark: 'Remark of the tunnel\'s host',
  route: 'Destination id',
  '@inbound': 'Tag of the inbound the destination leads to',
  '@remark': 'Remark of the inbound the destination leads to, or {remark} for other destinations',
  '@protocol': 'Protocol of that inbound',
  '@transport': 'Transport of that inbound',
  '@security': 'Security of that inbound',
  '@node': 'Node that inbound runs on',
  '@country': 'Two letter country code of that node, like SE',
  '@flag': 'Flag of that node\'s country',
  '@country_name': 'Country name of that node in English. {@country_name:ru} gives it in another language',
  '@host': 'Address that inbound is reached at',
  '@port': 'Port of that inbound',
  uuid: 'The user\'s UUID',
  password: 'The user\'s password',
  name: 'Destination name, with its placeholders filled in',
  status: 'Account status, like active',
  expire_date: 'Expiry date, or ∞',
  days_left: 'Days until expiry, or ∞',
  traffic_used: 'Traffic used',
  traffic_limit: 'Traffic limit, or ∞',
  traffic_left: 'Traffic left, or ∞',
  traffic_period: 'How often traffic resets, like month',
  reset_days: 'Length of the current period in days',
  reset_date: 'Date of the next reset',
  reset_in: 'Days until the next reset',
}

export const remarkPlaceholders = ['node', 'country', 'flag', 'country_name', 'inbound', 'protocol', 'transport', 'security', 'user', 'host', 'port']
export const platformNamePlaceholders = [...remarkPlaceholders, 'remark']
// names with @ come from the inbound a Turnable destination leads to
export const routeInboundPlaceholders = ['@inbound', '@remark', '@protocol', '@transport', '@security', '@node', '@country', '@flag', '@country_name', '@host', '@port']
// inbound_remark is deprecated, {@remark} replaces it
export const routeNamePlaceholders = [...remarkPlaceholders, 'remark', ...routeInboundPlaceholders, 'route', 'inbound_remark']
export const routeUrlPlaceholders = [...routeNamePlaceholders, 'uuid', 'password', 'name']

// how the reference groups placeholders, in the order it shows them
export const placeholderGroups: { label: string, names: string[] }[] = [
  { label: 'Node', names: ['node', 'country', 'flag', 'country_name'] },
  { label: 'Inbound', names: ['inbound', 'protocol', 'transport', 'security'] },
  { label: 'Connection', names: ['user', 'host', 'port'] },
  { label: 'Destination', names: ['remark', 'route', 'name'] },
  { label: 'Destination inbound', names: routeInboundPlaceholders },
  { label: 'Credentials', names: ['uuid', 'password'] },
]

// the same for subscription texts
export const subPlaceholderGroups = [
  { label: 'Account', names: ['user', 'status', 'expire_date', 'days_left'] },
  { label: 'Traffic', names: ['traffic_used', 'traffic_limit', 'traffic_left', 'traffic_period', 'reset_days', 'reset_date', 'reset_in'] },
]

// a template with a placeholder added at the end, a space apart from what is already there
export function appendPlaceholder(tpl: string | undefined, token: string): string {
  if (!tpl) return token
  return /\s$/.test(tpl) ? tpl + token : `${tpl} ${token}`
}

const placeholder = /\{(@?)(\w*)(?::([\w-]*))?\}/g

function isLanguage(tag: string): boolean {
  try {
    return Intl.getCanonicalLocales(tag).length === 1
  }
  catch {
    return false
  }
}

// the first placeholder in a template that is unknown or has a wrong argument
export function checkPlaceholders(tpl: string | undefined, allowed: string[]): Check {
  for (const [, at = '', key = '', arg = ''] of (tpl ?? '').matchAll(placeholder)) {
    if (!allowed.includes(key)) return `Unknown placeholder {${at}${key}}`
    if (key === 'country_name') {
      if (arg && !isLanguage(arg)) return `{${at}${key}:${arg}} needs a language code, like {@country_name:ru}`
    }
    else if (key === 'flag') {
      if (arg) return `{${at}${key}} takes no argument`
    }
    else if (arg && arg !== 'upper' && arg !== 'lower') {
      return `{${at}${key}:${arg}}: use upper or lower after the colon`
    }
  }
  return undefined
}
