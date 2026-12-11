// Scope-checked fetch used by the Broker for `net` capabilities (S2).
//
// The plugin supplies a URL that already passed decide(); this module never
// follows redirects automatically. Every hop is re-checked against the scope
// that actually granted access, and redirects into loopback/private networks
// are refused unless the granted scope explicitly names that host.
import { scopeMatches } from './capabilities.mjs'

export const MAX_REDIRECTS = 5

const REDIRECT_STATUS = new Set([301, 302, 303, 307, 308])

function deny (message) {
  const error = new Error(message)
  error.code = 'EACCES_PERMISSION'
  return error
}

/** Best-effort private/loopback/link-local host check (IPv4 + IPv6 heuristic). */
export function isPrivateHostname (hostname) {
  const host = String(hostname ?? '').toLowerCase().replace(/^\[|\]$/g, '')
  if (host === '') return true
  if (host === 'localhost' || host.endsWith('.localhost')) return true
  if (host === '::' || host === '::1') return true
  if (host.startsWith('fe80:') || host.startsWith('fc') || host.startsWith('fd')) return true
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host)
  if (!m) return false
  const a = Number(m[1])
  const b = Number(m[2])
  if (a === 0 || a === 10 || a === 127) return true
  if (a === 172 && b >= 16 && b <= 31) return true
  if (a === 192 && b === 168) return true
  if (a === 169 && b === 254) return true
  if (a === 100 && b >= 64 && b <= 127) return true
  return false
}

function grantedHostname (scope) {
  if (scope === '*' || !scope) return null
  try { return new URL(String(scope)).hostname.toLowerCase().replace(/^\[|\]$/g, '') } catch { return null }
}

function scopeHostsHost (scope, hostname) {
  const granted = grantedHostname(scope)
  const host = String(hostname ?? '').toLowerCase().replace(/^\[|\]$/g, '')
  return Boolean(granted) && granted === host
}

function redirectMethod (status, method) {
  if (status === 303) return 'GET'
  if ((status === 301 || status === 302) && method !== 'GET' && method !== 'HEAD') return 'GET'
  return method
}

function dropBodyHeaders (headers) {
  if (!headers || typeof headers !== 'object') return headers
  const next = { ...headers }
  for (const name of Object.keys(next)) {
    if (/^(content-length|content-type|transfer-encoding)$/i.test(name)) delete next[name]
  }
  return next
}

/**
 * Fetch `input` without automatic redirects, validating each hop.
 * Returns { status, headers, body, finalUrl, redirects } or throws with
 * code=EACCES_PERMISSION when a hop is out of scope / private / too long.
 */
export async function fetchWithScope (input, {
  scope = '*',
  method = 'GET',
  headers,
  body,
  maxRedirects = MAX_REDIRECTS,
  fetchImpl = globalThis.fetch,
} = {}) {
  let current
  try { current = new URL(String(input)) } catch { throw deny('invalid URL: ' + String(input)) }
  if (typeof fetchImpl !== 'function') throw deny('fetch is unavailable')
  const chain = []
  let currentMethod = String(method ?? 'GET').toUpperCase()
  let currentHeaders = headers
  let currentBody = body

  for (let hop = 0; ; hop++) {
    if (hop > maxRedirects) throw deny('too many redirects (max ' + maxRedirects + ')')
    const href = current.href
    if (!scopeMatches(scope, href, 'net')) throw deny('redirect out of scope: ' + href)
    if (hop > 0 && isPrivateHostname(current.hostname) && !scopeHostsHost(scope, current.hostname)) {
      throw deny('refusing redirect to private network: ' + current.hostname)
    }
    const response = await fetchImpl(href, {
      method: currentMethod,
      headers: currentHeaders,
      body: currentBody,
      redirect: 'manual',
    })
    chain.push(href)
    const location = REDIRECT_STATUS.has(response.status) ? response.headers.get('location') : null
    if (!location) {
      return {
        status: response.status,
        headers: Object.fromEntries(response.headers),
        body: await response.text(),
        finalUrl: href,
        redirects: chain.slice(1),
      }
    }
    try { await response.body?.cancel?.() } catch {}
    let next
    try { next = new URL(location, current) } catch { throw deny('invalid redirect location: ' + location) }
    if (next.protocol !== 'http:' && next.protocol !== 'https:') {
      throw deny('redirect protocol denied: ' + next.protocol)
    }
    const nextMethod = redirectMethod(response.status, currentMethod)
    if (nextMethod !== currentMethod) {
      currentMethod = nextMethod
      currentBody = undefined
      currentHeaders = dropBodyHeaders(currentHeaders)
    }
    current = next
  }
}