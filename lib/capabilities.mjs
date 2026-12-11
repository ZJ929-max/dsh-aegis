// Aegis capability vocabulary and scope matching.
// One vocabulary shared by CLI, Broker, Cell and external wrappers.
import fs from 'node:fs'
import path from 'node:path'

export const CAPS = [
  'fs.read', 'fs.write', 'net', 'exec', 'env', 'native', 'dynamic',
  'tools', 'services', 'sessions', 'schedule', 'desktop', 'clipboard',
]

export const HIGH_RISK = new Set(['exec', 'native', 'secrets', 'desktop', 'schedule'])

const FS_CAPS = new Set(['fs.read', 'fs.write'])
const NET_CAPS = new Set(['net'])
const WIN = process.platform === 'win32'

export function normPath (p) {
  return String(p ?? '').replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase()
}

function comparePath (p) {
  return WIN ? p.toLowerCase() : p
}

/**
 * Resolve one path to a stable absolute form.
 * Existing paths are realpathed (case/native form); for paths that do not
 * exist yet, the nearest existing ancestor is realpathed and the remaining
 * segments are appended, so '..' is already collapsed by path.resolve and
 * symlinked ancestors cannot be used to escape a granted root.
 */
export function canonicalPath (value) {
  let resolved = path.resolve(String(value ?? ''))
  let probe = resolved
  const tail = []
  for (;;) {
    try {
      const real = fs.realpathSync.native(probe)
      return tail.length ? path.join(real, ...tail.slice().reverse()) : real
    } catch {
      const parent = path.dirname(probe)
      if (parent === probe) return resolved
      tail.push(path.basename(probe))
      probe = parent
    }
  }
}

function fsMatches (granted, requested) {
  const g = canonicalPath(granted)
  const r = canonicalPath(requested)
  let grantedIsFile = false
  try { grantedIsFile = fs.statSync(g).isFile() } catch {}
  const gc = comparePath(g)
  const rc = comparePath(r)
  if (grantedIsFile) return gc === rc
  if (gc === rc) return true
  // path.relative() is the containment test: empty = equal, '..' prefixed =
  // outside, absolute (different drive) = outside.
  const rel = path.relative(gc, rc)
  if (rel === '') return true
  if (path.isAbsolute(rel)) return false
  if (rel === '..' || rel.startsWith('..' + path.sep)) return false
  return true
}

function parseNet (value) {
  if (typeof value !== 'string' || value.trim() === '') return null
  let url
  try { url = new URL(value) } catch { return null }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
  return url
}

function effectivePort (url) {
  if (url.port) return url.port
  return url.protocol === 'https:' ? '443' : '80'
}

function urlPath (url) {
  let p = url.pathname || '/'
  if (!p.startsWith('/')) p = '/' + p
  if (p.length > 1) p = p.replace(/\/+$/, '')
  return p || '/'
}

function netMatches (granted, requested) {
  const g = parseNet(granted)
  const r = parseNet(requested)
  if (!g || !r) return false
  if (g.protocol !== r.protocol) return false
  if (g.hostname.toLowerCase() !== r.hostname.toLowerCase()) return false
  if (effectivePort(g) !== effectivePort(r)) return false
  const gp = urlPath(g)
  const rp = urlPath(r)
  if (gp === '/') return true
  return rp === gp || rp.startsWith(gp + '/')
}

/**
 * Does a granted scope cover a requested scope for one capability?
 * - fs.read / fs.write: canonical path containment (no '..', no symlink
 *   escape); a granted file matches exactly.
 * - net: URL origin + segment-boundary path prefix ('*' still allows all).
 * - every other capability: exact string match.
 */
export function scopeMatches (granted, requested, cap) {
  if (!granted || granted === '*') return true
  const kind = String(cap ?? '')
  if (kind && !CAPS.includes(kind)) return false
  if (FS_CAPS.has(kind)) return fsMatches(granted, requested)
  if (NET_CAPS.has(kind)) return netMatches(granted, requested)
  return String(granted) === String(requested ?? '')
}

export function normalizeRequest (req) {
  const cap = String(req?.cap ?? '')
  if (!CAPS.includes(cap)) return null
  return {
    cap,
    scope: req?.scope == null ? '*' : String(req.scope),
    reason: typeof req?.reason === 'string' ? req.reason.slice(0, 300) : '',
  }
}
