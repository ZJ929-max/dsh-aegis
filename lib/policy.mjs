import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import crypto from 'node:crypto'
import { CAPS, scopeMatches } from './capabilities.mjs'

export function dshHome () {
  return process.env.DSH_HOME && process.env.DSH_HOME.trim() !== ''
    ? process.env.DSH_HOME
    : path.join(os.homedir(), '.dsh')
}

export function aegisRoot () { return path.join(dshHome(), 'aegis') }
export function policyPath () { return path.join(aegisRoot(), 'policy.json') }
export function auditPath () { return path.join(aegisRoot(), 'audit.jsonl') }
export function auditAnchorPath () { return path.join(aegisRoot(), 'audit.anchor.json') }
export function keyPath () { return path.join(aegisRoot(), 'key') }
export function backupsDir () { return path.join(aegisRoot(), 'backups') }

export function sha (value) {
  return crypto.createHash('sha256').update(value).digest('hex')
}

function hmac (key, value) {
  return crypto.createHmac('sha256', key).update(value).digest('hex')
}

function equalHex (a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false
  try { return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b)) } catch { return false }
}

function readKey () {
  try {
    const hex = fs.readFileSync(keyPath(), 'utf8').trim()
    if (/^[0-9a-f]{64}$/i.test(hex)) return Buffer.from(hex, 'hex')
  } catch {}
  return null
}

function ensureKey () {
  const existing = readKey()
  if (existing) return existing
  const key = crypto.randomBytes(32)
  fs.mkdirSync(path.dirname(keyPath()), { recursive: true })
  fs.writeFileSync(keyPath(), key.toString('hex') + '\n', { encoding: 'utf8', mode: 0o600 })
  try { fs.chmodSync(keyPath(), 0o600) } catch {}
  return key
}

function decisionPayload (decision) {
  return JSON.stringify({
    id: String(decision?.id ?? ''),
    allow: decision?.allow === true,
    lifetime: String(decision?.lifetime ?? ''),
    decidedAt: String(decision?.decidedAt ?? ''),
    expiresAt: decision?.expiresAt == null ? null : String(decision.expiresAt),
  })
}

/** Sign one approval decision with the policy HMAC key. */
export function signDecision (decision) {
  return hmac(ensureKey(), decisionPayload(decision))
}

/** True only for a decision carrying a valid signature from the policy key. */
export function verifyDecisionSignature (decision) {
  if (!decision || typeof decision !== 'object' || typeof decision.sig !== 'string') return false
  const key = readKey()
  if (!key) return false
  return equalHex(hmac(key, decisionPayload(decision)), decision.sig)
}

function emptyPolicy () {
  return { version: 1, plugins: {}, chain: { prev: null, hash: null } }
}

function policyPayload (policy) {
  return JSON.stringify({ version: policy.version, plugins: policy.plugins })
}

/**
 * Read the policy. A missing file is an empty policy; a present-but-invalid
 * file throws instead of silently becoming an empty (fail-open) policy.
 */
export function loadPolicy (file = policyPath()) {
  let text
  try { text = fs.readFileSync(file, 'utf8') } catch (error) {
    if (error.code === 'ENOENT') return emptyPolicy()
    throw error
  }
  let parsed
  try { parsed = JSON.parse(text) } catch (error) {
    const failure = new Error('policy.json is not valid JSON: ' + error.message)
    failure.code = 'AEGIS_POLICY_CORRUPT'
    throw failure
  }
  if (!parsed || typeof parsed.plugins !== 'object' || parsed.plugins === null || Array.isArray(parsed.plugins)) {
    const failure = new Error('policy.json is invalid: plugins must be an object')
    failure.code = 'AEGIS_POLICY_CORRUPT'
    throw failure
  }
  return parsed
}

export function savePolicy (policy, file = policyPath()) {
  const key = ensureKey()
  const prev = policy.chain?.hash ?? null
  const payload = policyPayload(policy)
  policy.chain = {
    prev,
    hash: sha(payload + (prev ?? '')),
    hmac: hmac(key, payload + (prev ?? '')),
    version: 2,
  }
  fs.mkdirSync(path.dirname(file), { recursive: true })
  const tmp = file + '.tmp'
  fs.writeFileSync(tmp, JSON.stringify(policy, null, 2) + '\n', 'utf8')
  fs.renameSync(tmp, file)
  return policy
}

/** Append one audit record and update the truncation anchor. */
export function audit (event, file = auditPath()) {
  fs.mkdirSync(path.dirname(file), { recursive: true })
  let prev = null
  let count = 0
  try {
    const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/).filter(Boolean)
    count = lines.length
    if (lines.length) prev = JSON.parse(lines[lines.length - 1]).hash
  } catch {}
  const { hash: contentHash, ...eventRest } = event && typeof event === 'object' ? event : {}
  const rec = { at: new Date().toISOString(), prev, ...eventRest }
  if (contentHash !== undefined) rec.contentHash = contentHash
  rec.hash = sha(JSON.stringify(rec))
  fs.appendFileSync(file, JSON.stringify(rec) + '\n', 'utf8')
  try {
    const anchor = { count: count + 1, hash: rec.hash, updatedAt: rec.at }
    const fileAnchor = auditAnchorPath()
    const tmp = fileAnchor + '.tmp'
    fs.writeFileSync(tmp, JSON.stringify(anchor, null, 2) + '\n', 'utf8')
    fs.renameSync(tmp, fileAnchor)
  } catch {}
  return rec
}

export function verifyAudit (file = auditPath()) {
  if (!fs.existsSync(file)) return { ok: true, empty: true, count: 0 }
  let lines
  try { lines = fs.readFileSync(file, 'utf8').split(/\r?\n/).filter(Boolean) }
  catch (error) { return { ok: false, count: 0, reason: error.message } }
  let prev = null
  let count = 0
  let brokenAt = null
  let reason = null
  for (let i = 0; i < lines.length; i++) {
    let rec
    try { rec = JSON.parse(lines[i]) } catch { brokenAt = i + 1; reason = 'invalid JSON'; break }
    const { hash, ...rest } = rec
    const expected = sha(JSON.stringify(rest))
    if (rec.prev !== prev) { brokenAt = i + 1; reason = 'prev mismatch'; break }
    if (hash !== expected) { brokenAt = i + 1; reason = 'hash mismatch'; break }
    prev = hash
    count++
  }
  let anchor = null
  try { anchor = JSON.parse(fs.readFileSync(auditAnchorPath(), 'utf8')) } catch {}
  if (brokenAt === null && anchor && (anchor.count !== count || anchor.hash !== prev)) {
    brokenAt = count + 1
    reason = 'tail truncated or anchor mismatch'
  }
  return { ok: brokenAt === null, count, brokenAt, reason, anchor: Boolean(anchor) }
}

export function grant (policy, name, { version, hash, caps, scopes, lifetime = 'always' }) {
  policy.plugins[name] = {
    version: String(version ?? '?'),
    hash: String(hash ?? ''),
    decision: 'allow',
    grants: (caps ?? []).map((cap) => ({
      cap,
      scope: scopes?.[cap] ?? '*',
      lifetime,
      grantedAt: new Date().toISOString(),
      grantedBy: 'user',
      lastUsedAt: null,
      useCount: 0,
    })),
    updatedAt: new Date().toISOString(),
  }
  return policy.plugins[name]
}

export function revoke (policy, name) {
  policy.plugins[name] = {
    ...(policy.plugins[name] ?? {}),
    decision: 'deny',
    grants: [],
    updatedAt: new Date().toISOString(),
  }
  return policy.plugins[name]
}

function knownCap (cap) {
  return CAPS.includes(String(cap ?? ''))
}

export function decide (rec, cap, scope) {
  if (!knownCap(cap)) return 'deny'
  if (!rec) return 'prompt'
  if (rec.decision === 'deny') return 'deny'
  if (rec.decision !== 'allow') return 'prompt'
  const hit = (rec.grants ?? []).find((g) => g.cap === cap && scopeMatches(g.scope, scope, cap))
  return hit ? 'allow' : 'prompt'
}

export function markUsed (policy, name, cap, scope) {
  if (!knownCap(cap)) return false
  const rec = policy.plugins[name]
  if (!rec || rec.decision !== 'allow') return false
  const hit = (rec.grants ?? []).find((g) => g.cap === cap && scopeMatches(g.scope, scope, cap))
  if (!hit) return false
  hit.lastUsedAt = new Date().toISOString()
  hit.useCount = (hit.useCount ?? 0) + 1
  return true
}

export function prune (policy, { days = 30, now = Date.now() } = {}) {
  const cutoff = now - Math.max(0, days) * 86400000
  const removed = []
  for (const [name, rec] of Object.entries(policy.plugins)) {
    if (!Array.isArray(rec.grants)) continue
    const keep = []
    for (const g of rec.grants) {
      const stamp = g.lastUsedAt ?? g.grantedAt
      const at = Date.parse(stamp ?? '')
      if (!Number.isFinite(at) || at >= cutoff) keep.push(g)
      else removed.push({ plugin: name, cap: g.cap, scope: g.scope, lastUsedAt: g.lastUsedAt, grantedAt: g.grantedAt })
    }
    rec.grants = keep
  }
  return removed
}

export function summary (policy = loadPolicy()) {
  const plugins = Object.values(policy.plugins)
  return {
    plugins: plugins.length,
    allow: plugins.filter((p) => p.decision === 'allow').length,
    deny: plugins.filter((p) => p.decision === 'deny').length,
    grants: plugins.reduce((n, p) => n + (p.grants?.length ?? 0), 0),
    used: plugins.reduce((n, p) => n + (p.grants ?? []).filter((g) => g.lastUsedAt).length, 0),
  }
}

export function verifyChain (file = policyPath()) {
  if (!fs.existsSync(file)) return { ok: true, empty: true, expected: null, actual: null }
  let policy
  try { policy = loadPolicy(file) } catch (error) { return { ok: false, error: error.message } }
  const payload = policyPayload(policy)
  const prev = policy.chain?.prev ?? ''
  const legacyExpected = sha(payload + prev)
  const key = readKey()
  if (policy.chain?.hmac) {
    if (!key) return { ok: false, reason: 'policy key missing', legacy: false, actual: policy.chain.hmac }
    const expected = hmac(key, payload + prev)
    return {
      ok: equalHex(expected, policy.chain.hmac) && policy.chain.hash === legacyExpected,
      expected,
      actual: policy.chain.hmac,
      legacy: false,
    }
  }
  return {
    ok: policy.chain?.hash === legacyExpected,
    expected: legacyExpected,
    actual: policy.chain?.hash ?? null,
    legacy: true,
    warning: 'legacy chain has no HMAC; the next save upgrades it',
  }
}
