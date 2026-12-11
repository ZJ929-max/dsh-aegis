import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { aegisRoot, loadPolicy, savePolicy, audit, signDecision, verifyDecisionSignature } from './policy.mjs'

export function pendingDir () { return path.join(aegisRoot(), 'pending') }
export function decisionsDir () { return path.join(aegisRoot(), 'decisions') }

export function createRequest ({ plugin, cap, scope, reason = '', timeoutMs = 60000, version = null, hash = null }) {
  const id = crypto.randomUUID()
  const rec = {
    id, plugin, cap, scope,
    reason: String(reason).slice(0, 300),
    version: version ?? null,
    hash: hash ?? null,
    createdAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + timeoutMs).toISOString(),
  }
  fs.mkdirSync(pendingDir(), { recursive: true })
  fs.writeFileSync(path.join(pendingDir(), id + '.json'), JSON.stringify(rec, null, 2) + '\n', 'utf8')
  audit({ event: 'permission-request', id, plugin, cap, scope })
  return rec
}

export function listPending () {
  try {
    const now = Date.now()
    const rows = fs.readdirSync(pendingDir())
      .filter((f) => f.endsWith('.json'))
      .map((f) => ({ file: f, rec: JSON.parse(fs.readFileSync(path.join(pendingDir(), f), 'utf8')) }))
    const live = []
    for (const { file, rec } of rows) {
      if (rec.expiresAt && Date.parse(rec.expiresAt) <= now) {
        try { fs.unlinkSync(path.join(pendingDir(), file)) } catch {}
        continue
      }
      live.push(rec)
    }
    return live
  } catch { return [] }
}

export function readDecision (id) {
  try {
    const decision = JSON.parse(fs.readFileSync(path.join(decisionsDir(), id + '.json'), 'utf8'))
    // An unsigned or badly signed ticket is treated exactly like a missing one.
    return verifyDecisionSignature(decision) ? decision : null
  } catch { return null }
}

export function resolveRequest (id, { allow, lifetime = 'always' } = {}) {
  const req = listPending().find((r) => r.id === id)
  if (!req) throw new Error('no pending request ' + id)
  if (allow) {
    if (lifetime === 'always') {
      const policy = loadPolicy()
      const rec = policy.plugins[req.plugin] ?? {}
      const grants = Array.isArray(rec.grants) ? rec.grants.map((g) => ({ ...g })) : []
      const existing = grants.find((g) => g.cap === req.cap && g.scope === req.scope)
      if (existing) {
        existing.lifetime = 'always'
        existing.grantedAt = new Date().toISOString()
        existing.grantedBy = 'user'
      } else {
        grants.push({
          cap: req.cap,
          scope: req.scope,
          lifetime: 'always',
          grantedAt: new Date().toISOString(),
          grantedBy: 'user',
          lastUsedAt: null,
          useCount: 0,
        })
      }
      policy.plugins[req.plugin] = {
        ...rec,
        version: String(req.version ?? rec.version ?? 'runtime'),
        hash: String(req.hash ?? rec.hash ?? ''),
        decision: 'allow',
        grants,
        updatedAt: new Date().toISOString(),
      }
      savePolicy(policy)
    }
  }
  const decision = {
    id,
    allow: Boolean(allow),
    lifetime,
    decidedAt: new Date().toISOString(),
    expiresAt: req.expiresAt ?? null,
  }
  decision.sig = signDecision(decision)
  fs.mkdirSync(decisionsDir(), { recursive: true })
  fs.writeFileSync(path.join(decisionsDir(), id + '.json'), JSON.stringify(decision, null, 2) + '\n', 'utf8')
  try { fs.unlinkSync(path.join(pendingDir(), id + '.json')) } catch {}
  audit({ event: allow ? 'permission-allow' : 'permission-deny', id, plugin: req.plugin, cap: req.cap, scope: req.scope, lifetime })
  return decision
}

export async function waitDecision (id, timeoutMs = 60000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const d = readDecision(id)
    if (d) return d
    await new Promise((r) => setTimeout(r, 100))
  }
  try { fs.unlinkSync(path.join(pendingDir(), id + '.json')) } catch {}
  return { id, allow: false, lifetime: 'once', timedOut: true }
}
