import fs from 'node:fs'
import path from 'node:path'
import { dshHome, aegisRoot, keyPath, loadPolicy, verifyAudit, verifyChain } from './policy.mjs'
import { evaluate } from './gate.mjs'
import { loadExternal, verifyExternal, probeBackends } from './external.mjs'
import { listPending } from './approvals.mjs'

function pidAlive (pid) {
  const n = Number(pid)
  if (!Number.isInteger(n) || n <= 0) return false
  try { process.kill(n, 0); return true } catch (error) { return error.code === 'EPERM' }
}

/** Return true when one patch layer explicitly disables the Aegis bootstrap row. */
function disabledInPatch (file) {
  try {
    const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/)
    for (let i = 0; i < lines.length; i++) {
      if (!/^\s*-\s*id:\s*['\"]?aegis-bootstrap['\"]?\s*$/.test(lines[i])) continue
      for (let j = i + 1; j < Math.min(i + 16, lines.length); j++) {
        if (/^\s*-\s*(id|insert):/.test(lines[j])) break
        if (/^\s*disabled:\s*true\b/.test(lines[j])) return true
      }
    }
  } catch {}
  return false
}

function newestRuntime () {
  const dir = path.join(aegisRoot(), 'runtime')
  let names = []
  try { names = fs.readdirSync(dir).filter((f) => /^state-.*\.json$/.test(f)) } catch { return { running: false, reason: 'no runtime directory' } }
  const rows = []
  for (const name of names) {
    const file = path.join(dir, name)
    try {
      const rec = JSON.parse(fs.readFileSync(file, 'utf8'))
      const stat = fs.statSync(file)
      rows.push({ ...rec, file, mtime: stat.mtimeMs })
    } catch {}
  }
  rows.sort((a, b) => b.mtime - a.mtime)
  for (const rec of rows) {
    const port = Number(rec.port)
    if (pidAlive(rec.pid) && Number.isInteger(port) && port > 0 && port <= 65535) {
      return { running: true, pid: rec.pid, port, url: rec.url, file: rec.file }
    }
  }
  return { running: false, reason: rows.length ? 'stale runtime files only' : 'no runtime files' }
}

function enforcementState (profileDir, rows) {
  const row = rows.find((r) => r.name === 'dsh-aegis' && r.dir && fs.existsSync(r.dir))
  const reasons = []
  if (!row) reasons.push('no dsh-aegis entry in composed profile')
  const layers = [
    ['profile', path.join(profileDir, 'cordis.patch.yml')],
    ['home', path.join(dshHome(), 'cordis.patch.yml')],
  ]
  const disabledBy = []
  for (const [name, file] of layers) {
    if (disabledInPatch(file)) disabledBy.push(name)
  }
  if (disabledBy.length) reasons.push('aegis-bootstrap disabled by ' + disabledBy.join(','))
  const stateServer = newestRuntime()
  if (!stateServer.running) reasons.push('state server not running: ' + (stateServer.reason ?? 'unknown'))
  return {
    status: row && disabledBy.length === 0 && stateServer.running ? 'ACTIVE' : 'INACTIVE',
    reasons,
    entrySources: row?.sources ?? [],
    disabledBy,
    stateServer,
  }
}

export function doctor (profileName = 'desktop') {
  const profileDir = path.join(dshHome(), 'profiles', profileName)
  const out = { profile: profileName, profileDir, ok: true, issues: [] }
  if (!fs.existsSync(path.join(profileDir, 'package.json'))) {
    out.ok = false
    out.issues.push('profile package.json missing')
    out.enforcement = { status: 'INACTIVE', reasons: ['profile missing'], entrySources: [], disabledBy: [], stateServer: { running: false } }
    return out
  }
  let rows = []
  try { rows = evaluate(profileDir).rows } catch (error) {
    out.ok = false
    out.issues.push('policy unreadable: ' + error.message)
  }
  out.bundles = { core: rows.filter((r) => r.decision === 'core').length, allow: rows.filter((r) => r.decision === 'allow').length, pending: rows.filter((r) => r.decision === 'pending').length, missing: rows.filter((r) => r.decision === 'missing').length, deny: rows.filter((r) => r.decision === 'deny').length }
  const chain = verifyChain()
  out.policyChain = chain
  if (!chain.ok) { out.ok = false; out.issues.push('policy integrity check failed: ' + (chain.error ?? chain.reason ?? 'hash chain mismatch')) }
  const audit = verifyAudit()
  out.audit = audit
  if (!audit.ok) { out.ok = false; out.issues.push('audit chain failed: ' + (audit.reason ?? 'broken at ' + audit.brokenAt)) }
  out.policyKey = { path: keyPath(), present: fs.existsSync(keyPath()) }
  out.pendingRequests = listPending().length
  const ext = loadExternal().tools
  out.external = Object.keys(ext).map((name) => ({ name, ...verifyExternal(name) }))
  for (const e of out.external) if (!e.ok) { out.ok = false; out.issues.push('external hash mismatch: ' + e.name) }
  out.sandboxBackends = probeBackends()
  out.enforcement = enforcementState(profileDir, rows)
  return out
}
