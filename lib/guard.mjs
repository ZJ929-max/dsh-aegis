// B-route guard: after the plugin manager changes the profile, stop any
// unapproved third-party entry that was just imported. This is explicitly
// fail-open (the entry already ran its top-level code); the preflight gate
// remains the only fail-closed mechanism.
import fs from 'node:fs'
import path from 'node:path'
import { loadPolicy, audit } from './policy.mjs'
import { resolvePkgDir, contentHash } from './resolve.mjs'
import { addGuardDisable } from './gate.mjs'

const INFRA = new Set(['dsh-aegis', 'dsh-aegis-bootstrap'])

function packageFacts (dir) {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'))
    return { name: String(pkg.name ?? ''), version: String(pkg.version ?? '') }
  } catch { return null }
}

function reasonFor (rec, hash, version) {
  if (!rec) return 'no policy record'
  if (rec.decision !== 'allow') return 'decision=' + String(rec.decision)
  if (String(rec.hash ?? '') !== hash) return 'content hash mismatch'
  if (String(rec.version ?? '') !== version) return 'version mismatch'
  return null
}

/**
 * Stop unapproved third-party entries through the Cordis loader.
 * Core entries, Aegis itself and already-disabled entries are skipped; an
 * entry whose package directory cannot be resolved is left alone (the
 * preflight gate still owns that decision).
 */
export async function guardEntries (entries, { profileDir, policy = loadPolicy() } = {}) {
  const disabled = []
  if (!profileDir) return disabled
  for (const entry of entries ?? []) {
    const options = entry?.options ?? {}
    const name = String(options.name ?? '')
    if (!name || options.group) continue
    if (entry.disabled === true) continue
    if (INFRA.has(name)) continue
    // Only installation-owned @deepseek-ai/* packages have no profile-local
    // directory. A profile-local package with that namespace is third-party
    // and must go through the same policy/hash check.
    const dir = resolvePkgDir(profileDir, name)
    if (!dir) continue
    const facts = packageFacts(dir)
    if (!facts) continue
    const hash = contentHash(dir)
    const reason = reasonFor(policy.plugins?.[name], hash, facts.version)
    if (reason === null) continue
    try {
      await entry.update({ disabled: true })
      let persisted = false
      try { persisted = addGuardDisable(profileDir, String(entry.id ?? name)) } catch {}
      disabled.push({ id: String(entry.id ?? name), name, reason, persisted })
      audit({ event: 'guard-disabled', id: String(entry.id ?? name), plugin: name, reason, persisted })
    } catch (error) {
      audit({ event: 'guard-disable-failed', id: String(entry.id ?? name), plugin: name, reason: error.message })
    }
  }
  return disabled
}

/**
 * Wire the guard to the plugin manager's change event. Returns a disposer.
 * No-op when the loader/profileContext services are not available (tests and
 * non-dsh hosts can still call guardEntries directly).
 */
export function installGuard (ctx, options = {}) {
  const loader = ctx?.get?.('loader') ?? ctx?.loader
  const profileContext = ctx?.get?.('profileContext') ?? ctx?.profileContext
  const profileDir = options.profileDir ?? profileContext?.dir
  if (!loader || typeof loader.entries !== 'function' || !profileDir || typeof ctx?.on !== 'function') {
    return () => {}
  }
  let running = false
  let again = false
  const run = async () => {
    if (running) { again = true; return }
    running = true
    try {
      await guardEntries([...loader.entries()], { profileDir })
    } catch (error) {
      audit({ event: 'guard-scan-failed', reason: error.message })
    } finally {
      running = false
      if (again) { again = false; setTimeout(() => { void run() }, 0) }
    }
  }
  const off = ctx.on('plugin-manager/changed', () => { void run() })
  const timer = setTimeout(() => { void run() }, 500)
  return () => { clearTimeout(timer); try { off?.() } catch {} }
}
