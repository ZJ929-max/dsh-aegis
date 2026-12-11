/**
 * dsh-aegis-bootstrap — Phase 2.
 *
 * Reads one or more Cell descriptors (config.cells, a cells.json file, or the
 * legacy config.pluginPath), starts zero-permission Cell children, registers
 * proxy tools, and forwards invokes + capability requests to the Broker.
 */
import { fork } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { dshHome, loadPolicy, savePolicy, decide, audit, markUsed, prune } from '../lib/policy.mjs'
import { createRequest, waitDecision } from '../lib/approvals.mjs'
import { normalizeRequest, scopeMatches, canonicalPath } from '../lib/capabilities.mjs'
import { ensureStateServer } from '../lib/state-server.mjs'
import { contentHash } from '../lib/resolve.mjs'
import { installGuard } from '../lib/guard.mjs'
import { fetchWithScope } from '../lib/net-fetch.mjs'

export const name = 'dsh-aegis-bootstrap'
export const inject = ['tools']

const here = path.dirname(fileURLToPath(import.meta.url))
const active = new Set()
process.once('exit', () => { for (const dispose of active) { try { dispose() } catch {} } })

function readCellsFile (file) {
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8'))
    const rows = Array.isArray(parsed) ? parsed : parsed.cells
    return Array.isArray(rows) ? rows : []
  } catch { return [] }
}

function resolveCells (config) {
  if (Array.isArray(config.cells) && config.cells.length > 0) return config.cells
  const file = config.cellsFile ?? path.join(dshHome(), 'aegis', 'cells.json')
  if (fs.existsSync(file)) {
    const rows = readCellsFile(file)
    if (rows.length > 0) return rows
  }
  const legacy = config.pluginPath ?? process.env.AEGIS_PLUGIN
  return legacy ? [{ pluginPath: legacy, pluginId: config.pluginId ?? 'unknown', selfTest: config.selfTest === true }] : []
}

function resolvePluginPath (value) {
  const raw = String(value ?? '')
  if (!raw) return null
  if (fs.existsSync(raw)) return path.resolve(raw)
  return null
}

/**
 * S1: refuse a Cell whose read root contains reparse points (junction/symlink)
 * or hardlinked files. Node's --allow-fs-read resolves through both, so the
 * directory-scoped read promise only holds if the tree has neither.
 * Fail closed: unreadable entries and oversized trees are also refusals.
 */
const MAX_SCAN_ENTRIES = 50000
function scanPluginDir (dir) {
  const stack = [dir]
  let entries = 0
  while (stack.length > 0) {
    const current = stack.pop()
    let stat
    try { stat = fs.lstatSync(current) } catch (error) { return { ok: false, reason: 'cannot stat ' + current + ': ' + (error.code ?? error.message) } }
    if (stat.isSymbolicLink()) return { ok: false, kind: 'reparse-point', path: current, reason: 'reparse point in plugin dir: ' + current }
    if (stat.isFile() && stat.nlink > 1) return { ok: false, kind: 'hardlink', path: current, reason: 'hardlink in plugin dir: ' + current + ' (nlink=' + stat.nlink + ')' }
    if (!stat.isDirectory()) continue
    let names
    try { names = fs.readdirSync(current) } catch (error) { return { ok: false, reason: 'cannot read ' + current + ': ' + (error.code ?? error.message) } }
    entries += names.length
    if (entries > MAX_SCAN_ENTRIES) return { ok: false, reason: 'plugin dir scan exceeded ' + MAX_SCAN_ENTRIES + ' entries' }
    for (const name of names) stack.push(path.join(current, name))
  }
  return { ok: true, entries }
}

/**
 * Walk up from a plugin file to the nearest package.json. Returns
 * { dir, name, version }, { error } for a malformed package.json, or null
 * when no package.json exists (an ad-hoc fixture, not an installable package).
 */
function packageIdentity (pluginPath) {
  let dir = path.dirname(pluginPath)
  for (;;) {
    const file = path.join(dir, 'package.json')
    if (fs.existsSync(file)) {
      try {
        const pkg = JSON.parse(fs.readFileSync(file, 'utf8'))
        if (typeof pkg.name !== 'string' || pkg.name.trim() === '') {
          return { error: 'package.json has no name: ' + file }
        }
        return { dir, name: pkg.name, version: String(pkg.version ?? '') }
      } catch (error) {
        return { error: 'invalid package.json at ' + file + ': ' + error.message }
      }
    }
    const parent = path.dirname(dir)
    if (parent === dir) return null
    dir = parent
  }
}

/**
 * C2 load gate for Cells. Identity is derived from the package (name), never
 * from the descriptor string: policy must record decision=allow with the exact
 * content hash and version of the package directory before we fork.
 *
 * testMode is a test-only escape hatch for in-repo fixtures without their own
 * package identity. It must be passed explicitly (production default: false)
 * AND the host process must set AEGIS_TEST_MODE=1, so a profile config alone
 * cannot open the Cell gate. The id is "test:<file basename>".
 */
function gateCell (descriptor, config) {
  const pluginPath = resolvePluginPath(descriptor.pluginPath)
  if (!pluginPath) return { ok: false, pluginPath: null, pluginId: null, reason: 'plugin path not found: ' + String(descriptor.pluginPath) }

  if (config.testMode === true) {
    if (process.env.AEGIS_TEST_MODE !== '1') {
      return { ok: false, pluginPath, pluginId: null, reason: 'testMode requires env AEGIS_TEST_MODE=1 (refusing config-only bypass)' }
    }
    const basename = path.basename(pluginPath, path.extname(pluginPath))
    const pluginId = 'test:' + basename
    return { ok: true, pluginPath, pluginId, testMode: true, version: null, hash: null }
  }

  const pkg = packageIdentity(pluginPath)
  if (!pkg) return { ok: false, pluginPath, pluginId: null, reason: 'no package.json (fixture requires config.testMode)' }
  if (pkg.error) return { ok: false, pluginPath, pluginId: null, reason: pkg.error }
  if (descriptor.pluginId !== undefined && String(descriptor.pluginId) !== pkg.name) {
    return { ok: false, pluginPath, pluginId: pkg.name, packageName: pkg.name, version: pkg.version, reason: 'descriptor.pluginId does not match package name: ' + String(descriptor.pluginId) }
  }

  const hash = contentHash(pkg.dir)
  const rec = loadPolicy().plugins[pkg.name]
  if (!rec) return { ok: false, pluginPath, pluginId: pkg.name, packageName: pkg.name, version: pkg.version, hash, reason: 'no policy record' }
  if (rec.decision !== 'allow') return { ok: false, pluginPath, pluginId: pkg.name, packageName: pkg.name, version: pkg.version, hash, reason: 'decision=' + String(rec.decision) }
  if (String(rec.hash ?? '') !== hash) return { ok: false, pluginPath, pluginId: pkg.name, packageName: pkg.name, version: pkg.version, hash, expectedHash: rec.hash, reason: 'content hash mismatch' }
  if (String(rec.version ?? '') !== pkg.version) return { ok: false, pluginPath, pluginId: pkg.name, packageName: pkg.name, version: pkg.version, hash, expectedVersion: rec.version, reason: 'version mismatch' }
  return { ok: true, pluginPath, pluginId: pkg.name, packageName: pkg.name, version: pkg.version, hash }
}

function startCell (ctx, descriptor, config = {}) {
  const gate = gateCell(descriptor, config)
  if (!gate.ok) {
    console.error('[aegis] cell refused: ' + gate.reason + ' ← ' + String(descriptor.pluginPath))
    try {
      audit({
        event: 'cell-refused',
        plugin: descriptor.pluginId ?? gate.packageName ?? null,
        pluginId: gate.pluginId,
        path: gate.pluginPath ?? String(descriptor.pluginPath ?? ''),
        reason: gate.reason,
        version: gate.version ?? null,
        hash: gate.hash ?? null,
        expectedVersion: gate.expectedVersion ?? null,
        expectedHash: gate.expectedHash ?? null,
      })
    } catch {}
    return null
  }
  const pluginPath = gate.pluginPath
  const pluginId = gate.pluginId
  const selfTest = descriptor.selfTest === true
  const cellEntry = path.join(here, 'cell-host.mjs')
  const pluginDir = path.dirname(pluginPath)
  const scan = scanPluginDir(pluginDir)
  if (!scan.ok) {
    console.error('[aegis] cell refused: ' + scan.reason + ' ← ' + pluginPath)
    try {
      audit({
        event: 'cell-refused',
        plugin: gate.packageName ?? descriptor.pluginId ?? null,
        pluginId,
        path: pluginPath,
        reason: scan.reason,
        kind: scan.kind ?? null,
        offendingPath: scan.path ?? null,
        version: gate.version ?? null,
        hash: gate.hash ?? null,
      })
    } catch {}
    return null
  }
  const allow = [here, pluginDir]
  try { allow.push(fs.realpathSync(pluginDir)) } catch {}
  for (const extra of descriptor.extraRead ?? []) {
    try { allow.push(fs.realpathSync(extra)) } catch { allow.push(extra) }
  }

  const env = {
    AEGIS_PLUGIN: pluginId,
    PATH: process.env.PATH,
    SystemRoot: process.env.SystemRoot,
    WINDIR: process.env.WINDIR,
    TEMP: process.env.TEMP,
    TMP: process.env.TMP,
  }
  const child = fork(cellEntry, [pluginPath], {
    execArgv: ['--permission', ...allow.map((d) => '--allow-fs-read=' + d)],
    stdio: ['ignore', 'inherit', 'inherit', 'ipc'],
    env,
  })
  console.log('[aegis] cell started ' + pluginId + ' ← ' + pluginPath)

  const tools = new Map()
  const pending = new Map()
  const sessionGrants = new Map()
  const usage = []
  let usageTimer = null
  let seq = 0

  const flushUsage = () => {
    if (usageTimer) { clearTimeout(usageTimer); usageTimer = null }
    if (!usage.length) return
    const batch = usage.splice(0, usage.length)
    try {
      const policy = loadPolicy()
      for (const item of batch) markUsed(policy, pluginId, item.cap, item.scope)
      savePolicy(policy)
    } catch (error) {
      console.error('[aegis] usage flush failed: ' + error.message)
    }
  }
  const recordUsage = (cap, scope) => {
    usage.push({ cap, scope })
    if (!usageTimer) usageTimer = setTimeout(flushUsage, 250)
  }

  const dispose = () => {
    active.delete(dispose)
    flushUsage()
    try { child.kill() } catch {}
  }
  active.add(dispose)

  const invoke = (toolName, args) => {
    console.log('[aegis] invoke ' + pluginId + '.' + toolName)
    return new Promise((resolve, reject) => {
      const id = ++seq
      pending.set(id, { resolve, reject })
      child.send({ type: 'invoke', id, name: toolName, args })
    })
  }

  child.on('message', (msg) => {
    if (!msg || typeof msg !== 'object') return
    if (msg.type === 'register') {
      console.log('[aegis] registered ' + pluginId + '.' + msg.tool.name)
      tools.set(msg.tool.name, msg.tool)
      try {
        ctx.tools.register({
          name: msg.tool.name,
          description: msg.tool.description ?? '',
          parameters: msg.tool.parameters ?? { type: 'object', properties: {} },
          output: {
            schema: {},
            render (_args, value) {
              const text = typeof value === 'string' ? value : JSON.stringify(value)
              return [{ type: 'text', text }]
            },
          },
          execute: (args) => invoke(msg.tool.name, args),
        })
      } catch (error) {
        console.error('[aegis] tool register failed ' + msg.tool.name + ': ' + error.message)
      }
      if (selfTest && msg.tool.name === 'demo_echo') {
        setTimeout(() => {
          const def = ctx.tools.get?.('demo_echo')
          def?.execute?.({ text: 'from-dsh' })
            .then((value) => console.log('[aegis] self-test demo_echo => ' + JSON.stringify(value)))
            .catch((error) => console.log('[aegis] self-test failed: ' + error.message))
        }, 300)
      }
      return
    }
    if (msg.type === 'result') {
      const slot = pending.get(msg.id)
      if (!slot) return
      pending.delete(msg.id)
      if (msg.ok) slot.resolve(msg.value)
      else slot.reject(new Error(msg.error ?? 'cell error'))
      return
    }
    if (msg.type === 'cap') {
      ;(async () => {
        const normalized = normalizeRequest({ cap: msg.cap, scope: msg.scope, reason: msg.reason })
        if (!normalized) {
          child.send({ type: 'cap-result', id: msg.id, ok: false, code: 'EACCES_PERMISSION', error: 'unknown capability: ' + String(msg.cap) })
          return
        }
        const cap = normalized.cap
        // S4: fs requests are authorized and executed on the same canonical
        // path. The raw string is only kept so execution can re-resolve it and
        // reject a reparse point that appeared during the approval window.
        const fsCap = cap === 'fs.read' || cap === 'fs.write'
        const rawScope = normalized.scope
        const scope = fsCap ? canonicalPath(rawScope) : rawScope
        if (String(scope).length > 4096) {
          child.send({ type: 'cap-result', id: msg.id, ok: false, code: 'EACCES_PERMISSION', error: 'scope too long' })
          return
        }
        const payloadSize = String(msg.payload?.data ?? msg.payload?.body ?? '').length
        if (payloadSize > 5 * 1024 * 1024) {
          child.send({ type: 'cap-result', id: msg.id, ok: false, code: 'EACCES_PERMISSION', error: 'payload too large' })
          return
        }
        const key = JSON.stringify([pluginId, cap, scope])
        const policy = loadPolicy()
        let decision
        let grantedScope = scope
        if (sessionGrants.has(key)) {
          decision = 'allow'
          grantedScope = sessionGrants.get(key)
        } else {
          const rec = policy.plugins[pluginId]
          const hit = (rec?.grants ?? []).find((g) => g.cap === cap && scopeMatches(g.scope, scope, cap))
          if (hit) grantedScope = hit.scope
          decision = decide(rec, cap, scope)
        }
        if (decision === 'prompt') {
          const req = createRequest({ plugin: pluginId, cap, scope, reason: normalized.reason, version: gate.version ?? null, hash: gate.hash ?? null })
          const d = await waitDecision(req.id, 60000)
          decision = d.allow ? 'allow' : 'deny'
          audit({ event: 'permission-decision', id: req.id, plugin: pluginId, cap, scope, decision, lifetime: d.lifetime, timedOut: Boolean(d.timedOut) })
          if (d.allow && d.lifetime === 'session') sessionGrants.set(key, scope)
        }
        if (decision === 'allow' && (cap === 'fs.read' || cap === 'fs.write' || cap === 'net')) {
          try {
            let value
            if (fsCap) {
              const current = canonicalPath(rawScope)
              if (current !== scope) {
                audit({ event: 'path-changed', plugin: pluginId, cap, requested: rawScope, approved: scope, current })
                const error = new Error('path changed after approval')
                error.code = 'EACCES_PERMISSION'
                throw error
              }
              if (cap === 'fs.read') {
                value = fs.readFileSync(current, 'utf8')
              } else {
                const data = String(msg.payload?.data ?? '')
                fs.writeFileSync(current, data, 'utf8')
                value = { bytes: data.length }
              }
            } else {
              const p = msg.payload ?? {}
              const res = await fetchWithScope(scope, { scope: grantedScope, method: p.method ?? 'GET', headers: p.headers, body: p.body ?? undefined })
              value = { status: res.status, headers: res.headers, body: res.body, finalUrl: res.finalUrl }
            }
            recordUsage(cap, scope)
            child.send({ type: 'cap-result', id: msg.id, ok: true, value })
          } catch (e) {
            child.send({ type: 'cap-result', id: msg.id, ok: false, code: e.code, error: e.message })
          }
        } else {
          child.send({ type: 'cap-result', id: msg.id, ok: false, code: 'EACCES_PERMISSION', error: 'denied' })
        }
      })().catch((e) => {
        child.send({ type: 'cap-result', id: msg.id, ok: false, code: 'EACCES_PERMISSION', error: e.message })
      })
    }
  })

  return dispose
}

export function apply (ctx, config = {}) {
  const cells = resolveCells(config)
  console.log('[aegis] bootstrap loaded (' + cells.length + ' cell(s))')
  let stateHandle = null
  try { stateHandle = ensureStateServer() } catch (error) { console.error('[aegis] state server: ' + error.message) }

  const pruneAfterDays = Number(config.pruneAfterDays ?? 30)
  if (Number.isFinite(pruneAfterDays) && pruneAfterDays > 0) {
    const policy = loadPolicy()
    const removed = prune(policy, { days: pruneAfterDays })
    if (removed.length > 0) {
      savePolicy(policy)
      audit({ event: 'auto-prune', days: pruneAfterDays, removed })
      console.log('[aegis] auto-pruned ' + removed.length + ' unused grant(s)')
    }
  }

  const guardDispose = installGuard(ctx)

  const disposers = []
  for (const cell of cells) {
    const cellConfig = cell.testMode === true ? { ...config, testMode: true } : config
    const dispose = startCell(ctx, cell, cellConfig)
    if (dispose) disposers.push(dispose)
  }
  if (typeof ctx.effect === 'function') {
    ctx.effect(() => () => {
      for (const dispose of disposers) { try { dispose() } catch {} }
      try { guardDispose?.() } catch {}
      try { stateHandle?.close?.() } catch {}
    })
  }
}
