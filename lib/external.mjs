import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import crypto from 'node:crypto'
import { execFileSync, spawn, spawnSync } from 'node:child_process'
import { aegisRoot, audit } from './policy.mjs'

export function externalPath () { return path.join(aegisRoot(), 'external.json') }

export function loadExternal () {
  try {
    const parsed = JSON.parse(fs.readFileSync(externalPath(), 'utf8'))
    return parsed && parsed.tools ? parsed : { version: 1, tools: {} }
  } catch { return { version: 1, tools: {} } }
}

export function saveExternal (data) {
  fs.mkdirSync(path.dirname(externalPath()), { recursive: true })
  const tmp = externalPath() + '.tmp'
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', 'utf8')
  fs.renameSync(tmp, externalPath())
}

export function fileHash (file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex')
}

export function addExternal (name, exe, { caps = [], argsAllow = [] } = {}) {
  const abs = path.resolve(exe)
  if (!fs.existsSync(abs)) throw new Error('executable not found: ' + abs)
  const data = loadExternal()
  data.tools[name] = {
    exe: abs,
    sha256: fileHash(abs),
    caps,
    argsAllow,
    addedAt: new Date().toISOString(),
  }
  saveExternal(data)
  audit({ event: 'external-add', name, exe: abs, sha256: data.tools[name].sha256, caps })
  return data.tools[name]
}

export function verifyExternal (name) {
  const rec = loadExternal().tools[name]
  if (!rec) return { ok: false, reason: 'not registered' }
  if (!fs.existsSync(rec.exe)) return { ok: false, reason: 'missing executable' }
  const actual = fileHash(rec.exe)
  return { ok: actual === rec.sha256, expected: rec.sha256, actual, reason: actual === rec.sha256 ? 'hash matches' : 'hash mismatch' }
}

const SANDBOX_CACHE_TTL = 24 * 60 * 60 * 1000
const SANDBOX_FAIL_TTL = 15 * 60 * 1000

export function sandboxCachePath () { return path.join(aegisRoot(), 'sandbox-probe.json') }

function readSandboxCache () {
  try {
    const parsed = JSON.parse(fs.readFileSync(sandboxCachePath(), 'utf8'))
    return parsed && typeof parsed === 'object' ? parsed : {}
  } catch { return {} }
}

function writeSandboxCache (cache) {
  try {
    fs.mkdirSync(path.dirname(sandboxCachePath()), { recursive: true })
    const tmp = sandboxCachePath() + '.tmp'
    fs.writeFileSync(tmp, JSON.stringify(cache, null, 2) + '\n', 'utf8')
    fs.renameSync(tmp, sandboxCachePath())
  } catch {}
}

function cacheFresh (rec) {
  const at = Date.parse(rec?.checkedAt ?? '')
  if (!Number.isFinite(at)) return false
  const ttl = rec.state === 'verified' ? SANDBOX_CACHE_TTL : SANDBOX_FAIL_TTL
  return Date.now() - at < ttl
}

/** Cheap static precheck; 'detected' is deliberately not 'verified'. */
function staticBackends () {
  const rows = []
  if (process.platform === 'win32') {
    const exe = 'C:\\Windows\\System32\\WindowsSandbox.exe'
    rows.push(fs.existsSync(exe)
      ? { backend: 'windows-sandbox', state: 'detected', reason: 'WindowsSandbox.exe present; canary not verified' }
      : { backend: 'windows-sandbox', state: 'unavailable', reason: 'WindowsSandbox.exe missing' })
  } else {
    rows.push({ backend: 'windows-sandbox', state: 'unavailable', reason: 'not Windows' })
  }
  try {
    const out = execFileSync('wsl.exe', ['-l', '-q'], { encoding: 'utf8', timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'], env: { ...process.env, WSL_UTF8: '1' } })
    const names = out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
    rows.push(names.length
      ? { backend: 'wsl', state: 'detected', reason: 'WSL distribution listed; /bin/true not verified', distros: names.length }
      : { backend: 'wsl', state: 'unavailable', reason: 'WSL has no distribution' })
  } catch {
    rows.push({ backend: 'wsl', state: 'unavailable', reason: 'wsl.exe unavailable or exit != 0' })
  }
  return rows
}

function sleep (ms) { return new Promise((resolve) => setTimeout(resolve, ms)) }

function sandboxPids () {
  try {
    const out = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', "Get-Process | Where-Object { $_.ProcessName -like 'WindowsSandbox*' } | Select-Object -ExpandProperty Id"], { encoding: 'utf8', timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'] })
    return new Set(out.split(/\s+/).map((value) => Number(value)).filter((value) => Number.isInteger(value) && value > 0))
  } catch { return new Set() }
}

async function verifyWindowsSandbox ({ timeoutMs = 180000 } = {}) {
  const started = Date.now()
  const exe = 'C:\\Windows\\System32\\WindowsSandbox.exe'
  if (!fs.existsSync(exe)) return { state: 'unavailable', reason: 'WindowsSandbox.exe missing', durationMs: Date.now() - started }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-sbx-'))
  const out = path.join(dir, 'out')
  fs.mkdirSync(out, { recursive: true })
  const wsb = path.join(dir, 'probe.wsb')
  const xml = '<Configuration><Networking>Disable</Networking><MappedFolders><MappedFolder>' +
    '<HostFolder>' + out + '</HostFolder><SandboxFolder>C:\\aegis-out</SandboxFolder><ReadOnly>false</ReadOnly>' +
    '</MappedFolder></MappedFolders><LogonCommand><Command>cmd.exe /c echo AEGIS-CANARY&gt; C:\\aegis-out\\canary.txt</Command></LogonCommand></Configuration>'
  fs.writeFileSync(wsb, xml, 'utf8')
  const before = sandboxPids()
  let child = null
  try {
    child = spawn(exe, [wsb], { stdio: 'ignore', windowsHide: true })
  } catch (error) {
    fs.rmSync(dir, { recursive: true, force: true })
    return { state: 'detected', reason: 'launch failed: ' + error.message, durationMs: Date.now() - started }
  }
  const canary = path.join(out, 'canary.txt')
  let state = 'detected'
  let reason = 'canary timeout'
  try {
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      if (fs.existsSync(canary)) {
        try {
          if (fs.statSync(canary).size > 0) { state = 'verified'; reason = 'canary ok'; break }
        } catch {}
      }
      if (child && child.exitCode !== null) { reason = 'sandbox process exited before canary'; break }
      await sleep(1000)
    }
  } finally {
    if (child && child.pid) {
      try { spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore', timeout: 10000 }) } catch {}
    }
    for (const pid of sandboxPids()) {
      if (before.has(pid)) continue
      try { spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], { stdio: 'ignore', timeout: 10000 }) } catch {}
    }
    try { fs.rmSync(dir, { recursive: true, force: true }) } catch {}
  }
  return { state, reason, durationMs: Date.now() - started }
}

function verifyWsl () {
  try {
    const result = spawnSync('wsl.exe', ['-e', '/bin/true'], { timeout: 5000, stdio: 'ignore', env: { ...process.env, WSL_UTF8: '1' } })
    return result.status === 0
      ? { state: 'verified', reason: '/bin/true ok' }
      : { state: 'unavailable', reason: 'wsl -e /bin/true exit=' + result.status }
  } catch (error) {
    return { state: 'unavailable', reason: error.message }
  }
}

/**
 * Probe backends without running a guest. Only a fresh cached 'verified'
 * result is usable; 'detected' is intentionally not enough to run a binary.
 */
export function probeBackends () {
  const cache = readSandboxCache()
  return staticBackends().map((row) => {
    const cached = cache[row.backend]
    if (cached && cacheFresh(cached)) {
      return { backend: row.backend, state: cached.state, reason: cached.reason, checkedAt: cached.checkedAt, durationMs: cached.durationMs, cached: true }
    }
    return row
  })
}

/** Explicit, bounded canary. Writes the cache so probeBackends can see it. */
export async function verifySandboxBackends ({ timeoutMs = 180000 } = {}) {
  const cache = readSandboxCache()
  const rows = staticBackends()
  for (const row of rows) {
    if (row.state === 'unavailable') continue
    const result = row.backend === 'windows-sandbox'
      ? await verifyWindowsSandbox({ timeoutMs })
      : verifyWsl()
    row.state = result.state
    row.reason = result.reason
    row.durationMs = result.durationMs
    row.checkedAt = new Date().toISOString()
    cache[row.backend] = { state: row.state, reason: row.reason, checkedAt: row.checkedAt, durationMs: row.durationMs }
  }
  writeSandboxCache(cache)
  return rows
}

/**
 * Deliberately refuses to execute a native binary unless a verified disposable
 * OS sandbox is available. Node's --permission cannot restrict a native
 * child's syscalls, so process-level wrapping is not enough.
 */
export function runExternal (name, args = []) {
  const verified = verifyExternal(name)
  if (!verified.ok) return { ok: false, code: 'UNVERIFIED', reason: verified.reason }
  const rec = loadExternal().tools[name]
  if (rec.argsAllow.length && !args.every((arg) => rec.argsAllow.includes(arg))) {
    const rejected = args.find((arg) => !rec.argsAllow.includes(arg))
    return { ok: false, code: 'ARG_NOT_ALLOWED', reason: 'argument not in allowlist: ' + (rejected ?? '(none)') }
  }
  const backends = probeBackends()
  const usable = backends.filter((row) => row.state === 'verified')
  if (usable.length === 0) {
    return {
      ok: false,
      code: 'NO_SANDBOX',
      reason: 'no verified disposable OS sandbox; ' + backends.map((row) => row.backend + '=' + row.state + (row.reason ? '(' + row.reason + ')' : '')).join(', '),
      backends,
    }
  }
  return { ok: false, code: 'RUNNER_NOT_IMPLEMENTED', reason: 'verified sandbox backend present (' + usable.map((row) => row.backend).join(',') + ') but runner is not implemented yet', backends }
}
