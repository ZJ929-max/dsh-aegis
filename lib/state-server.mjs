import http from 'node:http'
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { aegisRoot, auditPath, loadPolicy } from './policy.mjs'
import { listPending } from './approvals.mjs'
import { startUi } from './ui.mjs'

const DEFAULT_PORT = 47812
const UI_TIMEOUT_MS = 60 * 60 * 1000

let stateServer = null
let uiPromise = null
let liveUi = null

const SECURITY_HEADERS = {
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  'cache-control': 'no-store',
}

function securityHeaders (req, res, port) {
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) res.setHeader(name, value)
  res.setHeader('vary', 'origin')
  const origin = req.headers.origin
  // Same-origin only: never echo arbitrary 127.0.0.1/localhost origins.
  if (origin && origin === 'http://127.0.0.1:' + port) {
    res.setHeader('access-control-allow-origin', origin)
  }
}

function safeEqual (given, expected) {
  if (typeof given !== 'string' || given.length === 0) return false
  const a = Buffer.from(given)
  const b = Buffer.from(String(expected))
  if (a.length !== b.length) return false
  return crypto.timingSafeEqual(a, b)
}

function tokenOf (req, url) {
  const fromQuery = url.searchParams.get('token')
  if (fromQuery) return fromQuery
  const header = String(req.headers.authorization ?? '')
  const match = /^Bearer\s+(.+)$/i.exec(header)
  return match ? match[1].trim() : ''
}

function unauthorized (req, res, url) {
  const wantsJson = url.pathname === '/state' || url.pathname === '/url' || url.pathname === '/healthz' ||
    String(req.headers.accept ?? '').includes('application/json')
  const hint = '需要 Aegis state token：查看 DSH 日志（stderr）中的 [aegis] state server 行，' +
    '或读取 ~/.dsh/aegis/runtime/state-<pid>.json（权限 0600）。' +
    '请求时带 ?token=<token>，或 Authorization: Bearer <token>。'
  if (wantsJson) {
    res.writeHead(401, { 'content-type': 'application/json; charset=utf-8' })
    res.end(JSON.stringify({ error: 'unauthorized', hint }))
  } else {
    res.writeHead(401, { 'content-type': 'text/html; charset=utf-8' })
    res.end('<!doctype html><meta charset="utf-8"><title>Aegis · 未授权</title>' +
      '<h1>401 · 未授权</h1><p>' + hint.replace(/</g, '&lt;').replace(/>/g, '&gt;') + '</p>')
  }
}

function grantsOf (policy) {
  const rows = []
  for (const [plugin, rec] of Object.entries(policy.plugins ?? {})) {
    for (const g of rec.grants ?? []) rows.push({ plugin, cap: g.cap, scope: g.scope, lastUsedAt: g.lastUsedAt, useCount: g.useCount })
  }
  return rows
}

function auditTail (limit = 20) {
  try {
    const lines = fs.readFileSync(auditPath(), 'utf8').trim().split('\n')
    return lines.slice(-limit).map((line) => { try { return JSON.parse(line) } catch { return null } }).filter(Boolean)
  } catch { return [] }
}

function runtimeDir () { return path.join(aegisRoot(), 'runtime') }

function runtimeFilePath (pid = process.pid) { return path.join(runtimeDir(), 'state-' + pid + '.json') }

function writeRuntimeFile (handle) {
  const dir = runtimeDir()
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  try { fs.chmodSync(dir, 0o700) } catch {}
  const file = runtimeFilePath()
  const body = JSON.stringify({
    pid: process.pid,
    port: handle.port,
    url: handle.url,
    token: handle.token,
    startedAt: new Date().toISOString(),
  }, null, 2) + '\n'
  const tmp = file + '.tmp'
  fs.writeFileSync(tmp, body, { encoding: 'utf8', mode: 0o600 })
  try { fs.chmodSync(tmp, 0o600) } catch {}
  fs.renameSync(tmp, file)
  try { fs.chmodSync(file, 0o600) } catch {}
  return file
}

function removeRuntimeFile (file) {
  if (!file) return
  try { fs.unlinkSync(file) } catch {}
}

function ensureLiveUi (handle) {
  if (handle.closed) return Promise.reject(new Error('Aegis state server is closed'))
  if (!uiPromise) {
    let p
    p = startUi({
      port: 0,
      timeoutMs: UI_TIMEOUT_MS,
      onClose: () => {
        if (uiPromise === p) { uiPromise = null; liveUi = null }
      },
    }).then((ui) => {
      liveUi = ui
      return ui
    }).catch((error) => {
      if (uiPromise === p) { uiPromise = null; liveUi = null }
      throw error
    })
    uiPromise = p
  }
  return uiPromise
}

async function getLiveUi (handle) {
  for (let attempt = 0; attempt < 2; attempt++) {
    const p = ensureLiveUi(handle)
    const ui = await p
    if (ui && ui.server && ui.server.listening) { liveUi = ui; return ui }
    if (uiPromise === p) { uiPromise = null; liveUi = null }
  }
  throw new Error('Aegis UI is not listening')
}

function respondWithUi (handle, res, kind) {
  getLiveUi(handle).then((ui) => {
    if (kind === 'redirect') {
      res.writeHead(302, { location: ui.url })
      res.end()
    } else {
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' })
      res.end(JSON.stringify({ url: ui.url, port: handle.port }))
    }
  }).catch((error) => {
    if (res.headersSent) { try { res.end() } catch {} ; return }
    res.writeHead(500, { 'content-type': 'application/json; charset=utf-8' })
    res.end(JSON.stringify({ error: 'ui_unavailable', message: error.message }))
  })
}

function handleRequest (handle, req, res) {
  securityHeaders(req, res, handle.port)
  let url
  try { url = new URL(req.url, 'http://127.0.0.1') } catch {
    res.writeHead(400, { 'content-type': 'application/json; charset=utf-8' })
    res.end(JSON.stringify({ error: 'bad_request' }))
    return
  }
  if (!safeEqual(tokenOf(req, url), handle.token)) { unauthorized(req, res, url); return }
  if (req.method === 'GET' && url.pathname === '/state') {
    const policy = loadPolicy()
    res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' })
    res.end(JSON.stringify({ pending: listPending(), grants: grantsOf(policy), audit: auditTail() }))
    return
  }
  if (req.method === 'GET' && url.pathname === '/healthz') {
    res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' })
    res.end(JSON.stringify({
      ok: true,
      pid: process.pid,
      port: handle.port,
      uiAlive: Boolean(liveUi && liveUi.server && liveUi.server.listening),
    }))
    return
  }
  if (req.method === 'GET' && url.pathname === '/url') { respondWithUi(handle, res, 'json'); return }
  if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) { respondWithUi(handle, res, 'redirect'); return }
  res.writeHead(404, { 'content-type': 'application/json; charset=utf-8' })
  res.end(JSON.stringify({ error: 'not_found' }))
}

export function ensureStateServer ({ port = DEFAULT_PORT, token } = {}) {
  if (stateServer) return stateServer
  const configuredPort = Number.isInteger(port) && port >= 0 && port <= 65535 ? port : DEFAULT_PORT
  const authToken = typeof token === 'string' && token.length > 0 ? token : crypto.randomBytes(32).toString('hex')
  let runtimePath = null
  let closePromise = null

  const handle = {
    token: authToken,
    closed: false,
    server: null,
    ready: null,
    get port () {
      const address = handle.server.address()
      return address && typeof address === 'object' ? address.port : configuredPort
    },
    get url () { return 'http://127.0.0.1:' + handle.port + '/?token=' + encodeURIComponent(authToken) },
    get ui () { return liveUi },
    close,
  }

  const server = http.createServer((req, res) => handleRequest(handle, req, res))
  handle.server = server
  let attemptPort = configuredPort
  const lastPort = configuredPort === 0 ? 0 : Math.min(65535, configuredPort + 9)

  const ready = new Promise((resolve, reject) => {
    server.once('listening', () => {
      try { runtimePath = writeRuntimeFile(handle) } catch (error) {
        console.error('[aegis] runtime file: ' + error.message)
      }
      const actualPort = server.address().port
      console.log('[aegis] state server http://127.0.0.1:' + actualPort)
      console.error('[aegis] state server token: ' + handle.url + ' (also in ' + (runtimePath ?? runtimeFilePath()) + ')')
      resolve(handle)
    })
    server.on('error', (error) => {
      if (!handle.closed && !server.listening && error.code === 'EADDRINUSE' && configuredPort !== 0 && attemptPort < lastPort) {
        attemptPort += 1
        console.error('[aegis] state server port busy, retrying ' + attemptPort)
        server.listen(attemptPort, '127.0.0.1')
        return
      }
      console.error('[aegis] state server failed on ' + attemptPort + ': ' + error.message)
      removeRuntimeFile(runtimePath ?? runtimeFilePath())
      runtimePath = null
      if (stateServer === handle) stateServer = null
      reject(error)
    })
  })
  ready.catch(() => {})
  handle.ready = ready
  stateServer = handle
  server.listen(attemptPort, '127.0.0.1')

  function close () {
    if (closePromise) return closePromise
    handle.closed = true
    closePromise = (async () => {
      const pendingUi = uiPromise
      uiPromise = null
      liveUi = null
      if (pendingUi) {
        try { const ui = await pendingUi; await ui.close() } catch {}
      }
      removeRuntimeFile(runtimePath ?? runtimeFilePath())
      runtimePath = null
      await new Promise((resolve) => {
        if (!server.listening) { resolve(); return }
        server.close(() => resolve())
        try { server.closeIdleConnections?.() } catch {}
      })
      if (stateServer === handle) stateServer = null
    })()
    return closePromise
  }

  return handle
}
