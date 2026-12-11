import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-state-'))
process.env.DSH_HOME = tmp

const { ensureStateServer } = await import('../lib/state-server.mjs')

const handle = ensureStateServer({ port: 0 })
await handle.ready

const base = 'http://127.0.0.1:' + handle.port
const tokenQuery = '?token=' + encodeURIComponent(handle.token)
const runtimeFile = path.join(tmp, 'aegis', 'runtime', 'state-' + process.pid + '.json')

let passed = 0
const check = async (label, fn) => {
  try { await fn(); passed++; console.log('ok   ' + label) }
  catch (e) { console.log('FAIL ' + label + '\n     ' + e.message); process.exitCode = 1 }
}

await check('无 token 的 /state /url /healthz / 都是 401', async () => {
  for (const route of ['/state', '/url', '/healthz', '/']) {
    const r = await fetch(base + route, { redirect: 'manual' })
    assert.equal(r.status, 401, route + ' status=' + r.status)
    assert.equal(r.headers.get('location'), null, route + ' 不返回 Location')
    const body = await r.text()
    assert.ok(body.length > 0, route + ' 有可操作提示')
  }
})

await check('无 token 的 / 不泄露 token', async () => {
  const r = await fetch(base + '/', { redirect: 'manual' })
  const body = await r.text()
  assert.equal(r.status, 401)
  assert.ok(!body.includes(handle.token))
  assert.ok(!body.includes('http://127.0.0.1:' + handle.port + '/?token='))
})

await check('带 ?token= 的 /state 返回 pending/grants/audit', async () => {
  const r = await fetch(base + '/state' + tokenQuery)
  assert.equal(r.status, 200)
  const body = await r.json()
  assert.ok(Array.isArray(body.pending))
  assert.ok(Array.isArray(body.grants))
  assert.ok(Array.isArray(body.audit))
})

await check('Authorization: Bearer 也可鉴权', async () => {
  const r = await fetch(base + '/state', { headers: { authorization: 'Bearer ' + handle.token } })
  assert.equal(r.status, 200)
  const body = await r.json()
  assert.ok(Array.isArray(body.pending))
})

await check('错误 token 返回 401', async () => {
  const r = await fetch(base + '/state?token=' + 'x'.repeat(handle.token.length))
  assert.equal(r.status, 401)
})

await check('带 token 的 / 302 到 UI，/url 返回同一地址', async () => {
  const u = await fetch(base + '/url' + tokenQuery)
  assert.equal(u.status, 200)
  const { url } = await u.json()
  const r = await fetch(base + '/' + tokenQuery, { redirect: 'manual' })
  assert.equal(r.status, 302)
  assert.equal(r.headers.get('location'), url)
  const uiPage = await fetch(url)
  assert.equal(uiPage.status, 200)
  const html = await uiPage.text()
  assert.ok(html.includes('Aegis'))
})

await check('UI 已启动后无 token 的 / 仍 401 且不泄露 UI token', async () => {
  const { url } = await (await fetch(base + '/url' + tokenQuery)).json()
  const uiToken = new URL(url).searchParams.get('token')
  const r = await fetch(base + '/', { redirect: 'manual' })
  const body = await r.text()
  assert.equal(r.status, 401)
  assert.equal(r.headers.get('location'), null)
  assert.ok(!body.includes(handle.token))
  assert.ok(!body.includes(uiToken))
})

await check('UI 关闭后 / 自动重新拉起 UI', async () => {
  const firstUi = handle.ui
  assert.ok(firstUi && firstUi.server.listening)
  await firstUi.close()
  await new Promise((resolve) => setTimeout(resolve, 50))
  const r = await fetch(base + '/' + tokenQuery, { redirect: 'manual' })
  assert.equal(r.status, 302)
  const next = r.headers.get('location')
  assert.ok(next)
  assert.notEqual(handle.ui, firstUi)
  assert.equal((await fetch(next)).status, 200)
  const health = await (await fetch(base + '/healthz' + tokenQuery)).json()
  assert.equal(health.uiAlive, true)
})
await check('CORS 只回显同源，任意 127.0.0.1 端口不放行', async () => {
  const cross = await fetch(base + '/state' + tokenQuery, { headers: { origin: 'http://127.0.0.1:9' } })
  assert.equal(cross.status, 200)
  assert.equal(cross.headers.get('access-control-allow-origin'), null)
  const same = await fetch(base + '/state' + tokenQuery, { headers: { origin: base } })
  assert.equal(same.headers.get('access-control-allow-origin'), base)
})

await check('安全响应头齐全', async () => {
  const ok = await fetch(base + '/state' + tokenQuery)
  assert.equal(ok.headers.get('x-content-type-options'), 'nosniff')
  assert.equal(ok.headers.get('x-frame-options'), 'DENY')
  assert.equal(ok.headers.get('referrer-policy'), 'no-referrer')
  assert.ok((ok.headers.get('content-security-policy') || '').includes("default-src 'none'"))
  const denied = await fetch(base + '/state')
  assert.equal(denied.headers.get('x-content-type-options'), 'nosniff')
  assert.equal(denied.headers.get('x-frame-options'), 'DENY')
})

await check('启动写 runtime/state-<pid>.json（含 token/port/url）', async () => {
  assert.ok(fs.existsSync(runtimeFile), 'runtime file exists: ' + runtimeFile)
  const rec = JSON.parse(fs.readFileSync(runtimeFile, 'utf8'))
  assert.equal(rec.pid, process.pid)
  assert.equal(rec.port, handle.port)
  assert.equal(rec.token, handle.token)
  assert.equal(rec.url, base + '/?token=' + encodeURIComponent(handle.token))
})

await check('close 关闭 server、删 runtime 文件且幂等', async () => {
  await handle.close()
  await handle.close()
  assert.equal(handle.server.listening, false)
  assert.equal(fs.existsSync(runtimeFile), false)
})

await check('端口占用时回退到下一个端口', async () => {
  const net = await import('node:net')
  const blocker = net.createServer()
  await new Promise((resolve, reject) => { blocker.once('error', reject); blocker.listen(0, '127.0.0.1', resolve) })
  const busy = blocker.address().port
  const fallback = ensureStateServer({ port: busy })
  try {
    await fallback.ready
    assert.ok(fallback.port > busy, 'fallback port=' + fallback.port + ' busy=' + busy)
    assert.ok(fallback.port <= busy + 9)
    assert.equal(fs.existsSync(runtimeFile), true)
  } finally {
    await fallback.close()
    await new Promise((resolve) => blocker.close(resolve))
  }
})

console.log('\n' + passed + ' checks passed')
setTimeout(() => { fs.rmSync(tmp, { recursive: true, force: true }); process.exit(process.exitCode ?? 0) }, 200)
