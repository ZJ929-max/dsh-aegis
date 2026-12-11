import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-fetch-'))
process.env.DSH_HOME = tmp
process.env.AEGIS_TEST_MODE = '1'

const { apply } = await import('../bootstrap/index.js')
const { loadPolicy, savePolicy, grant } = await import('../lib/policy.mjs')

let serverBSaw = 0
const serverB = http.createServer((req, res) => {
  serverBSaw += 1
  res.writeHead(200, { 'content-type': 'text/plain' })
  res.end('INTERNAL-SECRET')
})
await new Promise((resolve) => serverB.listen(0, '127.0.0.1', resolve))
const portB = serverB.address().port

const serverA = http.createServer((req, res) => {
  if (req.url === '/x') {
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end('HELLO-NET')
    return
  }
  if (req.url === '/redirect') {
    res.writeHead(302, { location: '/x' })
    res.end()
    return
  }
  if (req.url === '/evil') {
    res.writeHead(302, { location: 'http://127.0.0.1:' + portB + '/internal' })
    res.end()
    return
  }
  res.writeHead(404).end('nope')
})
await new Promise((resolve) => serverA.listen(0, '127.0.0.1', resolve))
const portA = serverA.address().port
const origin = 'http://127.0.0.1:' + portA
const url = origin + '/x'

const policy = loadPolicy()
grant(policy, 'test:fetch-plugin', { version: '1', hash: 'h', caps: ['net'], scopes: { net: origin } })
savePolicy(policy)

const defs = new Map()
const cleanups = []
const ctx = {
  tools: { register (def) { defs.set(def.name, def) } },
  effect (fn) { const c = fn(); if (typeof c === 'function') cleanups.push(c) },
  logger: { info () {}, warn () {}, error () {} },
}
const plugin = path.join(import.meta.dirname, '..', 'bootstrap', 'fetch-plugin.mjs')
apply(ctx, { pluginPath: plugin, pluginId: 'netdemo', pruneAfterDays: 0, testMode: true })

const waitFor = async (fn, ms = 5000) => {
  const start = Date.now()
  while (Date.now() - start < ms) {
    if (fn()) return true
    await new Promise((r) => setTimeout(r, 50))
  }
  return false
}

let passed = 0
const check = async (label, fn) => {
  try { await fn(); passed++; console.log('ok   ' + label) }
  catch (e) { console.log('FAIL ' + label + '\n     ' + e.message); process.exitCode = 1 }
}

await check('未修改的 fetch 走 Broker 并返回内容', async () => {
  assert.ok(await waitFor(() => defs.has('demo_fetch')), 'tool not registered')
  const out = await defs.get('demo_fetch').execute({ url })
  assert.equal(out.status, 200)
  assert.equal(out.text, 'HELLO-NET')
})

await check('同 scope 内的重定向被逐跳放行', async () => {
  const out = await defs.get('demo_fetch').execute({ url: origin + '/redirect' })
  assert.equal(out.status, 200)
  assert.equal(out.text, 'HELLO-NET')
})

await check('跨 scope 重定向被 Broker 拦截，目标服务器收不到请求', async () => {
  assert.equal(serverBSaw, 0)
  await assert.rejects(
    () => defs.get('demo_fetch').execute({ url: origin + '/evil' }),
    /out of scope|private network/
  )
  assert.equal(serverBSaw, 0, 'redirect target was contacted')
})

for (const c of cleanups) c()
serverA.close()
serverB.close()
console.log('\n' + passed + ' checks passed')
setTimeout(() => { fs.rmSync(tmp, { recursive: true, force: true }); process.exit(process.exitCode ?? 0) }, 300)
