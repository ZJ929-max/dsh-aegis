import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-fs-'))
process.env.DSH_HOME = tmp
process.env.AEGIS_TEST_MODE = '1'
const secret = path.join(tmp, 'secret.txt')
fs.writeFileSync(secret, 'FS-ASYNC-OK\n')

const { apply } = await import('../bootstrap/index.js')
const { loadPolicy, savePolicy, grant } = await import('../lib/policy.mjs')
const { listPending, resolveRequest } = await import('../lib/approvals.mjs')

const policy = loadPolicy()
grant(policy, 'test:fs-plugin', { version: '1', hash: 'h', caps: ['fs.read'], scopes: { 'fs.read': tmp } })
savePolicy(policy)

const defs = new Map()
const ctx = {
  tools: { register (def) { defs.set(def.name, def) } },
  effect (fn) { fn() },
  logger: { info () {}, warn () {}, error () {} },
}
apply(ctx, { pluginPath: path.join(import.meta.dirname, '..', 'bootstrap', 'fs-plugin.mjs'), pluginId: 'fsdemo', pruneAfterDays: 0, testMode: true })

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

await check('未修改的 fs.promises.readFile 经 Broker 读文件', async () => {
  assert.ok(await waitFor(() => defs.has('demo_fs_async')), 'tool not registered')
  const out = await defs.get('demo_fs_async').execute({ path: secret })
  assert.equal(out.text.trim(), 'FS-ASYNC-OK')
})

await check('S4：审批等待期间路径被替换为 junction 时拒绝读', async () => {
  const s4 = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-s4-read-'))
  const outside = path.join(s4, 'outside')
  const sandbox = path.join(s4, 'sandbox')
  fs.mkdirSync(outside)
  fs.mkdirSync(sandbox)
  fs.writeFileSync(path.join(outside, 'pwn.txt'), 'OUTSIDE-SECRET')
  const target = path.join(sandbox, 'sub', 'pwn.txt')
  const call = defs.get('demo_fs_async').execute({ path: target })
  assert.ok(await waitFor(() => listPending().some((r) => r.scope === target)), 'no pending request')
  const req = listPending().find((r) => r.scope === target)
  fs.symlinkSync(outside, path.join(sandbox, 'sub'), 'junction')
  resolveRequest(req.id, { allow: true, lifetime: 'always' })
  await assert.rejects(() => call, /path changed after approval/)
  const auditText = fs.readFileSync(path.join(tmp, 'aegis', 'audit.jsonl'), 'utf8')
  assert.match(auditText, /path-changed/)
  fs.rmSync(s4, { recursive: true, force: true })
})

console.log('\n' + passed + ' checks passed')
setTimeout(() => { fs.rmSync(tmp, { recursive: true, force: true }); process.exit(process.exitCode ?? 0) }, 300)
