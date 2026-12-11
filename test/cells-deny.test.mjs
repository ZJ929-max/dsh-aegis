import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-celldeny-'))
process.env.DSH_HOME = tmp
process.env.AEGIS_TEST_MODE = '1'
fs.mkdirSync(path.join(tmp, 'aegis'), { recursive: true })

const { apply } = await import('../bootstrap/index.js')
const { loadPolicy, savePolicy, grant, auditPath } = await import('../lib/policy.mjs')
const { contentHash } = await import('../lib/resolve.mjs')

const errors = []
const originalError = console.error
console.error = (...args) => { errors.push(args.map(String).join(' ')); originalError(...args) }

const defs = new Map()
const cleanups = []
const ctx = {
  tools: { register (def) { defs.set(def.name, def) } },
  effect (fn) { const c = fn(); if (typeof c === 'function') cleanups.push(c) },
  logger: { info () {}, warn () {}, error () {} },
}

const waitFor = async (fn, ms = 5000) => {
  const start = Date.now()
  while (Date.now() - start < ms) {
    if (fn()) return true
    await new Promise((r) => setTimeout(r, 50))
  }
  return false
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

let passed = 0
const check = async (label, fn) => {
  try { await fn(); passed++; console.log('ok   ' + label) }
  catch (e) { console.log('FAIL ' + label + '\n     ' + e.message); process.exitCode = 1 }
}

let seq = 0
function makePkg (name, version = '1.0.0') {
  const dir = path.join(tmp, 'pkgs', name + '-' + (++seq))
  fs.mkdirSync(dir, { recursive: true })
  const tool = name.replace(/[^a-z0-9]+/gi, '_') + '_echo'
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name, version, type: 'module' }, null, 2))
  fs.writeFileSync(path.join(dir, 'index.mjs'), [
    'export async function apply (ctx) {',
    '  ctx.tools.register({',
    '    name: ' + JSON.stringify(tool) + ',',
    "    description: 'gate fixture',",
    "    parameters: { type: 'object', properties: {} },",
    '    async execute () { return { pluginId: ctx.aegis.pluginId } },',
    '  })',
    '}',
    '',
  ].join('\n'))
  return { name, dir, file: path.join(dir, 'index.mjs'), tool, version, hash: contentHash(dir) }
}

function allow (pkg, overrides = {}) {
  const policy = loadPolicy()
  grant(policy, overrides.name ?? pkg.name, {
    version: overrides.version ?? pkg.version,
    hash: overrides.hash ?? pkg.hash,
    caps: [],
  })
  if (overrides.decision) policy.plugins[overrides.name ?? pkg.name].decision = overrides.decision
  savePolicy(policy)
}

function refusals () {
  try {
    return fs.readFileSync(auditPath(), 'utf8').trim().split('\n')
      .filter(Boolean).map((line) => JSON.parse(line)).filter((rec) => rec.event === 'cell-refused')
  } catch { return [] }
}

const pkgName = (pkg) => pkg.name

// 1. no policy record -> refused, no fork, audit event
const alpha = makePkg('pkg-alpha')
await check('无 policy 记录时拒绝启动（不 fork、审计 cell-refused）', async () => {
  apply(ctx, { cells: [{ pluginPath: alpha.file }], pruneAfterDays: 0 })
  await sleep(600)
  assert.equal(defs.has(alpha.tool), false, 'cell forked without a policy record')
  const rec = refusals().find((r) => r.path === alpha.file)
  assert.ok(rec, 'no cell-refused audit record')
  assert.match(rec.reason, /no policy record/)
  assert.ok(errors.some((line) => line.includes('cell refused') && line.includes(alpha.file)), 'no console.error refusal')
})

// 2. allow with exact hash+version -> fork, package-name identity (not descriptor string)
const beta = makePkg('pkg-beta', '2.3.4')
await check('allow 且 hash/version 匹配时启动，身份取包名而非配置字符串', async () => {
  allow(beta)
  apply(ctx, { cells: [{ pluginPath: beta.file }], pruneAfterDays: 0 })
  assert.ok(await waitFor(() => defs.has(beta.tool)), 'cell did not start')
  const out = await defs.get(beta.tool).execute({})
  assert.equal(out.pluginId, 'pkg-beta')
})

// 3. content hash mismatch
const gamma = makePkg('pkg-gamma')
await check('内容 hash 不匹配时拒绝启动', async () => {
  allow(gamma, { hash: '0'.repeat(64) })
  apply(ctx, { cells: [{ pluginPath: gamma.file }], pruneAfterDays: 0 })
  await sleep(500)
  assert.equal(defs.has(gamma.tool), false, 'cell forked with a stale content hash')
  const rec = refusals().find((r) => r.path === gamma.file)
  assert.ok(rec && /content hash mismatch/.test(rec.reason), JSON.stringify(rec))
})

// 4. version mismatch
const delta = makePkg('pkg-delta', '1.2.3')
await check('version 不匹配时拒绝启动', async () => {
  allow(delta, { version: '9.9.9' })
  apply(ctx, { cells: [{ pluginPath: delta.file }], pruneAfterDays: 0 })
  await sleep(500)
  assert.equal(defs.has(delta.tool), false, 'cell forked with a stale version')
  const rec = refusals().find((r) => r.path === delta.file)
  assert.ok(rec && /version mismatch/.test(rec.reason), JSON.stringify(rec))
})

// 5. deny decision never forks
const epsilon = makePkg('pkg-epsilon')
await check('decision=deny 时拒绝启动', async () => {
  allow(epsilon, { decision: 'deny' })
  apply(ctx, { cells: [{ pluginPath: epsilon.file }], pruneAfterDays: 0 })
  await sleep(500)
  assert.equal(defs.has(epsilon.tool), false, 'deny cell forked')
  const rec = refusals().find((r) => r.path === epsilon.file)
  assert.ok(rec && /decision=deny/.test(rec.reason), JSON.stringify(rec))
})

// 6. spoofed descriptor.pluginId
const zeta = makePkg('pkg-zeta')
await check('descriptor.pluginId 与包名不一致时拒绝（防身份伪造）', async () => {
  allow(zeta)
  apply(ctx, { cells: [{ pluginPath: zeta.file, pluginId: 'fixture' }], pruneAfterDays: 0 })
  await sleep(500)
  assert.equal(defs.has(zeta.tool), false, 'spoofed pluginId cell forked')
  const rec = refusals().find((r) => r.path === zeta.file)
  assert.ok(rec && /pluginId does not match package name/.test(rec.reason), JSON.stringify(rec))
})

// 7. fixture without package.json: production refuses, testMode allows with test:<basename>
const fixtureDir = path.join(tmp, 'fixtures')
fs.mkdirSync(fixtureDir, { recursive: true })
const fixtureFile = path.join(fixtureDir, 'fixture-echo.mjs')
fs.writeFileSync(fixtureFile, [
  'export async function apply (ctx) {',
  '  ctx.tools.register({',
  "    name: 'fixture_echo',",
  "    description: 'no package.json fixture',",
  "    parameters: { type: 'object', properties: {} },",
  '    async execute () { return { pluginId: ctx.aegis.pluginId } },',
  '  })',
  '}',
  '',
].join('\n'))
const deniedFile = path.join(fixtureDir, 'fixture-denied.mjs')
fs.writeFileSync(deniedFile, [
  'export async function apply (ctx) {',
  '  ctx.tools.register({',
  "    name: 'fixture_denied_echo',",
  "    description: 'must be refused without testMode',",
  "    parameters: { type: 'object', properties: {} },",
  '    async execute () { return {} },',
  '  })',
  '}',
  '',
].join('\n'))

await check('无 package.json 且未开 testMode 时拒绝启动', async () => {
  apply(ctx, { cells: [{ pluginPath: deniedFile }], pruneAfterDays: 0 })
  await sleep(500)
  assert.equal(defs.has('fixture_denied_echo'), false, 'fixture forked without testMode')
  const rec = refusals().find((r) => r.path === deniedFile)
  assert.ok(rec && /no package.json/.test(rec.reason), JSON.stringify(rec))
})

await check('testMode 显式放行 fixture，id 为 test:<basename>', async () => {
  apply(ctx, { cells: [{ pluginPath: fixtureFile, pluginId: 'anything' }], testMode: true, pruneAfterDays: 0 })
  assert.ok(await waitFor(() => defs.has('fixture_echo')), 'testMode fixture did not start')
  const out = await defs.get('fixture_echo').execute({})
  assert.equal(out.pluginId, 'test:fixture-echo')
})

await check('audit 记录全部拒绝原因', async () => {
  const rows = refusals()
  assert.ok(rows.length >= 5, 'expected at least 5 refusal records, got ' + rows.length)
  for (const row of rows) {
    assert.equal(typeof row.reason, 'string')
    assert.equal(row.event, 'cell-refused')
  }
})

// L8: config.testMode alone must not open the gate; the host env must opt in too.
const l8Dir = path.join(tmp, 'fixtures-l8')
fs.mkdirSync(l8Dir, { recursive: true })
const l8File = path.join(l8Dir, 'fixture-l8.mjs')
fs.writeFileSync(l8File, [
  'export async function apply (ctx) {',
  '  ctx.tools.register({',
  "    name: 'fixture_l8_echo',",
  "    description: 'testMode must also require AEGIS_TEST_MODE',",
  "    parameters: { type: 'object', properties: {} },",
  '    async execute () { return {} },',
  '  })',
  '}',
  '',
].join('\\n'))

await check('L8：只有 config.testMode、没有 AEGIS_TEST_MODE 环境变量时拒绝启动', async () => {
  const saved = process.env.AEGIS_TEST_MODE
  delete process.env.AEGIS_TEST_MODE
  try {
    apply(ctx, { cells: [{ pluginPath: l8File }], testMode: true, pruneAfterDays: 0 })
    await sleep(500)
    assert.equal(defs.has('fixture_l8_echo'), false, 'config.testMode alone forked the cell')
    const rec = refusals().find((r) => r.path === l8File)
    assert.ok(rec && /AEGIS_TEST_MODE/.test(rec.reason), JSON.stringify(rec))
  } finally {
    process.env.AEGIS_TEST_MODE = saved
  }
})

// S1: reparse point / hardlink inside the read root must refuse the fork.
await check('S1：pluginDir 内 junction 被拒绝', async () => {
  const pkg = makePkg('pkg-junction')
  const outside = path.join(tmp, 'junction-target')
  fs.mkdirSync(outside, { recursive: true })
  fs.writeFileSync(path.join(outside, 'secret.txt'), 'OUTSIDE')
  fs.symlinkSync(outside, path.join(pkg.dir, 'linked'), 'junction')
  allow(pkg, { hash: contentHash(pkg.dir) })
  apply(ctx, { cells: [{ pluginPath: pkg.file }], pruneAfterDays: 0 })
  await sleep(500)
  assert.equal(defs.has(pkg.tool), false, 'cell with junction forked')
  const rec = refusals().find((r) => r.path === pkg.file)
  assert.ok(rec && /reparse point/.test(rec.reason), JSON.stringify(rec))
  assert.equal(rec.kind, 'reparse-point')
})

await check('S1：pluginDir 内 hardlink 被拒绝', async () => {
  const pkg = makePkg('pkg-hardlink')
  const outside = path.join(tmp, 'hardlink-secret.txt')
  fs.writeFileSync(outside, 'HARDLINK-SECRET')
  fs.linkSync(outside, path.join(pkg.dir, 'linked-secret.txt'))
  allow(pkg, { hash: contentHash(pkg.dir) })
  apply(ctx, { cells: [{ pluginPath: pkg.file }], pruneAfterDays: 0 })
  await sleep(500)
  assert.equal(defs.has(pkg.tool), false, 'cell with hardlink forked')
  const rec = refusals().find((r) => r.path === pkg.file)
  assert.ok(rec && /hardlink/.test(rec.reason), JSON.stringify(rec))
  assert.equal(rec.kind, 'hardlink')
})

console.error = originalError
for (const c of cleanups) c()
console.log('\n' + passed + ' checks passed')
setTimeout(() => { fs.rmSync(tmp, { recursive: true, force: true }); process.exit(process.exitCode ?? 0) }, 300)
