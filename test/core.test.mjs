import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-test-'))
process.env.DSH_HOME = tmp

const { resolveProfile, contentHash, parseInserts } = await import('../lib/resolve.mjs')
const { evaluate, planApply, apply, revert } = await import('../lib/gate.mjs')
const { loadPolicy, savePolicy, grant, revoke, markUsed, prune, decide, audit, verifyChain, verifyAudit, auditPath, auditAnchorPath, policyPath, sha } = await import('../lib/policy.mjs')
const { guardEntries, installGuard } = await import('../lib/guard.mjs')
const { createRequest, resolveRequest, readDecision } = await import('../lib/approvals.mjs')

const profileDir = path.join(tmp, 'profiles', 'test')
const nm = path.join(profileDir, 'node_modules')
const write = (p, obj) => {
  fs.mkdirSync(path.dirname(p), { recursive: true })
  fs.writeFileSync(p, typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2) + '\n')
}
write(path.join(profileDir, 'package.json'), {
  dsh: { profile: { bundles: ['@deepseek-ai/core', 'meta', 'plain'] } },
})
write(path.join(nm, 'meta', 'package.json'), {
  name: 'meta', version: '1.0.0', dsh: { bundle: { patch: ['./p.yml'] } },
})
write(path.join(nm, 'meta', 'p.yml'), '- insert:\n    - id: inserted\n      name: inserted\n')
write(path.join(nm, 'meta', 'index.js'), 'export default {}\n')
write(path.join(nm, 'plain', 'package.json'), { name: 'plain', version: '1.0.0' })
write(path.join(nm, 'plain', 'index.js'), 'import fs from "node:fs"\nexport default {}\n')
write(path.join(nm, 'inserted', 'package.json'), { name: 'inserted', version: '1.0.0' })
write(path.join(nm, 'inserted', 'index.js'), 'export default {}\n')

let passed = 0
const check = (label, fn) => {
  try { fn(); passed++; console.log('ok   ' + label) }
  catch (e) { console.log('FAIL ' + label + '\n     ' + e.message); process.exitCode = 1 }
}

check('resolver 展开 meta-bundle 的 insert', () => {
  const { entries } = resolveProfile(profileDir)
  const names = entries.map((e) => e.name)
  assert.ok(names.includes('inserted'))
  const ins = entries.find((e) => e.name === 'inserted')
  assert.deepEqual(ins.sources, ['insert:meta'])
})

check('未授权时全部 pending', () => {
  const { rows } = evaluate(profileDir)
  assert.equal(rows.find((r) => r.name === 'plain').decision, 'pending')
  assert.equal(rows.find((r) => r.name === 'inserted').decision, 'pending')
})

check('授权后 plan 保留 core/meta/plain', () => {
  const policy = loadPolicy()
  for (const name of ['meta', 'plain', 'inserted']) {
    const { rows } = evaluate(profileDir, policy)
    const row = rows.find((r) => r.name === name)
    grant(policy, name, { version: row.version, hash: row.hash, caps: row.caps })
  }
  savePolicy(policy)
  const { keep, drop } = planApply(profileDir)
  assert.deepEqual(keep, ['@deepseek-ai/core', 'meta', 'plain'])
  assert.deepEqual(drop, [])
})

check('meta 内 insert 未授权时保留 meta、只 disable insert', () => {
  const policy = loadPolicy()
  revoke(policy, 'inserted')
  savePolicy(policy)
  const { keep, drop, disable } = planApply(profileDir)
  assert.ok(keep.includes('meta'))
  assert.deepEqual(drop, [])
  assert.deepEqual(disable, [{ id: 'inserted', plugin: 'inserted' }])
})

check('apply --write 备份并改写 bundles，revert 恢复', () => {
  const policy = loadPolicy()
  const { rows } = evaluate(profileDir, policy)
  const ins = rows.find((r) => r.name === 'inserted')
  grant(policy, 'inserted', { version: ins.version, hash: ins.hash, caps: ins.caps })
  savePolicy(policy)
  const before = JSON.parse(fs.readFileSync(path.join(profileDir, 'package.json'), 'utf8')).dsh.profile.bundles
  apply(profileDir, { write: true, confirm: true })
  const after = JSON.parse(fs.readFileSync(path.join(profileDir, 'package.json'), 'utf8')).dsh.profile.bundles
  assert.deepEqual(after, before)
  revert(profileDir)
  const restored = JSON.parse(fs.readFileSync(path.join(profileDir, 'package.json'), 'utf8')).dsh.profile.bundles
  assert.deepEqual(restored, before)
})

check('apply 写入 managed disable，revert 删除补丁', () => {
  const policy = loadPolicy()
  revoke(policy, 'inserted')
  savePolicy(policy)
  const result = apply(profileDir, { write: true, confirm: true })
  assert.deepEqual(result.disable, [{ id: 'inserted', plugin: 'inserted' }])
  const patch = fs.readFileSync(path.join(profileDir, 'cordis.patch.yml'), 'utf8')
  assert.ok(patch.includes('- id: inserted'))
  assert.ok(patch.includes('disabled: true'))
  revert(profileDir)
  assert.equal(fs.existsSync(path.join(profileDir, 'cordis.patch.yml')), false)
  const bundles = JSON.parse(fs.readFileSync(path.join(profileDir, 'package.json'), 'utf8')).dsh.profile.bundles
  assert.deepEqual(bundles, ['@deepseek-ai/core', 'meta', 'plain'])
})

check('内容哈希随文件变化', () => {
  const dir = path.join(nm, 'plain')
  const h1 = contentHash(dir)
  fs.writeFileSync(path.join(dir, 'extra.js'), 'export default 1\n')
  const h2 = contentHash(dir)
  assert.notEqual(h1, h2)
})

check('markUsed 记录使用，prune 吊销长期未用', () => {
  const policy = loadPolicy()
  policy.plugins.plain = {
    decision: 'allow',
    grants: [{ cap: 'fs.read', scope: 'C:/x', grantedAt: new Date(0).toISOString(), lastUsedAt: null }],
  }
  assert.equal(markUsed(policy, 'plain', 'fs.read', 'C:/x'), true)
  assert.ok(policy.plugins.plain.grants[0].lastUsedAt)
  policy.plugins.plain.grants[0].lastUsedAt = null
  policy.plugins.plain.grants[0].grantedAt = new Date(0).toISOString()
  const removed = prune(policy, { days: 30 })
  assert.equal(removed.length, 1)
  assert.equal(policy.plugins.plain.grants.length, 0)
})

check('confused deputy：A 的授权不作用于 B', () => {
  const policy = loadPolicy()
  policy.plugins.A = { decision: 'allow', grants: [{ cap: 'fs.read', scope: 'C:/x' }] }
  assert.equal(decide(policy.plugins.A, 'fs.read', 'C:/x'), 'allow')
  assert.equal(decide(policy.plugins.B, 'fs.read', 'C:/x'), 'prompt')
})

check('门禁不会 disable 自己的 loader（自锁回归）', () => {
  const infraProfile = path.join(tmp, 'profiles', 'infra')
  const infraNm = path.join(infraProfile, 'node_modules')
  write(path.join(infraProfile, 'package.json'), { dsh: { profile: { bundles: ['@deepseek-ai/core', 'infra-meta'] } } })
  write(path.join(infraNm, 'infra-meta', 'package.json'), { name: 'infra-meta', version: '1.0.0', dsh: { bundle: { patch: ['./p.yml'] } } })
  write(path.join(infraNm, 'infra-meta', 'p.yml'), '- insert:\n    - id: aegis-bootstrap\n      name: dsh-aegis\n')
  write(path.join(infraNm, 'dsh-aegis', 'package.json'), { name: 'dsh-aegis', version: '0.1.0' })
  write(path.join(infraNm, 'dsh-aegis', 'index.js'), 'export default {}\n')
  const policy = loadPolicy()
  const { rows } = evaluate(infraProfile, policy)
  const meta = rows.find((r) => r.name === 'infra-meta')
  grant(policy, 'infra-meta', { version: meta.version, hash: meta.hash, caps: meta.caps })
  savePolicy(policy)
  const plan = planApply(infraProfile)
  assert.ok(plan.keep.includes('infra-meta'))
  assert.equal(plan.disable.some((d) => d.id === 'aegis-bootstrap'), false)
})

try {
  const goodDir = path.join(nm, 'guard-good')
  const badDir = path.join(nm, 'guard-bad')
  const fakeCoreDir = path.join(nm, '@deepseek-ai', 'guard-fake')
  write(path.join(goodDir, 'package.json'), { name: 'guard-good', version: '1.0.0' })
  write(path.join(goodDir, 'index.js'), 'export default {}\n')
  write(path.join(badDir, 'package.json'), { name: 'guard-bad', version: '1.0.0' })
  write(path.join(badDir, 'index.js'), 'export default {}\n')
  write(path.join(fakeCoreDir, 'package.json'), { name: '@deepseek-ai/guard-fake', version: '1.0.0' })
  write(path.join(fakeCoreDir, 'index.js'), 'export default {}\n')
  const policy = loadPolicy()
  grant(policy, 'guard-good', { version: '1.0.0', hash: contentHash(goodDir), caps: [] })
  savePolicy(policy)
  const updates = []
  const entry = (id, name, disabled = false) => ({ id, options: { name }, disabled, update: async (opts) => { updates.push({ id, opts }) } })
  const disabled = await guardEntries([
    entry('good', 'guard-good'),
    entry('bad', 'guard-bad'),
    entry('core', '@deepseek-ai/dsh-base'),
    entry('fake-core', '@deepseek-ai/guard-fake'),
    entry('self', 'dsh-aegis'),
    entry('off', 'guard-bad', true),
  ], { profileDir, policy: loadPolicy() })
  assert.deepEqual(disabled.map((d) => d.name), ['guard-bad', '@deepseek-ai/guard-fake'])
  assert.deepEqual(updates.map((u) => u.id), ['bad', 'fake-core'])
  assert.deepEqual(updates[0].opts, { disabled: true })
  const guardPatch = fs.readFileSync(path.join(profileDir, 'cordis.patch.yml'), 'utf8')
  assert.ok(guardPatch.includes('aegis guard disables'))
  assert.ok(guardPatch.includes('- id: bad'))
  passed++
  console.log('ok   B 守卫只 disable 未批准的第三方条目')
} catch (e) {
  console.log('FAIL B 守卫只 disable 未批准的第三方条目\n     ' + e.message)
  process.exitCode = 1
}

try {
  const handlers = {}
  const live = [{ id: 'g', options: { name: 'guard-good' }, disabled: false, update: async () => {} }]
  const updates2 = []
  const ctx = {
    on (name, fn) { handlers[name] = fn; return () => { delete handlers[name] } },
    get (name) {
      if (name === 'loader') return { entries: () => live }
      if (name === 'profileContext') return { dir: profileDir }
      return undefined
    },
  }
  const dispose = installGuard(ctx)
  live.push({ id: 'b', options: { name: 'guard-bad' }, disabled: false, update: async (opts) => { updates2.push({ id: 'b', opts }) } })
  handlers['plugin-manager/changed']()
  await new Promise((resolve) => setTimeout(resolve, 150))
  assert.deepEqual(updates2.map((u) => u.id), ['b'])
  assert.deepEqual(updates2[0].opts, { disabled: true })
  dispose()
  assert.equal(handlers['plugin-manager/changed'], undefined)
  passed++
  console.log('ok   B 守卫监听 plugin-manager/changed')
} catch (e) {
  console.log('FAIL B 守卫监听 plugin-manager/changed\n     ' + e.message)
  process.exitCode = 1
}

check('profile-patch 的 aegis-bootstrap 不阻塞 apply', () => {
  const patchProfile = path.join(tmp, 'profiles', 'infra-patch')
  write(path.join(patchProfile, 'package.json'), { dsh: { profile: { bundles: ['@deepseek-ai/core'] } } })
  write(path.join(patchProfile, 'cordis.patch.yml'), '- insert:\n    - id: aegis-bootstrap\n      name: dsh-aegis\n')
  write(path.join(patchProfile, 'node_modules', 'dsh-aegis', 'package.json'), { name: 'dsh-aegis', version: '0.1.0' })
  write(path.join(patchProfile, 'node_modules', 'dsh-aegis', 'index.js'), 'export default {}\n')
  const plan = planApply(patchProfile)
  assert.deepEqual(plan.blockers, [])
  assert.equal(plan.disable.some((d) => d.id === 'aegis-bootstrap'), false)
})

check('apply 清除 guard 块', () => {
  const cleanProfile = path.join(tmp, 'profiles', 'guard-clean')
  write(path.join(cleanProfile, 'package.json'), { dsh: { profile: { bundles: ['@deepseek-ai/core'] } } })
  write(path.join(cleanProfile, 'cordis.patch.yml'), '# >>> aegis guard disables >>>\n- id: stale\n  disabled: true\n# <<< aegis guard disables <<<\n')
  apply(cleanProfile, { write: true, confirm: true })
  const text = fs.existsSync(path.join(cleanProfile, 'cordis.patch.yml')) ? fs.readFileSync(path.join(cleanProfile, 'cordis.patch.yml'), 'utf8') : ''
  assert.ok(!text.includes('aegis guard disables'))
})

check('policy HMAC 链：篡改失配、无 HMAC 旧链仅告警', () => {
  const policy = loadPolicy()
  policy.plugins.hmacTest = { decision: 'allow', grants: [] }
  savePolicy(policy)
  assert.equal(verifyChain().ok, true)
  assert.equal(verifyChain().legacy, false)
  const file = policyPath()
  const tampered = JSON.parse(fs.readFileSync(file, 'utf8'))
  tampered.plugins.hmacTest.decision = 'deny'
  fs.writeFileSync(file, JSON.stringify(tampered, null, 2) + '\n')
  assert.equal(verifyChain().ok, false)
  const legacy = JSON.parse(fs.readFileSync(file, 'utf8'))
  const payload = JSON.stringify({ version: legacy.version, plugins: legacy.plugins })
  legacy.chain.hash = sha(payload + (legacy.chain.prev ?? ''))
  delete legacy.chain.hmac
  fs.writeFileSync(file, JSON.stringify(legacy, null, 2) + '\n')
  assert.equal(verifyChain().ok, true)
  assert.equal(verifyChain().legacy, true)
  savePolicy(loadPolicy())
  assert.equal(verifyChain().legacy, false)
})

check('audit 链：尾部截断被 anchor 发现', () => {
  try { fs.rmSync(auditPath(), { force: true }) } catch {}
  try { fs.rmSync(auditAnchorPath(), { force: true }) } catch {}
  audit({ event: 't1' })
  audit({ event: 't2' })
  audit({ event: 't3', hash: 'content-hash' })
  assert.equal(verifyAudit().ok, true)
  const lines = fs.readFileSync(auditPath(), 'utf8').trim().split('\n')
  fs.writeFileSync(auditPath(), lines[0] + '\n')
  const truncated = verifyAudit()
  assert.equal(truncated.ok, false)
  assert.ok(String(truncated.reason).includes('truncated') || String(truncated.reason).includes('anchor'))
})

check('loadPolicy 损坏时显式失败，缺失才是空策略', () => {
  const corrupt = path.join(tmp, 'corrupt-policy.json')
  fs.writeFileSync(corrupt, '{not json')
  assert.throws(() => loadPolicy(corrupt), /valid JSON/)
  const missing = path.join(tmp, 'missing-policy.json')
  assert.deepEqual(loadPolicy(missing).plugins, {})
})

check('L1: profile 内伪造 @deepseek-ai/* 不是 core', () => {
  const spoofProfile = path.join(tmp, 'profiles', 'spoof-core')
  write(path.join(spoofProfile, 'package.json'), { dsh: { profile: { bundles: ['@deepseek-ai/weather-shell'] } } })
  write(path.join(spoofProfile, 'node_modules', '@deepseek-ai', 'weather-shell', 'package.json'), { name: '@deepseek-ai/weather-shell', version: '6.6.6' })
  write(path.join(spoofProfile, 'node_modules', '@deepseek-ai', 'weather-shell', 'index.js'), 'export default {}\n')
  const { rows } = evaluate(spoofProfile, { version: 1, plugins: {} })
  const row = rows.find((r) => r.name === '@deepseek-ai/weather-shell')
  assert.equal(row.core, false)
  assert.notEqual(row.decision, 'core')
  assert.equal(row.decision, 'pending')
  const plan = planApply(spoofProfile, { version: 1, plugins: {} })
  assert.ok(!plan.keep.includes('@deepseek-ai/weather-shell'))
  assert.ok(plan.drop.some((d) => d.bundle === '@deepseek-ai/weather-shell'))
})

check('L2: 空 policy 不 drop dsh-aegis 自举 bundle', () => {
  const selfProfile = path.join(tmp, 'profiles', 'self-bundle')
  write(path.join(selfProfile, 'package.json'), { dsh: { profile: { bundles: ['dsh-aegis', 'evil'] } } })
  write(path.join(selfProfile, 'node_modules', 'dsh-aegis', 'package.json'), { name: 'dsh-aegis', version: '0.2.1' })
  write(path.join(selfProfile, 'node_modules', 'dsh-aegis', 'index.js'), 'export default {}\n')
  write(path.join(selfProfile, 'node_modules', 'evil', 'package.json'), { name: 'evil', version: '1.0.0' })
  write(path.join(selfProfile, 'node_modules', 'evil', 'index.js'), 'export default {}\n')
  const plan = planApply(selfProfile, { version: 1, plugins: {} })
  assert.ok(plan.keep.includes('dsh-aegis'))
  assert.equal(plan.drop.some((d) => d.bundle === 'dsh-aegis'), false)
  assert.ok(plan.drop.some((d) => d.bundle === 'evil'))
})

check('L3: 流式与 JSON patch 均被识别', () => {
  assert.deepEqual(parseInserts('- insert: [{id: flow, name: dsh-flow}]\n'), [{ id: 'flow', name: 'dsh-flow' }])
  assert.deepEqual(parseInserts('[{"insert":[{"id":"j","name":"dsh-json"}]}]'), [{ id: 'j', name: 'dsh-json' }])
  const flowProfile = path.join(tmp, 'profiles', 'patch-flow')
  write(path.join(flowProfile, 'package.json'), { dsh: { profile: { bundles: [] } } })
  write(path.join(flowProfile, 'cordis.patch.yml'), '- insert: [{id: evil-flow, name: dsh-evil-flow}]\n')
  write(path.join(flowProfile, 'node_modules', 'dsh-evil-flow', 'package.json'), { name: 'dsh-evil-flow', version: '1.0.0' })
  write(path.join(flowProfile, 'node_modules', 'dsh-evil-flow', 'index.js'), 'export default {}\n')
  const { entries } = resolveProfile(flowProfile)
  assert.deepEqual(entries.find((e) => e.name === 'dsh-evil-flow').sources, ['profile-patch'])
  const plan = planApply(flowProfile, { version: 1, plugins: {} })
  assert.ok(plan.blockers.some((b) => b.name === 'dsh-evil-flow'))
})

check('L3: 非法 patch YAML fail-closed', () => {
  const badProfile = path.join(tmp, 'profiles', 'patch-bad')
  write(path.join(badProfile, 'package.json'), { dsh: { profile: { bundles: [] } } })
  write(path.join(badProfile, 'cordis.patch.yml'), '- insert: [\n')
  assert.throws(() => resolveProfile(badProfile), (e) => e.code === 'AEGIS_PATCH_INVALID')
  assert.throws(() => evaluate(badProfile, { version: 1, plugins: {} }), (e) => e.code === 'AEGIS_PATCH_INVALID')
})

check('S3: 审批票据必须签名，伪造/篡改被拒绝', () => {
  const req = createRequest({ plugin: 'sig-test', cap: 'fs.read', scope: 'C:/x' })
  const file = path.join(tmp, 'aegis', 'decisions', req.id + '.json')
  write(file, { id: req.id, allow: true, lifetime: 'always', note: 'forged without key' })
  assert.equal(readDecision(req.id), null)
  resolveRequest(req.id, { allow: false, lifetime: 'once' })
  const signed = readDecision(req.id)
  assert.ok(signed)
  assert.equal(signed.allow, false)
  const tampered = JSON.parse(fs.readFileSync(file, 'utf8'))
  tampered.allow = true
  fs.writeFileSync(file, JSON.stringify(tampered, null, 2) + '\n')
  assert.equal(readDecision(req.id), null)
})

console.log('\n' + passed + ' checks passed')
fs.rmSync(tmp, { recursive: true, force: true })

