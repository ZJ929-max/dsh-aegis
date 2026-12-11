import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-doctor-'))
process.env.DSH_HOME = tmp
const { doctor } = await import('../lib/doctor.mjs')

const profileDir = path.join(tmp, 'profiles', 'probe')
const nm = path.join(profileDir, 'node_modules')
const write = (file, body) => {
  fs.mkdirSync(path.dirname(file), { recursive: true })
  fs.writeFileSync(file, typeof body === 'string' ? body : JSON.stringify(body, null, 2) + '\n')
}
write(path.join(profileDir, 'package.json'), { dsh: { profile: { bundles: ['@deepseek-ai/core'] } } })
write(path.join(profileDir, 'cordis.patch.yml'), '[]\n')

let passed = 0
const check = (label, fn) => {
  try { fn(); passed++; console.log('ok   ' + label) }
  catch (e) { console.log('FAIL ' + label + '\n     ' + e.message); process.exitCode = 1 }
}

check('没有 dsh-aegis 入口时 INACTIVE', () => {
  const out = doctor('probe')
  assert.equal(out.enforcement.status, 'INACTIVE')
  assert.ok(out.enforcement.reasons.some((r) => r.includes('no dsh-aegis entry')))
})

write(path.join(profileDir, 'cordis.patch.yml'), '- insert:\n    - id: aegis-bootstrap\n      name: dsh-aegis\n')
write(path.join(nm, 'dsh-aegis', 'package.json'), { name: 'dsh-aegis', version: '0.1.0' })
write(path.join(nm, 'dsh-aegis', 'index.js'), 'export default {}\n')

check('有入口但 state server 未运行时 INACTIVE', () => {
  const out = doctor('probe')
  assert.equal(out.enforcement.status, 'INACTIVE')
  assert.ok(out.enforcement.entrySources.includes('profile-patch'))
  assert.ok(out.enforcement.reasons.some((r) => r.includes('state server not running')))
})

write(path.join(tmp, 'aegis', 'runtime', 'state-' + process.pid + '.json'), {
  pid: process.pid,
  port: 47812,
  url: 'http://127.0.0.1:47812/?token=test',
  startedAt: new Date().toISOString(),
})

check('入口 + 活 state server 时 ACTIVE', () => {
  const out = doctor('probe')
  assert.equal(out.enforcement.status, 'ACTIVE')
  assert.equal(out.enforcement.stateServer.running, true)
  assert.equal(out.enforcement.stateServer.pid, process.pid)
})

fs.appendFileSync(path.join(profileDir, 'cordis.patch.yml'), '- id: aegis-bootstrap\n  disabled: true\n')

check('patch 显式 disable 时 INACTIVE 且给出层名', () => {
  const out = doctor('probe')
  assert.equal(out.enforcement.status, 'INACTIVE')
  assert.ok(out.enforcement.disabledBy.includes('profile'))
  assert.ok(out.enforcement.reasons.some((r) => r.includes('disabled by profile')))
})

fs.rmSync(path.join(nm, 'dsh-aegis'), { recursive: true, force: true })

check('包目录缺失时伪造 runtime 不能 ACTIVE', () => {
  const out = doctor('probe')
  assert.equal(out.enforcement.status, 'INACTIVE')
  assert.ok(out.enforcement.reasons.some((r) => r.includes('no dsh-aegis entry')))
})

console.log('\n' + passed + ' checks passed')
fs.rmSync(tmp, { recursive: true, force: true })
