import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const { scopeMatches, normalizeRequest, canonicalPath } = await import('../lib/capabilities.mjs')
const { decide, markUsed } = await import('../lib/policy.mjs')
const { contentHash, walkCode } = await import('../lib/resolve.mjs')

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-scope-'))
let passed = 0
let skipped = 0
const check = (label, fn) => {
  try { fn(); passed++; console.log('ok   ' + label) }
  catch (e) { console.log('FAIL ' + label + '\n     ' + e.message); process.exitCode = 1 }
}
const skip = (label, why) => { skipped++; console.log('skip ' + label + ' (' + why + ')') }

try {
  const root = path.join(tmp, 'root')
  const secretDir = path.join(tmp, 'secret')
  fs.mkdirSync(root, { recursive: true })
  fs.mkdirSync(secretDir, { recursive: true })
  const secret = path.join(secretDir, 'secret.txt')
  const inside = path.join(root, 'a.txt')
  fs.writeFileSync(secret, 'top secret')
  fs.writeFileSync(inside, 'ok')

  check('fs: 授权根内文件允许', () => {
    assert.equal(scopeMatches(root, inside, 'fs.read'), true)
    assert.equal(scopeMatches(root, root, 'fs.read'), true)
  })
  check('fs: root/../secret 逃逸被拒', () => {
    assert.equal(scopeMatches(root, path.join(root, '..', 'secret', 'secret.txt'), 'fs.read'), false)
  })
  check('fs: 绝对路径逃逸被拒', () => {
    assert.equal(scopeMatches(root, secret, 'fs.write'), false)
  })
  check('fs: 不存在的路径也能精确匹配', () => {
    const ghost = path.join(tmp, 'ghost-root')
    assert.equal(scopeMatches(ghost, ghost, 'fs.read'), true)
    assert.equal(scopeMatches(ghost, path.join(tmp, 'other', 'x.txt'), 'fs.read'), false)
  })
  check('fs: 授权是文件时只允许精确匹配', () => {
    assert.equal(scopeMatches(inside, inside, 'fs.read'), true)
    assert.equal(scopeMatches(inside, path.join(inside, 'child'), 'fs.read'), false)
    assert.equal(scopeMatches(inside, secret, 'fs.read'), false)
  })

  const link = path.join(root, 'link-out')
  let linked = false
  try { fs.symlinkSync(secretDir, link, 'junction'); linked = true } catch {}
  if (!linked) { try { fs.symlinkSync(secretDir, link, 'dir'); linked = true } catch {} }
  if (linked) {
    check('fs: 根内 symlink 指向外部被拒', () => {
      assert.equal(scopeMatches(root, path.join(link, 'secret.txt'), 'fs.read'), false)
    })
  } else {
    skip('fs: 根内 symlink 指向外部被拒', '当前环境不允许创建目录链接')
  }

  const api = 'https://api.example.com/v1'
  check('net: 同源同路径允许', () => {
    assert.equal(scopeMatches(api, api + '/users', 'net'), true)
  })
  check('net: 主机名大小写不敏感', () => {
    assert.equal(scopeMatches('https://API.Example.com/v1', 'https://api.example.com/v1', 'net'), true)
  })
  check('net: 路径大小写敏感', () => {
    assert.equal(scopeMatches(api, 'https://api.example.com/V1/admin', 'net'), false)
  })
  check('net: 路径按段边界匹配', () => {
    assert.equal(scopeMatches(api, 'https://api.example.com/v1admin', 'net'), false)
  })
  check('net: 有效端口必须精确', () => {
    assert.equal(scopeMatches('https://api.example.com:443/v1', api, 'net'), true)
    assert.equal(scopeMatches('https://api.example.com:8443/v1', api, 'net'), false)
  })
  check('net: 协议必须一致', () => {
    assert.equal(scopeMatches('http://api.example.com/v1', api, 'net'), false)
  })
  check('net: 非法 URL 不匹配', () => {
    assert.equal(scopeMatches(api, 'not a url', 'net'), false)
    assert.equal(scopeMatches(api, 'ftp://api.example.com/v1', 'net'), false)
  })
  check("net: granted='*' 全放行", () => {
    assert.equal(scopeMatches('*', 'https://anything.example/x', 'net'), true)
  })

  check('cap 词表: 未知 cap 直接 deny', () => {
    const rec = { decision: 'allow', grants: [{ cap: 'fs.read|x', scope: 'y' }] }
    assert.equal(decide(rec, 'fs.read|x', 'y'), 'deny')
    assert.equal(normalizeRequest({ cap: 'fs.read|x', scope: 'y' }), null)
  })
  check('cap 词表: markUsed 拒绝未知 cap', () => {
    const policy = { plugins: { p: { decision: 'allow', grants: [{ cap: 'bogus', scope: '*' }] } } }
    assert.equal(markUsed(policy, 'p', 'bogus', '*'), false)
    assert.equal(policy.plugins.p.grants[0].useCount ?? 0, 0)
  })
  check('policy: decide 把 cap 传给 scopeMatches', () => {
    assert.equal(decide({ decision: 'allow', grants: [{ cap: 'fs.read', scope: root }] }, 'fs.read', path.join(root, '..', 'secret', 'secret.txt')), 'prompt')
    assert.equal(decide({ decision: 'allow', grants: [{ cap: 'net', scope: 'https://api.example.com/V1' }] }, 'net', 'https://api.example.com/v1/admin'), 'prompt')
  })

  const pkg = path.join(tmp, 'pkg')
  fs.mkdirSync(pkg, { recursive: true })
  const pkgJson = path.join(pkg, 'package.json')
  fs.writeFileSync(pkgJson, JSON.stringify({ name: 'aegis-hash-fixture', main: './index.mjs' }))
  fs.writeFileSync(path.join(pkg, 'index.mjs'), 'export default 1\n')
  let h = contentHash(pkg)
  check('hash: 改 package.json 改变哈希', () => {
    fs.writeFileSync(pkgJson, JSON.stringify({ name: 'aegis-hash-fixture', main: './node_modules/dep/index.js' }))
    const next = contentHash(pkg)
    assert.notEqual(next, h)
    h = next
  })
  check('hash: 新增 payload.exe 改变哈希', () => {
    fs.writeFileSync(path.join(pkg, 'payload.exe'), Buffer.from([0x4d, 0x5a, 0x01, 0x02]))
    const next = contentHash(pkg)
    assert.notEqual(next, h)
    h = next
  })
  check('hash: 修改二进制 payload.exe 改变哈希', () => {
    fs.writeFileSync(path.join(pkg, 'payload.exe'), Buffer.from([0x4d, 0x5a, 0xff, 0xfe]))
    const next = contentHash(pkg)
    assert.notEqual(next, h)
    h = next
  })
  check('walkCode 仍只返回代码文件（scan 依赖）', () => {
    const names = walkCode(pkg).map((f) => path.basename(f))
    assert.ok(names.includes('index.mjs'))
    assert.ok(!names.includes('package.json'))
    assert.ok(!names.includes('payload.exe'))
  })

  const covered = path.join(tmp, 'hash-covered')
  fs.mkdirSync(covered, { recursive: true })
  fs.writeFileSync(path.join(covered, 'package.json'), JSON.stringify({ name: 'hash-covered', main: './index.mjs' }))
  fs.writeFileSync(path.join(covered, 'index.mjs'), 'export default 1\n')
  const coveredBase = contentHash(covered)
  check('S5: 新增 test/ 文件改变哈希', () => {
    fs.mkdirSync(path.join(covered, 'test'), { recursive: true })
    fs.writeFileSync(path.join(covered, 'test', 'extra.mjs'), 'export default 2\n')
    const next = contentHash(covered)
    assert.notEqual(next, coveredBase)
  })
  check('S5: 新增 docs/ 文件改变哈希', () => {
    const before = contentHash(covered)
    fs.mkdirSync(path.join(covered, 'docs'), { recursive: true })
    fs.writeFileSync(path.join(covered, 'docs', 'run.mjs'), 'export default 3\n')
    const next = contentHash(covered)
    assert.notEqual(next, before)
  })

  const target = path.join(tmp, 'hash-target')
  const linkedPkg = path.join(tmp, 'hash-linked')
  fs.mkdirSync(target, { recursive: true })
  fs.mkdirSync(linkedPkg, { recursive: true })
  fs.writeFileSync(path.join(target, 'payload.js'), 'export default 1\n')
  fs.writeFileSync(path.join(linkedPkg, 'package.json'), JSON.stringify({ name: 'hash-linked', main: './index.mjs' }))
  fs.writeFileSync(path.join(linkedPkg, 'index.mjs'), 'export default 1\n')
  let junction = false
  try { fs.symlinkSync(target, path.join(linkedPkg, 'target-link'), 'junction'); junction = true } catch {}
  if (!junction) { try { fs.symlinkSync(target, path.join(linkedPkg, 'target-link'), 'dir'); junction = true } catch {} }
  if (junction) {
    check('S5: junction 目标内容变化改变哈希', () => {
      const before = contentHash(linkedPkg)
      fs.writeFileSync(path.join(target, 'payload.js'), 'export default 2\n')
      const next = contentHash(linkedPkg)
      assert.notEqual(next, before)
    })
  } else {
    skip('S5: junction 目标内容变化改变哈希', '当前环境不允许创建目录链接')
  }

  check('canonicalPath 已导出且折叠 ..', () => {
    assert.equal(typeof canonicalPath, 'function')
    assert.equal(canonicalPath(path.join(root, '..', 'root', 'a.txt')).toLowerCase(), fs.realpathSync.native(inside).toLowerCase())
  })
} finally {
  fs.rmSync(tmp, { recursive: true, force: true })
}

console.log('\n' + passed + ' checks passed' + (skipped ? ', ' + skipped + ' skipped' : ''))
