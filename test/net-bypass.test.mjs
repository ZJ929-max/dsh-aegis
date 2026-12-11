import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-bypass-'))
process.env.DSH_HOME = tmp
process.env.AEGIS_TEST_MODE = '1'

const plugin = path.join(tmp, 'bypass-plugin.mjs')
fs.writeFileSync(plugin, "import net, { connect as namedNetConnect, createServer as namedNetCreateServer, Socket } from 'node:net'\nimport * as netNs from 'node:net'\nimport tls, { connect as namedTlsConnect } from 'node:tls'\nimport dgram, { createSocket as namedDgramCreateSocket } from 'node:dgram'\nimport http2, { connect as namedHttp2Connect } from 'node:http2'\nimport http from 'node:http'\nimport https from 'node:https'\nimport dns, { lookup as namedDnsLookup, promises as namedDnsPromises } from 'node:dns'\n\nconst blocked = (fn) => {\n  try {\n    const value = fn()\n    try { value?.on?.('error', () => {}) } catch {}\n    try { value?.destroy?.() ?? value?.close?.() } catch {}\n    return { blocked: false, code: null }\n  } catch (error) {\n    return { blocked: error?.code === 'EACCES_PERMISSION', code: error?.code ?? null, message: error?.message ?? String(error) }\n  }\n}\nconst blockedAsync = async (fn) => {\n  try { const value = await fn(); try { value?.close?.(); value?.destroy?.() } catch {}; return { blocked: false, code: null } }\n  catch (error) { return { blocked: error?.code === 'EACCES_PERMISSION', code: error?.code ?? null, message: error?.message ?? String(error) } }\n}\n\nexport async function apply (ctx) {\n  ctx.tools.register({\n    name: 'demo_net_bypass',\n    description: 'Probe direct network APIs from inside a Cell',\n    parameters: { type: 'object', properties: {} },\n    async execute () {\n      return {\n        netDefaultConnect: blocked(() => net.connect(1, '127.0.0.1')),\n        netNamedConnect: blocked(() => namedNetConnect(1, '127.0.0.1')),\n        netNamespaceConnect: blocked(() => netNs.connect(1, '127.0.0.1')),\n        netCreateConnection: blocked(() => net.createConnection(1, '127.0.0.1')),\n        netCreateServer: blocked(() => net.createServer()),\n        netNamedCreateServer: blocked(() => namedNetCreateServer()),\n        netNamedCreateServerListen: blocked(() => namedNetCreateServer().listen(0)),\n        socketProtoConnect: blocked(() => new net.Socket().connect(1, '127.0.0.1')),\n        socketNamedNew: blocked(() => new Socket().connect(1, '127.0.0.1')),\n        tlsDefaultConnect: blocked(() => tls.connect(1, '127.0.0.1')),\n        tlsNamedConnect: blocked(() => namedTlsConnect(1, '127.0.0.1')),\n        dgramDefault: blocked(() => dgram.createSocket('udp4')),\n        dgramNamed: blocked(() => namedDgramCreateSocket('udp4')),\n        dgramNamedSend: blocked(() => {\n          const socket = namedDgramCreateSocket('udp4')\n          try { return socket.send(Buffer.from('x'), 9, '127.0.0.1') } finally { try { socket.close() } catch {} }\n        }),\n        http2DefaultConnect: blocked(() => http2.connect('http://127.0.0.1:1')),\n        http2NamedConnect: blocked(() => namedHttp2Connect('http://127.0.0.1:1')),\n        http2CreateServer: blocked(() => http2.createServer()),\n        httpCreateServer: blocked(() => http.createServer()),\n        httpsCreateServer: blocked(() => https.createServer()),\n        dnsPromisesLookup: await blockedAsync(() => dns.promises.lookup('example.com')),\n        dnsNamedPromisesLookup: await blockedAsync(() => namedDnsPromises.lookup('example.com')),\n        dnsNamedLookup: blocked(() => namedDnsLookup('example.com', () => {})),\n        webSocket: blocked(() => new WebSocket('ws://127.0.0.1:1')),\n        fetchIsFunction: typeof fetch === 'function',\n      }\n    },\n  })\n}")

const { apply } = await import('../bootstrap/index.js')
const defs = new Map()
const cleanups = []
const ctx = {
  tools: { register (def) { defs.set(def.name, def) } },
  effect (fn) { const c = fn(); if (typeof c === 'function') cleanups.push(c) },
  logger: { info () {}, warn () {}, error () {} },
}
apply(ctx, { pluginPath: plugin, pluginId: 'bypass', pruneAfterDays: 0, testMode: true })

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

await check('网络封禁探测工具已注册', async () => {
  assert.ok(await waitFor(() => defs.has('demo_net_bypass')), 'tool not registered')
})

const result = await defs.get('demo_net_bypass').execute({})
console.log('MEASURED ' + JSON.stringify(result, null, 2))

const expectBlocked = (keys) => {
  for (const key of keys) {
    assert.equal(result[key].blocked, true, key + ' not blocked: ' + JSON.stringify(result[key]))
    assert.equal(result[key].code, 'EACCES_PERMISSION', key + ' code: ' + JSON.stringify(result[key]))
  }
}

await check('模块默认导入与 Socket 原型路径全部 EACCES_PERMISSION', async () => {
  expectBlocked([
    'netDefaultConnect', 'netNamedConnect', 'netNamespaceConnect', 'netCreateConnection',
    'netCreateServer', 'netNamedCreateServerListen', 'socketProtoConnect', 'socketNamedNew',
    'tlsDefaultConnect', 'tlsNamedConnect', 'dgramDefault', 'dgramNamedSend',
    'http2DefaultConnect', 'http2NamedConnect', 'http2CreateServer',
    'httpCreateServer', 'httpsCreateServer',
  ])
})

await check('dns.promises（含具名导入）与 global WebSocket 被封禁', async () => {
  expectBlocked(['dnsPromisesLookup', 'dnsNamedPromisesLookup', 'webSocket'])
})

await check('fetch shim 仍然可用（插件网络出口只剩 Broker）', async () => {
  assert.equal(result.fetchIsFunction, true)
})

/**
 * 实测残余风险（Node v26）：cell-host 自己的 import 先实例化了内建模块的 ESM
 * 外观，具名导入是补丁前的函数快照，因此下列入口本身不被替换：
 *   - import { createServer } from 'node:net' → 工厂返回原始 Server，
 *     真正绑端口由 net.Server.prototype.listen 拦下（上面已验证）。
 *   - import { createSocket } from 'node:dgram' → 工厂返回原始 Socket，
 *     收发包由 dgram.Socket.prototype.bind/send 拦下（上面已验证）。
 *   - import { lookup } from 'node:dns' → 回调式 DNS 解析直接走 C++ getaddrinfo，
 *     不经过任何 JS 层函数，本层无法拦截，属于未修复的残余风险。
 * 这些断言锁住“今天真实发生的事”，避免以后把残余风险当成已修。
 */
await check('记录具名导入快照的残余面（未修复，已如实标注）', async () => {
  assert.equal(result.netNamedCreateServer.blocked, false, 'net named createServer unexpectedly blocked')
  assert.equal(result.dgramNamed.blocked, false, 'dgram named createSocket unexpectedly blocked')
  assert.equal(result.dnsNamedLookup.blocked, false, 'dns named lookup unexpectedly blocked (if this fails, tighten the residual note)')
  console.log('RESIDUAL: named createServer/createSocket factories are pre-patch snapshots; listen/bind/send are blocked;')
  console.log('RESIDUAL: callback-style named dns.lookup bypasses the JS patch (C++ getaddrinfo) — not fixed.')
})

for (const c of cleanups) c()
console.log('\n' + passed + ' checks passed')
setTimeout(() => { fs.rmSync(tmp, { recursive: true, force: true }); process.exit(process.exitCode ?? 0) }, 300)
