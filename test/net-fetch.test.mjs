import assert from 'node:assert/strict'
import { fetchWithScope, isPrivateHostname, MAX_REDIRECTS } from '../lib/net-fetch.mjs'

let passed = 0
const check = async (label, fn) => {
  try { await fn(); passed++; console.log('ok   ' + label) }
  catch (e) { console.log('FAIL ' + label + '\n     ' + e.message); process.exitCode = 1 }
}
const denied = (fn, pattern) => assert.rejects(fn, (error) => {
  assert.equal(error.code, 'EACCES_PERMISSION')
  assert.match(error.message, pattern)
  return true
})

await check('同 scope 的相对重定向被手动跟随（不自动 follow）', async () => {
  const calls = []
  const fetchImpl = async (url, init) => {
    calls.push({ url, redirect: init.redirect })
    if (url === 'http://api.example/v1/start') return new Response(null, { status: 302, headers: { location: '/v1/final' } })
    return new Response('OK', { status: 200, headers: { 'content-type': 'text/plain' } })
  }
  const r = await fetchWithScope('http://api.example/v1/start', { scope: 'http://api.example/v1', fetchImpl })
  assert.equal(r.status, 200)
  assert.equal(r.body, 'OK')
  assert.equal(r.finalUrl, 'http://api.example/v1/final')
  assert.equal(r.redirects.length, 1)
  assert.equal(calls.length, 2)
  assert.ok(calls.every((c) => c.redirect === 'manual'), 'fetch must use redirect:manual')
})

await check('跨 scope（跨主机）重定向被拒绝', async () => {
  const fetchImpl = async () => new Response(null, { status: 302, headers: { location: 'http://other.example/internal' } })
  await denied(() => fetchWithScope('http://api.example/v1/start', { scope: 'http://api.example/v1', fetchImpl }), /out of scope/)
})

await check('跨端口（同主机不同 scope）重定向被拒绝', async () => {
  const fetchImpl = async () => new Response(null, { status: 302, headers: { location: 'http://api.example:9999/internal' } })
  await denied(() => fetchWithScope('http://api.example/v1/start', { scope: 'http://api.example/v1', fetchImpl }), /out of scope/)
})

await check('公网 -> 回环私网重定向被拒绝（scope=* 也不行）', async () => {
  const fetchImpl = async () => new Response(null, { status: 302, headers: { location: 'http://127.0.0.1:47812/state' } })
  await denied(() => fetchWithScope('https://public.example/a', { scope: '*', fetchImpl }), /private network/)
})

await check('scope 显式就是私网主机时，私网内跳转允许', async () => {
  const fetchImpl = async (url) => url.endsWith('/start')
    ? new Response(null, { status: 302, headers: { location: '/final' } })
    : new Response('LOOPBACK', { status: 200 })
  const r = await fetchWithScope('https://127.0.0.1:8443/start', { scope: 'https://127.0.0.1:8443/', fetchImpl })
  assert.equal(r.body, 'LOOPBACK')
  assert.equal(r.finalUrl, 'https://127.0.0.1:8443/final')
})

await check('重定向最多 5 跳，超出拒绝', async () => {
  const calls = []
  const fetchImpl = async (url) => {
    calls.push(url)
    return new Response(null, { status: 302, headers: { location: '/v1/next' } })
  }
  await denied(() => fetchWithScope('http://api.example/v1/start', { scope: 'http://api.example/v1', fetchImpl }), /too many redirects/)
  assert.equal(calls.length, MAX_REDIRECTS + 1, 'expected ' + (MAX_REDIRECTS + 1) + ' requests, got ' + calls.length)
})

await check('非 http(s) 重定向目标被拒绝', async () => {
  const fetchImpl = async () => new Response(null, { status: 302, headers: { location: 'file:///C:/Windows/win.ini' } })
  await denied(() => fetchWithScope('https://public.example/a', { scope: '*', fetchImpl }), /out of scope|protocol/)
})

await check('isPrivateHostname 覆盖回环/私网/链路本地', async () => {
  for (const host of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254', 'localhost', '::1', '[::1]']) {
    assert.equal(isPrivateHostname(host), true, host)
  }
  for (const host of ['example.com', '8.8.8.8', '1.1.1.1']) {
    assert.equal(isPrivateHostname(host), false, host)
  }
})

console.log('\n' + passed + ' checks passed')