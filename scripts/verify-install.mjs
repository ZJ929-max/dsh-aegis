#!/usr/bin/env node
// Verify that the installed dsh-aegis matches the repo's declared package files
// and that the profile actually enables it. Dev tool, not shipped.
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(here, '..')
const args = process.argv.slice(2)
const profileArg = args.indexOf('--profile')
const profile = profileArg >= 0 ? args[profileArg + 1] : 'desktop'
const home = process.env.DSH_HOME && process.env.DSH_HOME.trim() !== '' ? process.env.DSH_HOME : path.join(os.homedir(), '.dsh')
const profileDir = path.join(home, 'profiles', profile)
const installedDir = path.join(profileDir, 'node_modules', 'dsh-aegis')

function readJson (file) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')) } catch { return null }
}

function hashFile (file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex')
}

function walk (root, rel = '', out = []) {
  let entries = []
  try { entries = fs.readdirSync(path.join(root, rel), { withFileTypes: true }) } catch { return out }
  for (const entry of entries) {
    const next = path.join(rel, entry.name)
    if (entry.isDirectory()) walk(root, next, out)
    else if (entry.isFile()) out.push(next.replace(/\\/g, '/'))
  }
  return out
}

const repoPkg = readJson(path.join(repoRoot, 'package.json'))
const installedPkg = readJson(path.join(installedDir, 'package.json'))
const declared = Array.isArray(repoPkg?.files) ? repoPkg.files : []
const expected = []
for (const entry of declared) {
  const full = path.join(repoRoot, entry)
  if (!fs.existsSync(full)) continue
  const stat = fs.statSync(full)
  if (stat.isDirectory()) for (const rel of walk(repoRoot, entry)) expected.push(rel)
  else expected.push(entry.replace(/\\/g, '/'))
}
expected.push('package.json')
const unique = [...new Set(expected)].sort()

const missing = []
const drift = []
for (const rel of unique) {
  const source = path.join(repoRoot, rel)
  const target = path.join(installedDir, rel)
  if (!fs.existsSync(source)) { missing.push(rel + ' (source)'); continue }
  if (!fs.existsSync(target)) { missing.push(rel); continue }
  if (hashFile(source) !== hashFile(target)) drift.push(rel)
}

const profilePkg = readJson(path.join(profileDir, 'package.json'))
const dependency = profilePkg?.dependencies?.['dsh-aegis'] ?? null
const bundles = profilePkg?.dsh?.profile?.bundles ?? []
let patchText = ''
try { patchText = fs.readFileSync(path.join(profileDir, 'cordis.patch.yml'), 'utf8') } catch {}
const patchLines = patchText.split(/\r?\n/)
let patchInsert = false
for (let i = 0; i < patchLines.length; i++) {
  if (!/^\s*-\s*id:\s*['\"]?aegis-bootstrap/.test(patchLines[i])) continue
  let disabled = false
  for (let j = i + 1; j < Math.min(i + 16, patchLines.length); j++) {
    if (/^\s*-\s*(id|insert):/.test(patchLines[j])) break
    if (/^\s*disabled:\s*true\b/.test(patchLines[j])) disabled = true
  }
  if (!disabled) patchInsert = true
}
const bundleEnabled = bundles.includes('dsh-aegis') || patchInsert
const link = (() => {
  try { return fs.realpathSync(installedDir) !== installedDir ? 'junction' : 'directory' } catch { return 'missing' }
})()

const result = {
  ok: fs.existsSync(installedDir) && missing.length === 0 && drift.length === 0 && bundleEnabled,
  profile,
  profileDir,
  installed: link,
  repoVersion: repoPkg?.version ?? null,
  installedVersion: installedPkg?.version ?? null,
  filesChecked: unique.length,
  missing,
  drift,
  dependency,
  bundles,
  patchInsert,
  bundleEnabled,
}
console.log(JSON.stringify(result, null, 2))
process.exit(result.ok ? 0 : 1)
