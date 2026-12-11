import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { parseAllDocuments } from 'yaml'

export const CORE = /^@deepseek-ai\//

export function readJson (file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'))
}

function patchError (message, cause) {
  const error = new Error(message)
  error.code = 'AEGIS_PATCH_INVALID'
  if (cause) error.cause = cause
  return error
}

function extractInsertEntries (node, rows) {
  const take = (item) => {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return
    if (item.name == null) return
    rows.push({ id: item.id == null ? null : String(item.id), name: String(item.name) })
  }
  if (Array.isArray(node)) { for (const item of node) take(item); return }
  take(node)
}

function collectInserts (node, rows) {
  if (Array.isArray(node)) {
    for (const item of node) collectInserts(item, rows)
    return
  }
  if (!node || typeof node !== 'object') return
  for (const [key, value] of Object.entries(node)) {
    if (key === 'insert') {
      extractInsertEntries(value, rows)
      // Grouped entries can carry their own nested insert list.
      collectInserts(value, rows)
    } else {
      collectInserts(value, rows)
    }
  }
}

/**
 * Parse a Cordis patch document with the same YAML parser DSH uses.
 * Block style, flow style and JSON are all accepted; a document that cannot
 * be parsed throws (fail-closed) instead of silently producing no entries.
 */
export function parseInserts (text) {
  let docs
  try { docs = parseAllDocuments(String(text ?? '')) }
  catch (error) { throw patchError('patch YAML could not be parsed: ' + error.message, error) }
  const rows = []
  for (const doc of docs) {
    if (doc.errors && doc.errors.length > 0) {
      throw patchError('patch YAML could not be parsed: ' + doc.errors[0].message, doc.errors[0])
    }
    let data
    try { data = doc.toJS() }
    catch (error) { throw patchError('patch YAML could not be parsed: ' + error.message, error) }
    if (data === null || data === undefined) continue
    if (typeof data !== 'object') throw patchError('patch YAML root must be a sequence or mapping')
    collectInserts(data, rows)
  }
  return [...new Map(rows.map((r) => [r.id + '|' + r.name, r])).values()]
}

export function resolvePkgDir (profileDir, name, fromDir) {
  const candidates = [
    path.join(profileDir, 'node_modules', name),
    fromDir ? path.join(fromDir, 'node_modules', name) : null,
  ].filter(Boolean)
  for (const dir of candidates) {
    try {
      if (fs.statSync(path.join(dir, 'package.json')).isFile()) return fs.realpathSync(dir)
    } catch {}
  }
  return null
}

function readPatchFile (file) {
  try { return fs.readFileSync(file, 'utf8') } catch (error) {
    if (error.code === 'ENOENT') return null
    throw patchError('patch file could not be read: ' + file, error)
  }
}

export function resolveProfile (profileDir) {
  const profile = readJson(path.join(profileDir, 'package.json'))
  const bundles = Array.isArray(profile.dsh?.profile?.bundles) ? profile.dsh.profile.bundles : []
  const entries = new Map()

  const add = (name, source, dir, insertId = null) => {
    if (!name) return
    // A name that resolves inside the profile is third-party even when it uses
    // the @deepseek-ai/ namespace; only installation-owned names are core.
    const core = CORE.test(name) && !dir
    const cur = entries.get(name) ?? { name, sources: [], dir: null, core, insertId: null }
    if (!cur.sources.includes(source)) cur.sources.push(source)
    if (dir && !cur.dir) cur.dir = dir
    if (dir) cur.core = false
    if (insertId && !cur.insertId) cur.insertId = insertId
    entries.set(name, cur)
  }

  for (const name of bundles) {
    const dir = resolvePkgDir(profileDir, name)
    const core = CORE.test(name) && !dir
    add(name, core ? 'core' : 'bundle', dir)
    if (!dir) continue
    let pkg = {}
    try { pkg = readJson(path.join(dir, 'package.json')) } catch { continue }
    const patches = pkg.dsh?.bundle?.patch
    if (!Array.isArray(patches)) continue
    for (const rel of patches) {
      if (typeof rel !== 'string') throw patchError('bundle patch entry must be a file path: ' + name)
      const file = path.resolve(dir, rel)
      const text = readPatchFile(file)
      if (text == null) continue
      for (const inserted of parseInserts(text)) {
        add(inserted.name, 'insert:' + name, resolvePkgDir(profileDir, inserted.name, dir), inserted.id)
      }
    }
  }

  const profilePatch = path.join(profileDir, 'cordis.patch.yml')
  const profileText = readPatchFile(profilePatch)
  if (profileText != null) {
    for (const inserted of parseInserts(profileText)) {
      add(inserted.name, 'profile-patch', resolvePkgDir(profileDir, inserted.name), inserted.id)
    }
  }

  return { profile, bundles, entries: [...entries.values()] }
}

export function walkCode (dir, out = []) {
  let items = []
  try { items = fs.readdirSync(dir, { withFileTypes: true }) } catch { return out }
  for (const item of items) {
    if (item.name === 'node_modules' || item.name === '.git' || item.name === 'test' || item.name === 'tests') continue
    const full = path.join(dir, item.name)
    if (item.isDirectory()) walkCode(full, out)
    else if (item.isFile() && /\.(m?js|cjs|ts|node)$/.test(item.name)) out.push(full)
  }
  return out
}

// Content hashing covers everything that can change what a package executes:
// package.json, test/docs files, non-JS assets, binaries and the resolved
// content of symlinks/junctions. Only vendored dependencies and VCS metadata
// stay out.
const CONTENT_SKIP_DIRS = new Set(['node_modules', '.git'])

export function walkContent (dir, out = []) {
  let items = []
  try { items = fs.readdirSync(dir, { withFileTypes: true }) } catch { return out }
  for (const item of items) {
    if (CONTENT_SKIP_DIRS.has(item.name)) continue
    const full = path.join(dir, item.name)
    if (item.isDirectory()) walkContent(full, out)
    else if (item.isFile() || item.isSymbolicLink()) out.push(full)
  }
  return out
}

function hashContentNode (target, rel, hash, seen) {
  let stat
  try { stat = fs.lstatSync(target) } catch { hash.update('missing\0' + rel + '\0'); return }
  if (stat.isSymbolicLink()) {
    hash.update('link\0' + rel + '\0')
    let link = ''
    try { link = fs.readlinkSync(target) } catch {}
    hash.update(String(link) + '\0')
    let real
    try { real = fs.realpathSync.native(target) } catch { hash.update('dangling\0'); return }
    if (seen.has(real)) { hash.update('cycle\0'); return }
    hashContentNode(real, rel, hash, seen)
    return
  }
  if (stat.isDirectory()) {
    let real = target
    try { real = fs.realpathSync.native(target) } catch {}
    if (seen.has(real)) { hash.update('cycle-dir\0' + rel + '\0'); return }
    seen.add(real)
    hash.update('dir\0' + rel + '\0')
    let items = []
    try { items = fs.readdirSync(target, { withFileTypes: true }) } catch { hash.update('unreadable\0'); return }
    items.sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0)
    for (const item of items) {
      if (CONTENT_SKIP_DIRS.has(item.name)) continue
      const childRel = rel ? rel + '/' + item.name : item.name
      hashContentNode(path.join(target, item.name), childRel, hash, seen)
    }
    return
  }
  hash.update('file\0' + rel + '\0')
  try {
    const buf = fs.readFileSync(target)
    hash.update(String(buf.length) + '\0')
    hash.update(buf)
  } catch {
    hash.update('unreadable\0')
  }
}

export function contentHash (dir) {
  const hash = crypto.createHash('sha256')
  hashContentNode(path.resolve(dir), '', hash, new Set())
  return hash.digest('hex')
}
