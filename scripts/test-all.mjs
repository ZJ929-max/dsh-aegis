#!/usr/bin/env node
// Run every test/*.test.mjs in order; used by `npm test` and CI.
import { readdirSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const testDir = path.join(here, '..', 'test')
const files = readdirSync(testDir).filter((f) => f.endsWith('.test.mjs')).sort()

let failed = 0
for (const file of files) {
  console.log('\n=== ' + file + ' ===')
  const result = spawnSync(process.execPath, [path.join(testDir, file)], { stdio: 'inherit' })
  if (result.status !== 0) {
    failed += 1
    console.error('FAIL ' + file + ' exit=' + result.status)
  }
}

console.log('\n' + (files.length - failed) + '/' + files.length + ' test files passed')
process.exit(failed === 0 ? 0 : 1)
