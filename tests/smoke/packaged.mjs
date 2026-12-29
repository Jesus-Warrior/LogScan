// Packages the app (unpacked, no installer) and runs the smoke test against the files inside app.asar.
import { spawnSync } from 'node:child_process'
import { existsSync, readdirSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const run = (command, args, env = process.env) => {
  const result = spawnSync(command, args, { cwd: root, env, stdio: 'inherit', shell: process.platform === 'win32' })
  if (result.status !== 0) process.exit(result.status ?? 1)
}

run('npm', ['run', 'build'])
run('npx', ['electron-builder', '--dir', '--publish', 'never'])

/** Finds app.asar under dist/, whose layout differs per platform. */
function findAsar(directory, depth = 0) {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const full = join(directory, entry.name)
    if (entry.name === 'app.asar') return full
    if (entry.isDirectory() && depth < 5) { const found = findAsar(full, depth + 1); if (found) return found }
  }
  return null
}

const asar = existsSync(join(root, 'dist')) ? findAsar(join(root, 'dist')) : null
if (!asar) { console.error('No app.asar found under dist/.'); process.exit(1) }
console.log(`Testing ${asar}`)
run(process.execPath, [join(root, 'tests/smoke/smoke.mjs')], { ...process.env, SMOKE_ENTRY: join(asar, 'out/main/index.js') })
