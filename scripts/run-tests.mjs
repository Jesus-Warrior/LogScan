// Runs the Vitest suite against a Node-compiled better-sqlite3, then restores the Electron build.
import { spawnSync } from 'node:child_process'

const npx = process.platform === 'win32' ? 'npx.cmd' : 'npx'
const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm'
const run = (cmd, args) => spawnSync(cmd, args, { stdio: 'inherit', shell: process.platform === 'win32' })

let status = 1
try {
  if (run(npm, ['rebuild', 'better-sqlite3']).status !== 0) throw new Error('Could not rebuild better-sqlite3 for Node.')
  status = run(npx, ['vitest', 'run', ...process.argv.slice(2)]).status ?? 1
} catch (err) {
  console.error(String(err instanceof Error ? err.message : err))
} finally {
  if (!process.env.ARTIFACTSCOPE_SKIP_RESTORE) {
    const restored = run(npx, ['electron-rebuild', '-f', '-w', 'better-sqlite3']).status === 0
    if (!restored) console.error('\nWarning: could not restore the Electron build of better-sqlite3. Run `npm run postinstall` before `npm run dev`.')
  }
}
process.exit(status)
