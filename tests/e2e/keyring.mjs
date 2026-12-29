// Linux only. Run after `npm run build`, under xvfb-run when there is no display.
// It works in a private D-Bus session with a throwaway keyring and profile: your own are never touched.
// Needs: gnome-keyring and dbus-run-session.
import { _electron } from 'playwright-core'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, renameSync, rmSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const self = fileURLToPath(import.meta.url)

if (process.platform !== 'linux') {
  console.log('Keyring test skipped: it only covers the Linux Secret Service.')
  process.exit(0)
}

if (!process.env.LOGSCAN_KEYRING_ROOT) {
  const root = mkdtempSync(join(tmpdir(), 'ls_keyring_'))
  for (const name of ['home', 'config', 'data']) mkdirSync(join(root, name))
  const env = { ...process.env, LOGSCAN_KEYRING_ROOT: root, HOME: join(root, 'home'), XDG_CONFIG_HOME: join(root, 'config'), XDG_DATA_HOME: join(root, 'data'), XDG_CURRENT_DESKTOP: 'GNOME' }
  const script = 'echo -n test | gnome-keyring-daemon --unlock --components=secrets >/dev/null && exec "$0" "$1"'
  const run = spawnSync('dbus-run-session', ['--', 'bash', '-c', script, process.execPath, self], { env, stdio: 'inherit' })
  rmSync(root, { recursive: true, force: true })
  if (run.error) console.error(`Could not start the private session: ${run.error.message}`)
  process.exit(run.status ?? 1)
}

const config = process.env.XDG_CONFIG_HOME
const profile = join(config, 'logscan')
const failures = []
const check = (name, ok, detail = '') => { console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${ok ? '' : ` ${detail}`}`); if (!ok) failures.push(name) }

async function session(extraEnv, body) {
  const app = await _electron.launch({
    executablePath: createRequire(import.meta.url)('electron'),
    args: ['--no-sandbox', '--password-store=gnome-libsecret', join(dirname(self), 'keyring-launch.cjs')],
    env: { ...process.env, ...extraEnv },
  })
  try {
    const page = await app.firstWindow()
    await page.waitForSelector('main')
    return await page.evaluate(body)
  } finally { await app.close() }
}

const createCase = async () => {
  const created = await window.bridge.cases.create({ name: 'Keyring test', case_number: 'K1', investigator: 'test' })
  if (created.error) return { error: created.error }
  const added = await window.bridge.custody.add({ case_id: created.data.id, action: 'transfer', description: 'to lab' })
  return { error: added.error }
}
const verifyAndAppend = async () => {
  const cases = (await window.bridge.cases.list()).data ?? []
  if (!cases.length) return { cases: 0 }
  const integrity = (await window.bridge.custody.checkIntegrity(cases[0].id)).data
  const added = await window.bridge.custody.add({ case_id: cases[0].id, action: 'note', description: 'after restart' })
  return { cases: cases.length, valid: integrity?.valid, reason: integrity?.reason, error: added.error }
}
const healthy = (r) => r.cases === 1 && r.valid === true && !r.error

// 1. The key survives a restart.
let result = await session({}, createCase)
check('a new profile can create a case', !result.error, result.error)
result = await session({}, verifyAndAppend)
check('custody verifies after a restart', healthy(result), JSON.stringify(result))

// 2. Keys sealed by the previous (synchronous) API are still readable.
rmSync(profile, { recursive: true, force: true })
result = await session({ LEGACY_SEAL: '1' }, createCase)
check('a profile sealed with the synchronous API is created', !result.error, result.error)
result = await session({}, verifyAndAppend)
check('the asynchronous API reads the old key', healthy(result), JSON.stringify(result))

// 3. The same data, left by ArtifactScope, is migrated and still verifies.
const legacy = join(config, 'artifactscope')
rmSync(legacy, { recursive: true, force: true })
renameSync(profile, legacy)
for (const file of readdirSync(legacy)) if (file.startsWith('logscan.db')) renameSync(join(legacy, file), join(legacy, file.replace('logscan', 'artifactscope')))
result = await session({}, verifyAndAppend)
check('an ArtifactScope profile is migrated and verifies', healthy(result), JSON.stringify(result))
check('the old profile is left in place', existsSync(join(legacy, 'artifactscope.db')))

// 4. Without a reachable secret service no unprotected key may be written.
rmSync(profile, { recursive: true, force: true })
rmSync(legacy, { recursive: true, force: true })
result = await session({ DBUS_SESSION_BUS_ADDRESS: 'unix:path=/nonexistent' }, createCase)
check('writes are refused when the keyring is unreachable', Boolean(result.error), 'a case was created')
result = await session({}, createCase)
check('the same profile works once the keyring is back', !result.error, result.error)

if (failures.length) { console.error(`\nKeyring test failed: ${failures.length}`); process.exit(1) }
console.log('\nKeyring test passed.')
