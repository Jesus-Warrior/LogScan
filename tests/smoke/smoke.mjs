// Run after `npm run build`: opens every page and sends one capture and one mail through the real app.
import { _electron } from 'playwright-core'
import { createRequire } from 'node:module'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROUTES = ['dashboard', 'cases', 'file-analyzer', 'image-forensics', 'strings', 'archive', 'browser', 'system', 'registry', 'email',
  'log-analyzer', 'network', 'timeline', 'sqlite', 'disk-image', 'hash-db', 'watchlist', 'compare', 'reports', 'activity', 'settings']

const here = dirname(fileURLToPath(import.meta.url))
const work = mkdtempSync(join(tmpdir(), 'as_smoke_'))
const files = { 'smoke.pcap': capture(), 'smoke.eml': 'From: a@example.com\nSubject: smoke\nContent-Type: text/html\n\n<p>hello</p>\n' }
for (const [name, content] of Object.entries(files)) writeFileSync(join(work, name), content)
const failures = []

/** One Ethernet ARP frame in a classic PCAP. */
function capture() {
  const header = Buffer.alloc(24)
  header.writeUInt32LE(0xa1b2c3d4, 0); header.writeUInt16LE(2, 4); header.writeUInt16LE(4, 6); header.writeUInt32LE(65535, 16); header.writeUInt32LE(1, 20)
  const frame = Buffer.alloc(42); frame.writeUInt16BE(0x0806, 12)
  const record = Buffer.alloc(16); record.writeUInt32LE(1700000000, 0); record.writeUInt32LE(frame.length, 8); record.writeUInt32LE(frame.length, 12)
  return Buffer.concat([header, record, frame])
}

const app = await _electron.launch({
  executablePath: createRequire(import.meta.url)('electron'),
  args: [...(process.platform === 'linux' ? ['--no-sandbox'] : []), join(here, 'launch.cjs')],
  env: { ...process.env, SMOKE_USER_DATA: join(work, 'profile'), SMOKE_PCAP_PATH: join(work, 'smoke.pcap'), SMOKE_EMAIL_PATH: join(work, 'smoke.eml') },
})

try {
  const page = await app.firstWindow()
  page.on('pageerror', (error) => failures.push(`${page.url().split('#')[1]}: ${error.message}`))
  await page.waitForSelector('main')
  await page.bringToFront()

  for (const route of ROUTES) {
    await page.evaluate((hash) => { location.hash = hash }, `/${route}`)
    await page.waitForTimeout(400)
    const text = await page.locator('body').innerText()
    if (/something went wrong/i.test(text)) failures.push(`/${route}: error boundary shown`)
  }

  const run = async (kind) => {
    await app.evaluate((electron) => { const win = electron.BrowserWindow.getAllWindows()[0]; win?.show(); win?.focus() })
    return page.evaluate(async (kind) => {
      const picked = await window.bridge.util.openFile()
      if (!picked) return { error: 'The smoke file picker did not return the selected fixture.' }
      const pending = kind === 'pcap' ? window.bridge.pcap.parse(picked, 'smoke') : window.bridge.email.parse(picked)
      return Promise.race([pending, new Promise((done) => setTimeout(() => done({ error: 'timed out' }), 20000))])
    }, kind)
  }

  const pcap = await run('pcap')
  if (pcap.error || pcap.data?.total_packets !== 1) failures.push(`PCAP worker: ${pcap.error ?? 'unexpected packet count'}`)
  const mail = await run('email')
  if (mail.error || mail.data?.body_text !== 'hello') failures.push(`Email: ${mail.error ?? 'unexpected body'}`)
} finally {
  await app.close()
  rmSync(work, { recursive: true, force: true })
}

if (failures.length) {
  console.error(`Smoke test failed:\n- ${failures.join('\n- ')}`)
  process.exit(1)
}
console.log(`Smoke test passed: ${ROUTES.length} pages, PCAP worker and email parser.`)
