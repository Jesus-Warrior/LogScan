// Run after `npm run build`: opens every page and sends one capture and one mail through the real app.
import { _electron } from 'playwright-core'
import { createRequire } from 'node:module'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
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
  // Every analyzer that runs in its own process, through the real app.
  const fixtures = join(work, 'evidence')
  mkdirSync(fixtures)
  const sqliteHeader = Buffer.from('SQLite format 3\0')
  const database = Buffer.alloc(512)
  sqliteHeader.copy(database); database.writeUInt16BE(512, 16); database[18] = 1; database[19] = 1; database[21] = 64; database[22] = 32; database[23] = 32
  database.writeUInt32BE(1, 28); database.writeUInt32BE(4, 44); database.writeUInt32BE(1, 56); database[100] = 0x0d; database.writeUInt16BE(512, 105)
  const disk = Buffer.alloc(1024); disk.writeUInt16LE(0xaa55, 510)
  const hive = Buffer.alloc(8192); hive.write('regf')
  for (const [name, content] of [['a.db', database], ['a.img', disk], ['a.hive', hive]]) writeFileSync(join(fixtures, name), content)

  const analyze = async (file, directory, call) => {
    await app.evaluate((_electron, picked) => { globalThis.smokePick = picked }, directory ? fixtures : join(fixtures, file))
    return page.evaluate(async ([path, isDirectory, expression]) => {
      await (isDirectory ? window.bridge.util.openDirectory() : window.bridge.util.openFile())
      const calls = {
        browse: () => window.bridge.sqlite.browse(path),
        query: () => window.bridge.sqlite.query(path, 'select 1 as one'),
        disk: () => window.bridge.disk.analyze(path),
        registry: () => window.bridge.registry.parse(path),
        timeline: () => window.bridge.timeline.build(path),
      }
      const pending = calls[expression]()
      return Promise.race([pending, new Promise((done) => setTimeout(() => done({ error: 'timed out' }), 20000))])
    }, [directory ? fixtures : join(fixtures, file), directory, call])
  }
  const checks = [
    ['SQLite browse', 'a.db', false, 'browse', (d) => Array.isArray(d.tables)],
    ['SQLite query', 'a.db', false, 'query', (d) => d.rows[0][0] === 1],
    ['Disk image', 'a.img', false, 'disk', (d) => Array.isArray(d.partitions)],
    ['Registry', 'a.hive', false, 'registry', (d) => Array.isArray(d.keys)],
    ['Timeline', '', true, 'timeline', (d) => d.total === 3],
  ]
  for (const [name, file, directory, call, valid] of checks) {
    const reply = await analyze(file, directory, call)
    if (reply.error || !valid(reply.data)) failures.push(`${name}: ${reply.error ?? 'unexpected result'}`)
  }
} finally {
  await app.close()
  rmSync(work, { recursive: true, force: true })
}

if (failures.length) {
  console.error(`Smoke test failed:\n- ${failures.join('\n- ')}`)
  process.exit(1)
}
console.log(`Smoke test passed: ${ROUTES.length} pages, PCAP and analysis processes, and email parser.`)
