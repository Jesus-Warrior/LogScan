import fs from 'fs'
import { beforeEach, describe, expect, it } from 'vitest'
import { loadApp, tempFile, type App } from './helpers'

type Result<T = any> = { data: T | null; error: string | null }
let app: App
const sender = { id: 1 }
const call = async <T = any>(channel: string, ...args: unknown[]): Promise<Result<T>> => {
  const handler = app.mock.state.handlers.get(channel); if (!handler) throw new Error(`no handler ${channel}`)
  return handler({ sender }, ...args) as Promise<Result<T>>
}
async function authorize(file: string) {
  app.mock.state.focused = { webContents: sender }; app.mock.state.openDialogResult = { canceled: false, filePaths: [file] }
  await call('dialog:open-file', {})
}

beforeEach(async () => {
  app = await loadApp(); await app.integrity.initializeIntegrityKey()
  app.mock.state.windows = [{ webContents: sender }]
  ;(await import('../src/main/ipc')).registerIPCHandlers()
})

describe('path authorization', () => {
  it('refuses files the user never selected (regression S2)', async () => {
    const file = tempFile('hello')
    for (const channel of ['file:analyze', 'file:hash', 'file:hex', 'file:strings', 'util:read-file-text', 'ioc:hunt', 'sqlite:browse', 'hashdb:import-csv']) {
      let error: string | null = null
      try { error = ((await app.mock.state.handlers.get(channel)!({ sender }, file, 0)) as Result)?.error ?? null } catch (err) { error = (err as Error).message }  // util:* handlers throw instead of returning { error }
      expect(error, channel).toMatch(/Select this file|does not exist/)
    }
  })

  it('allows a file once it was chosen through the dialog, and logs path + SHA-256', async () => {
    const file = tempFile('hello world'); await authorize(file)
    const hashes = await call('file:hash', file)
    expect(hashes.error).toBeNull(); expect(hashes.data.sha256).toMatch(/^[0-9a-f]{64}$/)
    const entry = app.activity.listActivity(1)[0]
    expect(entry.event_type).toBe('file_hash'); expect(JSON.parse(entry.metadata)).toMatchObject({ path: fs.realpathSync(file), sha256: hashes.data.sha256 })
  })

  it('grants drops only for the app window and ignores non-string input', async () => {
    const file = tempFile('x'); const drop = app.mock.state.listeners.get('path:authorize-drop')!
    drop({ sender: { id: 99 } }, file); expect((await call('file:hash', file)).error).toMatch(/Select this file/)
    drop({ sender }, 42 as any); drop({ sender }, file)
    expect((await call('file:hash', file)).error).toBeNull()
  })

  it('does not grant browser profile access merely by listing profiles', async () => {
    await call('browser:profiles')
    expect((await call('file:hex', '/etc/hostname', 0)).error).toMatch(/Select this file|does not exist/)
  })
})

describe('PCAP utility process IPC', () => {
  it('accepts the direct parent message payload and returns the worker result', async () => {
    const file = tempFile(Buffer.alloc(24), 'capture.pcap')
    await authorize(file)
    const pending = call('pcap:parse', file, 'pcap-test-1')
    const child = app.mock.state.utilityChildren.at(-1)!
    expect(child.messages).toEqual([{ taskId: 'pcap-test-1', filePath: fs.realpathSync(file) }])
    const result = { total_packets: 1, warnings: [] }
    // Electron UtilityProcess emits the payload directly in the parent process.
    child.emit('message', { type: 'result', taskId: 'pcap-test-1', result })
    await expect(pending).resolves.toMatchObject({ data: result, error: null })
  })
})

describe('settings and custody guards', () => {
  it('rejects unknown settings, including the integrity key (regression: key overwrite)', async () => {
    const result = await call('settings:set', { integrity_hmac_key: 'junk' })
    expect(result.error).toMatch(/Unsupported settings/)
    expect(await call('settings:set', { theme: 'dark', default_investigator: 'Ana' })).toMatchObject({ error: null })
  })

  it('never returns the integrity key or the VirusTotal key to the renderer', async () => {
    await call('settings:set', { vt_api_key: 'SECRET-VT-KEY' })
    const settings = (await call('settings:get')).data
    expect(JSON.stringify(settings)).not.toMatch(/SECRET-VT-KEY|integrity_hmac_key/); expect(settings.vt_api_key_configured).toBe('true')
    const stored = app.getDB().prepare("SELECT value FROM settings WHERE key = 'virustotal_api_key'").get() as { value: string }
    expect(stored.value).toMatch(/^enc:v1:/); expect(Buffer.from(stored.value.slice(7), 'base64').toString()).not.toBe('SECRET-VT-KEY')
  })

  it.runIf(process.platform === 'linux')('refuses to save a VirusTotal key with the public fallback', async () => {
    app.mock.state.weakKeyring = true
    const result = await call('settings:set', { vt_api_key: 'SECRET-VT-KEY' })
    expect(result.error).toMatch(/keyring is unavailable/)
    expect((app.getDB().prepare("SELECT value FROM settings WHERE key = 'virustotal_api_key'").get() as { value: string } | undefined)?.value ?? '').toBe('')
  })

  it.runIf(process.platform === 'linux')('keeps a legacy VirusTotal key unmigrated with the public fallback', async () => {
    app.getDB().prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('vt_api_key', 'LEGACY')").run()
    app.mock.state.weakKeyring = true
    await call('settings:get')
    expect(app.getDB().prepare("SELECT value FROM settings WHERE key = 'vt_api_key'").get()).toEqual({ value: 'LEGACY' })
  })

  it('does not record a report that could not be generated', async () => {
    app.getDB().exec('DROP TABLE evidence') // makes the generation itself fail
    const result = await call('report:generate', { case_id: 'any-case' })
    expect(result.error).toBeTruthy()
    expect(app.getDB().prepare("SELECT COUNT(*) AS n FROM activity WHERE event_type = 'report_generate'").get()).toEqual({ n: 0 })
  })

  it('reserves internal custody actions', async () => {
    const c = (await call('cases:create', { name: 'N', case_number: 'C1', investigator: 'Ana' })).data
    for (const action of ['evidence_intake', 'evidence_delete', 'evidence_integrity_mismatch', 'evidence_intake_duplicate_detected', 'evidence_update']) {
      expect((await call('custody:add', { case_id: c.id, action, description: '{}' })).error, action).toMatch(/reserved/)
    }
    expect((await call('custody:add', { case_id: c.id, action: 'TRANSFER', description: 'to lab' })).error).toBeNull()
  })

  it('opens only http, https and mailto links (regression S3)', async () => {
    for (const url of ['file:///etc/passwd', 'smb://host/share', 'javascript:alert(1)', 'not a url']) expect((await call('util:open-external', url)).error, url).toBeTruthy()
    for (const url of ['https://example.org/', 'http://example.org/', 'mailto:a@b.c']) expect((await call('util:open-external', url)).error, url).toBeNull()
    expect(app.mock.state.opened).toHaveLength(3)
  })
})

describe('evidence lifecycle over IPC', () => {
  async function caseWithEvidence(contents = 'original') {
    const c = (await call('cases:create', { name: 'N', case_number: 'C1', investigator: 'Ana' })).data
    const file = tempFile(contents); await authorize(file)
    const added = await call('evidence:add', { case_id: c.id, name: 'disk', type: 'file', source_path: file, md5: '', sha256: '', size_bytes: 0, notes: '', added_by: '' })
    return { c, file, evidence: added.data, added }
  }

  it('hashes the file at intake, records an HMAC custody entry, and rejects wrong supplied hashes', async () => {
    const { c, evidence, added } = await caseWithEvidence()
    expect(added.error).toBeNull(); expect(evidence.sha256).toHaveLength(64); expect(evidence.md5).toHaveLength(32); expect(evidence.size_bytes).toBe(8)
    const intake = app.custody.listCustody(c.id).find(row => row.action === 'evidence_intake')!
    expect(JSON.parse(intake.description)).toMatchObject({ evidence_id: evidence.id, sha256: evidence.sha256, md5: evidence.md5 })
    const file2 = tempFile('other'); await authorize(file2)
    const bad = await call('evidence:add', { case_id: c.id, name: 'x', type: 'file', source_path: file2, sha256: 'a'.repeat(64) })
    expect(bad.error).toMatch(/does not match/)
  })

  it('keeps hashes, size and path immutable; name/notes edits leave a before/after custody record', async () => {
    const { c, evidence } = await caseWithEvidence()
    await call('evidence:update', evidence.id, { sha256: 'z'.repeat(64), md5: 'z', size_bytes: 1, source_path: '/etc/passwd', notes: 'seen' })
    const after = app.evidence.getEvidence(evidence.id)!
    expect(after).toMatchObject({ sha256: evidence.sha256, md5: evidence.md5, size_bytes: 8, source_path: evidence.source_path, notes: 'seen' })
    const entry = app.custody.listCustody(c.id).find(row => row.action === 'evidence_update')!
    expect(JSON.parse(entry.description).changes.notes).toEqual({ before: '', after: 'seen' })
  })

  it('records evidence deletion in custody before removing the row, and still blocks case deletion', async () => {
    const { c, evidence } = await caseWithEvidence()
    expect((await call('cases:delete', c.id)).error).toMatch(/cannot be deleted/)
    expect((await call('evidence:delete', evidence.id)).error).toBeNull()
    expect(app.evidence.getEvidence(evidence.id)).toBeUndefined()
    expect(app.custody.listCustody(c.id).some(row => row.action === 'evidence_delete')).toBe(true)
    expect(app.custody.checkCustodyIntegrity(c.id).valid).toBe(true)
  })

  it('stores before/after values when a case is edited', async () => {
    const c = (await call('cases:create', { name: 'N', case_number: 'C1', investigator: 'Ana' })).data
    await call('cases:update', c.id, { name: 'Renamed', status: 'closed' })
    const row = app.activity.listActivity(1)[0]; const meta = JSON.parse(row.metadata)
    expect(meta.before.name).toBe('N'); expect(meta.after.name).toBe('Renamed')
  })
})
