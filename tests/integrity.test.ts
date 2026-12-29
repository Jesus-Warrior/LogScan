import { createHash } from 'crypto'
import { describe, expect, it, vi } from 'vitest'
import { dropTriggers, loadApp, newCase } from './helpers'

const sha = (value: unknown) => createHash('sha256').update(JSON.stringify(value)).digest('hex')

describe('activity chain', () => {
  it('is valid for freshly written records (regression E1)', async () => {
    const app = await loadApp(); await app.integrity.initializeIntegrityKey()
    app.activity.addActivity('a', 'one'); app.activity.addActivity('b', 'two', undefined, { z: 1, a: 2 }); app.activity.addActivity('c', 'three')
    expect(app.activity.checkActivityIntegrity()).toMatchObject({ valid: true, total: 3 })
    expect(app.getDB().prepare('SELECT DISTINCT hash_version v FROM activity').all()).toEqual([{ v: 3 }])
  })

  it('sorts metadata keys deterministically', async () => {
    const app = await loadApp(); await app.integrity.initializeIntegrityKey()
    const row = app.activity.addActivity('b', 'meta', undefined, { z: 1, a: { y: 1, b: 2 } })
    expect(row.metadata).toBe('{"a":{"b":2,"y":1},"z":1}')
  })

  it('blocks UPDATE and DELETE with triggers', async () => {
    const app = await loadApp(); await app.integrity.initializeIntegrityKey(); app.activity.addActivity('a', 'one')
    expect(() => app.getDB().prepare("UPDATE activity SET description='x'").run()).toThrow(/append-only/)
    expect(() => app.getDB().prepare('DELETE FROM activity').run()).toThrow(/append-only/)
  })

  it('detects an edited record even when triggers are dropped', async () => {
    const app = await loadApp(); await app.integrity.initializeIntegrityKey()
    app.activity.addActivity('a', 'one'); app.activity.addActivity('b', 'two'); app.activity.addActivity('c', 'three')
    dropTriggers(app)
    app.getDB().prepare("UPDATE activity SET description='tampered' WHERE id = 2").run()
    expect(app.activity.checkActivityIntegrity()).toMatchObject({ valid: false, broken_at: 2, reason: 'chain_broken' })
  })

  it('rejects a forged SHA-256 (v1) record appended without the key', async () => {
    const app = await loadApp(); await app.integrity.initializeIntegrityKey(); app.activity.addActivity('a', 'one')
    dropTriggers(app)
    const last = app.getDB().prepare('SELECT * FROM activity ORDER BY id DESC LIMIT 1').get() as { row_hash: string }
    const ts = new Date().toISOString()
    const forged = sha({ event_type: 'f', description: 'f', case_id: null, timestamp: ts, prev_hash: last.row_hash })
    app.getDB().prepare("INSERT INTO activity (event_type, description, case_id, timestamp, actor, app_version, metadata, hash_version, prev_hash, row_hash) VALUES ('f','f',NULL,?, 'x','1','{}',1,?,?)").run(ts, last.row_hash, forged)
    expect(app.activity.checkActivityIntegrity().valid).toBe(false)
  })

  it('rejects downgrading a v3 record to v2', async () => {
    const app = await loadApp(); await app.integrity.initializeIntegrityKey(); app.activity.addActivity('a', 'one')
    dropTriggers(app)
    app.getDB().prepare('UPDATE activity SET hash_version = 2 WHERE id = 1').run()
    expect(app.activity.checkActivityIntegrity().valid).toBe(false)
  })

  it('rejects the whole activity chain rewritten as v1', async () => {
    const app = await loadApp(); await app.integrity.initializeIntegrityKey(); app.activity.addActivity('a', 'one'); app.activity.addActivity('b', 'two')
    dropTriggers(app)
    let prev = ''
    for (const row of app.getDB().prepare('SELECT * FROM activity ORDER BY id').all() as { id: number; event_type: string; description: string; timestamp: string }[]) {
      const hash = sha({ event_type: row.event_type, description: row.description, case_id: null, timestamp: row.timestamp, prev_hash: prev })
      app.getDB().prepare('UPDATE activity SET hash_version = 1, prev_hash = ?, row_hash = ? WHERE id = ?').run(prev, hash, row.id); prev = hash
    }
    expect(app.activity.checkActivityIntegrity().valid).toBe(false)
  })
})

describe('custody chain', () => {
  it('uses server-side actor and timestamp, ignoring caller values', async () => {
    const app = await loadApp(); await app.integrity.initializeIntegrityKey(); const c = newCase(app)
    const row = app.custody.addCustody({ case_id: c.id, action: 'ACQUIRED', description: 'd', actor: 'HACKER', timestamp: '1999-01-01T00:00:00.000Z', hash_version: 1 })
    expect(row.actor).toBe('Ana'); expect(row.timestamp.startsWith('1999')).toBe(false); expect(row.hash_version).toBe(3)
  })

  it('verifies, then detects a rewritten last row and a fully downgraded chain', async () => {
    const app = await loadApp(); await app.integrity.initializeIntegrityKey(); const c = newCase(app)
    app.custody.addCustody({ case_id: c.id, action: 'a', description: '1', actor: '', timestamp: '', hash_version: 3 })
    app.custody.addCustody({ case_id: c.id, action: 'b', description: '2', actor: '', timestamp: '', hash_version: 3 })
    expect(app.custody.checkCustodyIntegrity(c.id).valid).toBe(true)
    dropTriggers(app)
    const rows = app.getDB().prepare('SELECT * FROM custody ORDER BY id').all() as { id: number; case_id: string; action: string; actor: string; description: string; timestamp: string; prev_hash: string }[]
    const last = rows[1]
    app.getDB().prepare("UPDATE custody SET action='FORGED', hash_version=1, row_hash=? WHERE id=?").run(sha({ case_id: last.case_id, action: 'FORGED', actor: last.actor, description: last.description, timestamp: last.timestamp, prev_hash: last.prev_hash }), last.id)
    expect(app.custody.checkCustodyIntegrity(c.id).valid).toBe(false)
    let prev = ''
    for (const r of rows) { const h = sha({ case_id: r.case_id, action: `F${r.id}`, actor: r.actor, description: r.description, timestamp: r.timestamp, prev_hash: prev }); app.getDB().prepare('UPDATE custody SET action=?, hash_version=1, prev_hash=?, row_hash=? WHERE id=?').run(`F${r.id}`, prev, h, r.id); prev = h }
    expect(app.custody.checkCustodyIntegrity(c.id).valid).toBe(false)
  })

  it('blocks deleting a case that has custody records (regression E3)', async () => {
    const app = await loadApp(); await app.integrity.initializeIntegrityKey(); const c = newCase(app)
    app.custody.addCustody({ case_id: c.id, action: 'a', description: '', actor: '', timestamp: '', hash_version: 3 })
    expect(() => app.cases.deleteCase(c.id)).toThrow(/cannot be deleted/)
    const empty = newCase(app, 'C-2'); expect(() => app.cases.deleteCase(empty.id)).not.toThrow()
  })
})

describe('startup protection', () => {
  it.runIf(process.platform === 'linux')('refuses a key sealed with the public fallback', async () => {
    const app = await loadApp()
    app.mock.state.weakKeyring = true
    await expect(app.integrity.initializeIntegrityKey()).rejects.toThrow(/not be protected/)
    expect(app.getDB().prepare("SELECT 1 FROM settings WHERE key = 'integrity_hmac_key'").get()).toBeUndefined()
  })

  it.runIf(process.platform === 'linux')('refuses to decrypt a stored key sealed with the public fallback', async () => {
    const app = await loadApp()
    app.getDB().prepare("INSERT INTO settings (key, value) VALUES ('integrity_hmac_key', ?)").run(`enc:v1:${Buffer.from('v10public-fallback').toString('base64')}`)
    const restarted = await loadApp({ userData: app.userData })
    await expect(restarted.integrity.initializeIntegrityKey()).rejects.toThrow(/not be protected/)
  })

  it('fails closed without a keyring and with the basic_text backend', async () => {
    const noKeyring = await loadApp({ keyring: false })
    await expect(noKeyring.integrity.initializeIntegrityKey()).rejects.toThrow(/unavailable/)
    const basic = await loadApp({ backend: 'basic_text' })
    await expect(basic.integrity.initializeIntegrityKey()).rejects.toThrow(/basic_text/)
  })

  it('keeps the verified key available when optional re-encryption fails', async () => {
    const first = await loadApp(); await first.integrity.initializeIntegrityKey(); first.activity.addActivity('a', 'one')
    const restarted = await loadApp({ userData: first.userData })
    restarted.mock.state.shouldReEncrypt = true
    restarted.mock.state.failAsyncEncryption = true
    const warning = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      await expect(restarted.integrity.initializeIntegrityKey()).resolves.toBeUndefined()
      expect(restarted.activity.checkActivityIntegrity().valid).toBe(true)
      expect(warning).toHaveBeenCalledWith('Integrity key re-encryption postponed', expect.any(Error))
    } finally { warning.mockRestore() }
  })

  it('persists a successfully re-encrypted key without changing the verified key', async () => {
    const first = await loadApp(); await first.integrity.initializeIntegrityKey(); first.activity.addActivity('a', 'one')
    const restarted = await loadApp({ userData: first.userData })
    const before = (restarted.getDB().prepare("SELECT value FROM settings WHERE key = 'integrity_hmac_key'").get() as { value: string }).value
    restarted.mock.state.shouldReEncrypt = true
    restarted.mock.state.sealVersion = 2
    await expect(restarted.integrity.initializeIntegrityKey()).resolves.toBeUndefined()
    const after = (restarted.getDB().prepare("SELECT value FROM settings WHERE key = 'integrity_hmac_key'").get() as { value: string }).value
    expect(after).not.toBe(before)
    expect(Buffer.from(after.slice('enc:v1:'.length), 'base64').toString()).toMatch(/^ENC2:/)
    expect(restarted.activity.checkActivityIntegrity().valid).toBe(true)
  })

  it('restarts normally, then fails closed if the marker or key disappear', async () => {
    const first = await loadApp(); await first.integrity.initializeIntegrityKey(); first.activity.addActivity('a', 'one')
    const second = await loadApp({ userData: first.userData })
    await expect(second.integrity.initializeIntegrityKey()).resolves.toBeUndefined()
    second.getDB().prepare("DELETE FROM settings WHERE key = 'integrity_chain_boundaries'").run()
    const third = await loadApp({ userData: first.userData })
    await expect(third.integrity.initializeIntegrityKey()).rejects.toThrow(/will not be regenerated/)
    third.getDB().prepare("DELETE FROM settings WHERE key = 'integrity_hmac_key'").run()
    const fourth = await loadApp({ userData: first.userData })
    await expect(fourth.integrity.initializeIntegrityKey()).rejects.toThrow(/will not be regenerated/)
  })

  it('does not legitimise a downgraded chain by deleting the marker (laundering)', async () => {
    const app = await loadApp(); await app.integrity.initializeIntegrityKey(); const c = newCase(app)
    app.custody.addCustody({ case_id: c.id, action: 'a', description: '', actor: '', timestamp: '', hash_version: 3 })
    dropTriggers(app)
    app.getDB().prepare("UPDATE custody SET hash_version = 1").run()
    app.getDB().prepare("DELETE FROM settings WHERE key = 'integrity_chain_boundaries'").run()
    const restarted = await loadApp({ userData: app.userData })
    await expect(restarted.integrity.initializeIntegrityKey()).rejects.toThrow()
  })
})

describe('external integrity checkpoint', () => {
  it('continues to verify checkpoints exported by the previous product name', async () => {
    const app = await loadApp(); await app.integrity.initializeIntegrityKey()
    const manifestModule = await import('../src/main/db/integrityManifest')
    const current = manifestModule.createIntegrityManifest()
    const legacyBody = {
      format: 'ArtifactScope integrity checkpoint',
      version: current.version,
      created_at: current.created_at,
      activity: current.activity,
      custody: current.custody,
    }
    const { createHash } = await import('crypto')
    const legacy = { ...legacyBody, sha256: createHash('sha256').update(JSON.stringify(legacyBody)).digest('hex') }
    expect(manifestModule.verifyIntegrityManifest(legacy).valid).toBe(true)
  })

  it('remains valid after normal appends and rejects a restored older chain', async () => {
    const app = await loadApp(); await app.integrity.initializeIntegrityKey()
    app.activity.addActivity('case_open', 'Case opened')
    app.getDB().pragma('wal_checkpoint(TRUNCATE)')
    const oldDatabase = Buffer.from((await import('fs')).readFileSync(`${app.userData}/logscan.db`))
    app.activity.addActivity('file_hash', 'File hashed')
    const manifestModule = await import('../src/main/db/integrityManifest')
    const manifest = manifestModule.createIntegrityManifest()
    app.activity.addActivity('report', 'Report generated')
    expect(manifestModule.verifyIntegrityManifest(manifest).valid).toBe(true)

    app.getDB().close()
    const fs = await import('fs')
    fs.writeFileSync(`${app.userData}/logscan.db`, oldDatabase)
    const restored = await loadApp({ userData: app.userData })
    await restored.integrity.initializeIntegrityKey()
    const verifier = await import('../src/main/db/integrityManifest')
    expect(verifier.verifyIntegrityManifest(manifest).valid).toBe(false)
  })
})
