import { createHash } from 'crypto'
import { describe, expect, it } from 'vitest'
import { dropTriggers, insertLegacyCustodyChain, loadApp, newCase, removeBoundaryMarker, type App } from './helpers'

const hmacCustody = (app: App, caseId: string, action = 'a') => app.custody.addCustody({ case_id: caseId, action, description: '', actor: '', timestamp: '', hash_version: 3 })

/** A database as written by builds that had keys and HMAC rows but no boundary marker. */
async function v2EraDatabase() {
  const app = await loadApp(); await app.integrity.initializeIntegrityKey()
  app.activity.addActivity('x', '1'); app.activity.addActivity('y', '2')
  const c = newCase(app); hmacCustody(app, c.id, 'a'); hmacCustody(app, c.id, 'b')
  removeBoundaryMarker(app)
  return { app, caseId: c.id }
}
const reopen = async (app: App) => {
  const next = await loadApp({ userData: app.userData })
  try { await next.integrity.initializeIntegrityKey() } catch { /* Missing boundary is checked by the migration flow. */ }
  return next
}

describe('boundary migration', () => {
  it('is blocked at startup until the user confirms (fail closed)', async () => {
    const { app } = await v2EraDatabase(); const next = await reopen(app)
    await expect(next.integrity.initializeIntegrityKey()).rejects.toThrow(/will not be regenerated/)
    expect(next.integrity.canOfferBoundaryMigration()).toBe(true)
  })

  it('migrates an intact database and every chain verifies afterwards', async () => {
    const { app, caseId } = await v2EraDatabase(); const next = await reopen(app)
    expect(next.migration.assessBoundaryMigration()).toMatchObject({ safe: true, reasons: [] })
    next.migration.performBoundaryMigration()
    expect(next.activity.checkActivityIntegrity().valid).toBe(true)
    expect(next.custody.checkCustodyIntegrity(caseId).valid).toBe(true)
    const again = await reopen(app); await expect(again.integrity.initializeIntegrityKey()).resolves.toBeUndefined()
    expect(() => next.migration.performBoundaryMigration()).toThrow()
  })

  it('accepts a legacy SHA-256 case that predates HMAC protection and reports it as unauthenticated', async () => {
    const app = await loadApp(); await app.integrity.initializeIntegrityKey()
    const old = newCase(app, 'C-OLD', 'Old case'); insertLegacyCustodyChain(app, old.id)   // lower ids than any HMAC row
    app.activity.addActivity('x', '1'); const fresh = newCase(app, 'C-NEW'); hmacCustody(app, fresh.id)
    removeBoundaryMarker(app)
    const next = await reopen(app); const result = next.migration.assessBoundaryMigration()
    expect(result.safe).toBe(true); expect(result.legacyPreHmacCases).toEqual([old.id])
    next.migration.performBoundaryMigration()
    expect(next.custody.checkCustodyIntegrity(old.id).valid).toBe(true)
    expect(next.custody.checkCustodyIntegrity(fresh.id).valid).toBe(true)
  })

  it('rejects a SHA-256-only case written after HMAC protection started', async () => {
    const app = await loadApp(); await app.integrity.initializeIntegrityKey()
    app.activity.addActivity('x', '1'); const fresh = newCase(app, 'C-NEW'); hmacCustody(app, fresh.id)
    const late = newCase(app, 'C-LATE'); insertLegacyCustodyChain(app, late.id, '2026-12-0')   // ids above an HMAC row
    removeBoundaryMarker(app)
    const next = await reopen(app); const result = next.migration.assessBoundaryMigration()
    expect(result.safe).toBe(false); expect(result.reasons.join(' ')).toContain(late.id)
    expect(() => next.migration.performBoundaryMigration()).toThrow()
    expect(next.integrity.canOfferBoundaryMigration()).toBe(true)   // still no marker was created
  })

  it('rejects legacy-looking custody rows reinserted after the first HMAC custody id', async () => {
    const app = await loadApp(); await app.integrity.initializeIntegrityKey()
    const old = newCase(app, 'C-OLD', 'Old case'); insertLegacyCustodyChain(app, old.id)
    const fresh = newCase(app, 'C-NEW', 'New case'); hmacCustody(app, fresh.id)
    dropTriggers(app)
    app.getDB().prepare('DELETE FROM custody WHERE case_id = ?').run(old.id)
    insertLegacyCustodyChain(app, old.id, '2020-01-0') // retained old timestamps, but SQLite assigns ids above the HMAC anchor
    removeBoundaryMarker(app)
    const result = (await reopen(app)).migration.assessBoundaryMigration()
    expect(result.safe).toBe(false)
    expect(result.reasons.join(' ')).toContain(old.id)
  })

  it('rejects an edited HMAC row and names where the chain broke', async () => {
    const { app } = await v2EraDatabase(); dropTriggers(app)
    app.getDB().prepare("UPDATE activity SET description = 'EVIL' WHERE id = 1").run()
    const result = (await reopen(app)).migration.assessBoundaryMigration()
    expect(result.safe).toBe(false); expect(result.reasons.join(' ')).toMatch(/registro 1/)
  })

  it('rejects a forged SHA-256 row appended to the activity chain', async () => {
    const { app } = await v2EraDatabase(); dropTriggers(app)
    const last = app.getDB().prepare('SELECT row_hash FROM activity ORDER BY id DESC LIMIT 1').get() as { row_hash: string }
    app.getDB().prepare("INSERT INTO activity (event_type, description, case_id, timestamp, actor, app_version, metadata, hash_version, prev_hash, row_hash) VALUES ('f','f',NULL,'2026-01-01','x','1','{}',1,?,'00')").run(last.row_hash)
    expect((await reopen(app)).migration.assessBoundaryMigration().safe).toBe(false)
  })

  it('rejects a custody chain rewritten entirely as v1 after HMAC protection started', async () => {
    const { app, caseId } = await v2EraDatabase(); dropTriggers(app)
    let prev = ''
    for (const r of app.getDB().prepare('SELECT * FROM custody ORDER BY id').all() as { id: number; action: string; actor: string; description: string; timestamp: string }[]) {
      const h = createHash('sha256').update(JSON.stringify({ case_id: caseId, action: r.action, actor: r.actor, description: r.description, timestamp: r.timestamp, prev_hash: prev })).digest('hex')
      app.getDB().prepare('UPDATE custody SET hash_version = 1, prev_hash = ?, row_hash = ? WHERE id = ?').run(prev, h, r.id); prev = h
    }
    const result = (await reopen(app)).migration.assessBoundaryMigration()
    expect(result.safe).toBe(false)
  })

  it('rejects a database whose activity chain has no HMAC rows at all', async () => {
    const { app } = await v2EraDatabase(); dropTriggers(app)
    let prev = ''
    for (const r of app.getDB().prepare('SELECT * FROM activity ORDER BY id').all() as { id: number; event_type: string; description: string; timestamp: string }[]) {
      const h = createHash('sha256').update(JSON.stringify({ event_type: r.event_type, description: r.description, case_id: null, timestamp: r.timestamp, prev_hash: prev })).digest('hex')
      app.getDB().prepare('UPDATE activity SET hash_version = 1, prev_hash = ?, row_hash = ? WHERE id = ?').run(prev, h, r.id); prev = h
    }
    expect((await reopen(app)).migration.assessBoundaryMigration().reasons.join(' ')).toMatch(/ningún registro HMAC/)
  })
})
