import fs from 'fs'
import { describe, expect, it } from 'vitest'
import { dropTriggers, loadApp, newCase, tempFile } from './helpers'

async function setup(contents = 'original') {
  const app = await loadApp(); await app.integrity.initializeIntegrityKey()
  const { calculateEvidenceHashes } = await import('../src/main/forensics/hashCalculator')
  const { generateReport } = await import('../src/main/forensics/reportGenerator')
  const c = newCase(app); const file = tempFile(contents); const h = await calculateEvidenceHashes(file)
  const evidence = app.evidence.addEvidence({ case_id: c.id, name: 'disk', type: 'file', source_path: file, md5: h.md5, sha256: h.sha256, size_bytes: h.size, notes: '', added_by: '' })
  const intake = (e = evidence, hashes = h) => app.custody.addCustody({ case_id: c.id, action: 'evidence_intake', description: JSON.stringify({ evidence_id: e.id, name: e.name, source_path: file, md5: hashes.md5, sha256: hashes.sha256, size_bytes: hashes.size }), actor: '', timestamp: '', hash_version: 3 })
  return { app, c, file, evidence, h, intake, report: (extra = {}) => generateReport({ case_id: c.id, ...extra } as any) }
}
const status = (html: string) => /MISMATCH/.test(html) ? 'MISMATCH' : /ANOMALY/.test(html) ? 'ANOMALY' : /Verified \(current/.test(html) ? 'VERIFIED' : /Unable to verify/.test(html) ? 'UNAVAILABLE' : /Not verified/.test(html) ? 'NOT_VERIFIED' : 'OTHER'

describe('report', () => {
  it('verifies an untouched file against the original intake record and prints full hashes', async () => {
    const t = await setup(); t.intake(); const html = await t.report()
    expect(status(html)).toBe('VERIFIED'); expect(html).toContain(t.h.sha256); expect(html).toContain(t.h.md5)   // not truncated (audit item)
    expect(html).toMatch(/Head hash/)
  })

  it('flags a modified file and records the mismatch in custody exactly once', async () => {
    const t = await setup(); t.intake(); fs.writeFileSync(t.file, 'TAMPERED!')
    expect(status(await t.report())).toBe('MISMATCH'); await t.report()
    expect(t.app.custody.listCustody(t.c.id).filter(r => r.action === 'evidence_integrity_mismatch')).toHaveLength(1)
  })

  it('is not fooled by editing the evidence row (hashes live in the intake record)', async () => {
    const t = await setup(); t.intake(); fs.writeFileSync(t.file, 'TAMPERED!')
    expect(() => t.app.getDB().prepare("UPDATE evidence SET sha256 = 'f'").run()).toThrow(/immutable/)   // database trigger
    dropTriggers(t.app)   // an attacker with file access can remove it, but the report still reads the signed intake record
    t.app.getDB().prepare("UPDATE evidence SET sha256 = 'f', md5 = 'f', size_bytes = 9").run()
    expect(status(await t.report())).toBe('MISMATCH')
  })

  it('treats a second intake record as an anomaly, not as a new baseline', async () => {
    const t = await setup(); t.intake(); fs.writeFileSync(t.file, 'TAMPERED!')
    const { calculateEvidenceHashes } = await import('../src/main/forensics/hashCalculator')
    t.intake(t.evidence, await calculateEvidenceHashes(t.file))
    expect(status(await t.report())).toBe('ANOMALY')
    expect(t.app.custody.listCustody(t.c.id).some(r => r.action === 'evidence_intake_duplicate_detected')).toBe(true)
  })

  it('reports unavailable or unrecorded evidence instead of claiming verification', async () => {
    const t = await setup(); t.intake(); fs.rmSync(t.file)
    expect(status(await t.report())).toBe('UNAVAILABLE')
    const none = await setup(); expect(status(await none.report())).toBe('NOT_VERIFIED')
  })

  it('discloses unauthenticated legacy rows and includes the activity log on request (regression: include_activity)', async () => {
    const t = await setup(); t.intake(); t.app.activity.addActivity('probe', 'marker-event', t.c.id)
    const html = await t.report({ include_activity: true })
    expect(html).toContain('marker-event'); expect(html).toMatch(/HMAC-authenticated/); expect(html).toMatch(/UTC|Z</)
  })

  it('escapes user-controlled text', async () => {
    const t = await setup(); t.intake()
    t.app.cases.updateCase(t.c.id, { name: '<script>alert(1)</script>', status: '"><img src=x>' })
    const html = await t.report({ title: '<b>t</b>' })
    expect(html).not.toContain('<script>alert(1)</script>'); expect(html).not.toContain('"><img src=x>')
  })
})
