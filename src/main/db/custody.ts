import { getDB } from './index'
import { createHash } from 'crypto'
import { getChainBoundary, hasIntegrityBoundaryRecord, hmacRow, verifyHmacRow, verifyCustodyHead, writeCustodyHead, assertHeadIntact, assertIntegrityWritable } from './integrity'

export interface CustodyRow {
  id: number
  case_id: string
  action: string
  actor: string
  description: string
  timestamp: string
  hash_version: number
  prev_hash: string
  row_hash: string
}

export function listCustody(caseId: string): CustodyRow[] {
  return getDB().prepare('SELECT * FROM custody WHERE case_id = ? ORDER BY id ASC').all(caseId) as CustodyRow[]
}

export function addCustody(data: Omit<CustodyRow, 'id' | 'prev_hash' | 'row_hash'>): CustodyRow {
  assertIntegrityWritable()
  const db = getDB()
  const caseData = db.prepare('SELECT investigator FROM cases WHERE id = ?').get(data.case_id) as { investigator?: string } | undefined
  const settings = db.prepare("SELECT value FROM settings WHERE key IN ('default_investigator', 'investigator_name') AND value <> '' ORDER BY CASE key WHEN 'default_investigator' THEN 0 ELSE 1 END LIMIT 1").get() as { value: string } | undefined
  const actor = caseData?.investigator || settings?.value || 'Unknown investigator'
  const timestamp = new Date().toISOString()
  const description = data.description ?? ''
  const lastRow = db.prepare('SELECT row_hash FROM custody WHERE case_id = ? ORDER BY id DESC LIMIT 1').get(data.case_id) as { row_hash: string } | undefined
  const prev_hash = lastRow?.row_hash ?? ''
  const payload = custodyPayload({ case_id: data.case_id, action: data.action, actor, description, timestamp, hash_version: 3 }, prev_hash)
  const row_hash = hmacRow(payload)

  const insert = db.prepare(`
    INSERT INTO custody (case_id, action, actor, description, timestamp, hash_version, prev_hash, row_hash)
    VALUES (?, ?, ?, ?, ?, 3, ?, ?)
  `)
  const lastInsertRowid = db.transaction(() => {
    assertHeadIntact('custody', data.case_id)
    const result = insert.run(data.case_id, data.action, actor, description, timestamp, prev_hash, row_hash)
    writeCustodyHead(data.case_id)
    return result.lastInsertRowid
  })()

  return db.prepare('SELECT * FROM custody WHERE id = ?').get(lastInsertRowid) as CustodyRow
}

export function checkCustodyIntegrity(caseId: string): { valid: boolean; total: number; checked: number; broken_at: number | null; reason?: string } {
  const rows = listCustody(caseId)
  let boundary: { id: number; minVersion: number }
  try { boundary = getChainBoundary('custody') } catch { return { valid: false, total: rows.length, checked: 0, broken_at: rows[0]?.id ?? null, reason: hasIntegrityBoundaryRecord() ? 'boundary_invalid' : 'protection_uninitialized' } }
  if (!verifyCustodyHead(caseId)) return { valid: false, total: rows.length, checked: 0, broken_at: rows.length ? rows[rows.length - 1].id : null, reason: 'chain_head_mismatch' }
  let prev = ''
  let hmacSeen = false
  for (let index = 0; index < rows.length; index++) {
    const row = rows[index]
    const hashVersion = row.hash_version ?? 1
    if ((hmacSeen && hashVersion < 2) || (row.id > boundary.id && hashVersion < boundary.minVersion)) return { valid: false, total: rows.length, checked: index + 1, broken_at: row.id, reason: 'chain_broken' }
    if (hashVersion >= 2) hmacSeen = true
    const validHash = hashVersion >= 2
      ? verifyHmacRow(custodyPayload(row, prev), row.row_hash)
      : legacyCustodyHashes(row, prev).includes(row.row_hash)
    if (row.prev_hash !== prev || !validHash) {
      return { valid: false, total: rows.length, checked: index + 1, broken_at: row.id, reason: 'chain_broken' }
    }
    prev = row.row_hash
  }
  return { valid: true, total: rows.length, checked: rows.length, broken_at: null }
}

export interface CustodyMigrationCheck {
  valid: boolean
  total: number
  /** Cases whose chain is SHA-256 only AND cannot be shown to predate HMAC protection. Block migration. */
  legacyOnlyCases: string[]
  /** Cases whose chain is SHA-256 only but sits entirely before the first HMAC record. Accepted as unauthenticated legacy. */
  legacyPreHmacCases: string[]
  broken_case: string | null
  broken_at: number | null
}

/**
 * Verifies every custody chain before an authenticated boundary marker is created for an existing database.
 * A case with no HMAC rows is accepted only if all of its rows come before the first HMAC row: custody rows
 * rewritten to v1 after HMAC protection existed keep their (later) ids, and re-inserted rows get higher ids,
 * so a downgrade cannot hide behind this exemption. Chronology uses the custody row id; when no custody row is
 * HMAC-protected it falls back to the first HMAC activity timestamp, and when nothing is protected yet there is
 * nothing to downgrade from.
 */
export function verifyCustodyForBoundaryMigration(): CustodyMigrationCheck {
  const db = getDB()
  const caseIds = (db.prepare('SELECT DISTINCT case_id FROM custody ORDER BY case_id').all() as { case_id: string }[]).map(row => row.case_id)
  const firstHmacCustody = (db.prepare('SELECT MIN(id) AS id FROM custody WHERE hash_version >= 2').get() as { id: number | null }).id
  const firstHmacActivity = (db.prepare('SELECT timestamp FROM activity WHERE hash_version >= 2 ORDER BY id ASC LIMIT 1').get() as { timestamp: string } | undefined)?.timestamp ?? null
  let total = 0
  const legacyOnlyCases: string[] = []
  const legacyPreHmacCases: string[] = []
  const fail = (caseId: string, rowId: number) => ({ valid: false, total, legacyOnlyCases, legacyPreHmacCases, broken_case: caseId, broken_at: rowId })
  for (const caseId of caseIds) {
    const rows = listCustody(caseId)
    total += rows.length
    let prev = ''
    let hasHmac = false
    for (const row of rows) {
      const version = row.hash_version ?? 1
      if (version < 1 || version > 3 || (hasHmac && version < 2)) return fail(caseId, row.id)
      if (version >= 2) hasHmac = true
      const validHash = version >= 2
        ? verifyHmacRow(custodyPayload(row, prev), row.row_hash)
        : version === 1 && legacyCustodyHashes(row, prev).includes(row.row_hash)
      if (row.prev_hash !== prev || !validHash) return fail(caseId, row.id)
      prev = row.row_hash
    }
    if (hasHmac) continue
    const predatesHmac = firstHmacCustody !== null
      ? rows.every(row => row.id < firstHmacCustody)
      : firstHmacActivity !== null
        ? rows.every(row => row.timestamp < firstHmacActivity)
        : true
    ;(predatesHmac ? legacyPreHmacCases : legacyOnlyCases).push(caseId)
  }
  return { valid: true, total, legacyOnlyCases, legacyPreHmacCases, broken_case: null, broken_at: null }
}

function custodyPayload(row: Pick<CustodyRow, 'case_id' | 'action' | 'actor' | 'description' | 'timestamp'> & { hash_version?: number }, prevHash: string): string {
  const payload = { case_id: row.case_id, action: row.action, actor: row.actor, description: row.description, timestamp: row.timestamp, prev_hash: prevHash }
  return row.hash_version && row.hash_version >= 3 ? JSON.stringify({ ...payload, hash_version: row.hash_version }) : JSON.stringify(payload)
}

function legacyCustodyHashes(row: CustodyRow, prevHash: string): string[] {
  const payload = custodyPayload(row, prevHash)
  return [createHash('sha256').update(payload).digest('hex')]
}
