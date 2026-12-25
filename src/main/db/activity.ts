import { getDB } from './index'
import { createHash } from 'crypto'
import { app } from 'electron'
import { getChainBoundary, hasIntegrityBoundaryRecord, hmacRow, verifyHmacRow, verifyActivityHead, writeActivityHead, assertHeadIntact, assertIntegrityWritable } from './integrity'

export interface ActivityRow {
  id: number
  event_type: string
  description: string
  case_id: string | null
  timestamp: string
  actor: string
  app_version: string
  metadata: string
  hash_version: number
  prev_hash: string
  row_hash: string
}

export function listActivity(limit = 200): ActivityRow[] {
  return getDB().prepare('SELECT * FROM activity ORDER BY id DESC LIMIT ?').all(limit) as ActivityRow[]
}

export function listAllActivity(): ActivityRow[] {
  return getDB().prepare('SELECT * FROM activity ORDER BY id ASC').all() as ActivityRow[]
}

export function checkActivityIntegrity(): { valid: boolean; total: number; checked: number; broken_at: number | null; reason?: string } {
  const rows = listAllActivity()
  let boundary: { id: number; minVersion: number }
  try { boundary = getChainBoundary('activity') } catch { return { valid: false, total: rows.length, checked: 0, broken_at: rows[0]?.id ?? null, reason: hasIntegrityBoundaryRecord() ? 'boundary_invalid' : 'protection_uninitialized' } }
  if (!verifyActivityHead()) return { valid: false, total: rows.length, checked: 0, broken_at: rows.length ? rows[rows.length - 1].id : null, reason: 'chain_head_mismatch' }
  let prev = ''
  let hmacSeen = false
  for (let index = 0; index < rows.length; index++) {
    const row = rows[index]
    const hashVersion = row.hash_version ?? 1
    if ((hmacSeen && hashVersion < 2) || (row.id > boundary.id && hashVersion < boundary.minVersion)) return { valid: false, total: rows.length, checked: index + 1, broken_at: row.id, reason: 'chain_broken' }
    if (hashVersion >= 2) hmacSeen = true
    const validHash = hashVersion >= 3
      ? verifyHmacRow(activityPayload(row, prev), row.row_hash)
      : hashVersion === 2
        ? verifyHmacRow(activityPayload({ ...row, hash_version: 2 }, prev), row.row_hash)
      : legacyActivityHashes(row, prev).includes(row.row_hash)
    if (row.prev_hash !== prev || !validHash) {
      return { valid: false, total: rows.length, checked: index + 1, broken_at: row.id, reason: 'chain_broken' }
    }
    prev = row.row_hash
  }
  return { valid: true, total: rows.length, checked: rows.length, broken_at: null }
}

export function verifyActivityForBoundaryMigration(): { valid: boolean; total: number; hasHmac: boolean; broken_at: number | null } {
  const rows = listAllActivity()
  let prev = ''
  let hasHmac = false
  for (const row of rows) {
    const version = row.hash_version ?? 1
    if (version < 1 || version > 3 || (hasHmac && version < 2)) return { valid: false, total: rows.length, hasHmac, broken_at: row.id }
    if (version >= 2) hasHmac = true
    const validHash = version >= 3
      ? verifyHmacRow(activityPayload(row, prev), row.row_hash)
      : version === 2
        ? verifyHmacRow(activityPayload({ ...row, hash_version: 2 }, prev), row.row_hash)
        : version === 1 && legacyActivityHashes(row, prev).includes(row.row_hash)
    if (row.prev_hash !== prev || !validHash) return { valid: false, total: rows.length, hasHmac, broken_at: row.id }
    prev = row.row_hash
  }
  return { valid: true, total: rows.length, hasHmac, broken_at: null }
}

export function searchActivity(query: string): ActivityRow[] {
  return getDB().prepare(
    "SELECT * FROM activity WHERE description LIKE ? OR event_type LIKE ? ORDER BY id DESC LIMIT 500"
  ).all(`%${query}%`, `%${query}%`) as ActivityRow[]
}

export function addActivity(event_type: string, description: string, case_id?: string, details: Record<string, unknown> = {}): ActivityRow {
  assertIntegrityWritable()
  const db = getDB()
  const lastRow = db.prepare('SELECT row_hash FROM activity ORDER BY id DESC LIMIT 1').get() as { row_hash: string } | undefined
  const prev_hash = lastRow?.row_hash ?? ''
  const timestamp = new Date().toISOString()
  const actor = getActor(case_id)
  const app_version = app.getVersion()
  const metadata = JSON.stringify(sortObject(details))
  const row = { event_type, description, case_id: case_id ?? null, timestamp, actor, app_version, metadata, hash_version: 3, prev_hash }
  const row_hash = hmacRow(activityPayload(row, prev_hash))
  const insert = db.prepare(`
    INSERT INTO activity (event_type, description, case_id, timestamp, actor, app_version, metadata, hash_version, prev_hash, row_hash)
    VALUES (?, ?, ?, ?, ?, ?, ?, 3, ?, ?)
  `)
  const id = db.transaction(() => {
    assertHeadIntact('activity')
    const result = insert.run(event_type, description, case_id ?? null, timestamp, actor, app_version, metadata, prev_hash, row_hash)
    writeActivityHead()
    return result.lastInsertRowid
  })()
  return db.prepare('SELECT * FROM activity WHERE id = ?').get(id) as ActivityRow
}

function sortObject(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortObject)
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([key, item]) => [key, sortObject(item)]))
  }
  return value
}

function getActor(caseId?: string): string {
  const db = getDB()
  if (caseId) {
    const row = db.prepare('SELECT investigator FROM cases WHERE id = ?').get(caseId) as { investigator?: string } | undefined
    if (row?.investigator) return row.investigator
  }
  const row = db.prepare("SELECT value FROM settings WHERE key IN ('default_investigator', 'investigator_name') AND value <> '' ORDER BY CASE key WHEN 'default_investigator' THEN 0 ELSE 1 END LIMIT 1").get() as { value: string } | undefined
  return row?.value ?? 'Unknown investigator'
}

function activityPayload(row: Pick<ActivityRow, 'event_type' | 'description' | 'case_id' | 'timestamp' | 'actor' | 'app_version' | 'metadata' | 'hash_version'>, prevHash: string): string {
  let metadata: unknown = {}
  try { metadata = JSON.parse(row.metadata || '{}') } catch { metadata = row.metadata }
  const payload = { event_type: row.event_type, description: row.description, case_id: row.case_id ?? null, timestamp: row.timestamp, actor: row.actor, app_version: row.app_version, metadata, prev_hash: prevHash }
  return (row.hash_version ?? 2) >= 3 ? JSON.stringify({ ...payload, hash_version: row.hash_version }) : JSON.stringify(payload)
}

function legacyActivityHashes(row: ActivityRow, prevHash: string): string[] {
  const withNull = JSON.stringify({ event_type: row.event_type, description: row.description, case_id: row.case_id ?? null, timestamp: row.timestamp, prev_hash: prevHash })
  const withoutCase = JSON.stringify({ event_type: row.event_type, description: row.description, timestamp: row.timestamp, prev_hash: prevHash })
  return [withNull, withoutCase].map(payload => createHash('sha256').update(payload).digest('hex'))
}

// Settings helpers
export function getSettings(): Record<string, string> {
  const rows = getDB().prepare('SELECT key, value FROM settings').all() as { key: string; value: string }[]
  return Object.fromEntries(rows.map(r => [r.key, r.value]))
}

export function setSettings(data: Record<string, string>): void {
  const db = getDB()
  const upsert = db.prepare('INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)')
  const tx = db.transaction(() => {
    for (const [k, v] of Object.entries(data)) upsert.run(k, String(v))
  })
  tx()
}

export function deleteSettings(keys: string[]): void {
  const stmt = getDB().prepare('DELETE FROM settings WHERE key = ?')
  const tx = getDB().transaction(() => keys.forEach(key => stmt.run(key)))
  tx()
}
