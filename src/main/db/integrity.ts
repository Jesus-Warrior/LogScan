import { safeStorage } from 'electron'
import { createHmac, randomBytes, timingSafeEqual } from 'crypto'
import { getDB } from './index'

const KEY_NAME = 'integrity_hmac_key'
const KEY_PREFIX = 'enc:v1:'
let cachedKey: Buffer | null = null
let allowKeyCreation = false
let integrityWritesAllowed = false

function getIntegrityKey(createIfMissing = false): Buffer {
  if (cachedKey) return cachedKey
  if (!safeStorage.isEncryptionAvailable()) {
    throw new Error('Secure storage is unavailable; integrity protected records cannot be written.')
  }
  const storageWithBackend = safeStorage as typeof safeStorage & { getSelectedStorageBackend?: () => string }
  const backend = storageWithBackend.getSelectedStorageBackend?.()
  if (backend === 'basic_text') {
    throw new Error('The selected secure storage backend (basic_text) does not protect the integrity key. Configure the operating system keyring.')
  }
  const db = getDB()
  const row = db.prepare('SELECT value FROM settings WHERE key = ?').get(KEY_NAME) as { value: string } | undefined
  if (row) {
    if (!row.value.startsWith(KEY_PREFIX)) throw new Error('The stored integrity key is invalid or unsupported.')
    const encrypted = Buffer.from(row.value.slice(KEY_PREFIX.length), 'base64')
    const key = Buffer.from(safeStorage.decryptString(encrypted), 'hex')
    if (key.length !== 32) throw new Error('The stored integrity key is damaged.')
    cachedKey = key
    return key
  }
  if (!createIfMissing || !allowKeyCreation) throw new Error('The integrity key is missing; it cannot be recreated during normal operation.')
  const key = randomBytes(32)
  const encrypted = safeStorage.encryptString(key.toString('hex')).toString('base64')
  db.prepare('INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)').run(KEY_NAME, `${KEY_PREFIX}${encrypted}`)
  cachedKey = key
  return key
}

export function initializeIntegrityKey(): void {
  integrityWritesAllowed = false
  const db = getDB()
  const existingKey = db.prepare('SELECT 1 AS present FROM settings WHERE key = ?').get(KEY_NAME)
  const existingBoundary = db.prepare('SELECT 1 AS present FROM settings WHERE key = ?').get(BOUNDARY_KEY)
  const hmacRows = db.prepare('SELECT EXISTS(SELECT 1 FROM activity WHERE hash_version >= 2) OR EXISTS(SELECT 1 FROM custody WHERE hash_version >= 2) AS present').get() as { present: number }
  const keyExists = Boolean(existingKey)
  const boundaryExists = Boolean(existingBoundary)
  if (keyExists !== boundaryExists || (hmacRows.present && (!keyExists || !boundaryExists))) {
    throw new Error('The integrity key or authenticated chain boundary is missing; protected integrity state will not be regenerated.')
  }
  allowKeyCreation = !keyExists && !boundaryExists && !hmacRows.present
  getIntegrityKey(allowKeyCreation)
  if (!existingBoundary) initializeChainBoundaries()
  else {
    getChainBoundary('activity')
    getChainBoundary('custody')
  }
  allowKeyCreation = false
  integrityWritesAllowed = true
}

export function disableIntegrityWrites(): void { integrityWritesAllowed = false; allowKeyCreation = false }
export function enableIntegrityWrites(): void { integrityWritesAllowed = true; allowKeyCreation = false }
export function assertIntegrityWritable(): void {
  if (!integrityWritesAllowed) throw new Error('Integrity protection is unavailable or failed verification. Protected records are read-only until the integrity state is repaired.')
}

export function integrityWritesAvailable(): boolean { return integrityWritesAllowed }

export function canOfferBoundaryMigration(): boolean {
  const db = getDB()
  const key = db.prepare('SELECT 1 FROM settings WHERE key = ?').get(KEY_NAME)
  const boundary = db.prepare('SELECT 1 FROM settings WHERE key = ?').get(BOUNDARY_KEY)
  // Anchors without a boundary mean the boundary was removed: not a legitimate old database.
  const anchors = db.prepare("SELECT 1 FROM settings WHERE key LIKE 'integrity_head:%' LIMIT 1").get()
  return Boolean(key) && !boundary && !anchors
}

export function hasIntegrityBoundaryRecord(): boolean {
  return Boolean(getDB().prepare('SELECT 1 FROM settings WHERE key = ?').get(BOUNDARY_KEY))
}

export function createBoundaryAfterVerifiedMigration(): void {
  const db = getDB()
  const key = db.prepare('SELECT 1 FROM settings WHERE key = ?').get(KEY_NAME)
  const boundary = db.prepare('SELECT 1 FROM settings WHERE key = ?').get(BOUNDARY_KEY)
  if (!key || boundary) throw new Error('The database is not in a migratable integrity-boundary state.')
  getIntegrityKey()
  db.transaction(initializeChainBoundaries)()
  enableIntegrityWrites()
}

const BOUNDARY_KEY = 'integrity_chain_boundaries'
type ChainBoundaries = { activity: { id: number; minVersion: number }; custody: { id: number; minVersion: number }; headsInitialized?: boolean }

function initializeChainBoundaries(): void {
  const db = getDB()
  const existing = db.prepare('SELECT value FROM settings WHERE key = ?').get(BOUNDARY_KEY) as { value: string } | undefined
  if (existing) return
  const boundary = (table: 'activity' | 'custody') => {
    const row = db.prepare(`SELECT COALESCE(MAX(id), 0) AS id, COUNT(*) AS count FROM ${table}`).get() as { id: number; count: number }
    const legacy = db.prepare(`SELECT COALESCE(MAX(id), 0) AS id FROM ${table} WHERE hash_version < 2`).get() as { id: number }
    return { id: Number(legacy.id), minVersion: Number(row.count) === 0 ? 3 : 2 }
  }
  const boundaries: ChainBoundaries = { activity: boundary('activity'), custody: boundary('custody') }
  const payload = JSON.stringify(boundaries)
  db.prepare('INSERT INTO settings (key, value) VALUES (?, ?)').run(BOUNDARY_KEY, `${payload}.${hmacRow(payload)}`)
}

export function getChainBoundary(chain: 'activity' | 'custody'): { id: number; minVersion: number } {
  const row = getDB().prepare('SELECT value FROM settings WHERE key = ?').get(BOUNDARY_KEY) as { value: string } | undefined
  if (!row) throw new Error('The authenticated integrity chain boundary is missing.')
  const separator = row.value.lastIndexOf('.')
  if (separator < 0) throw new Error('The authenticated integrity chain boundary is malformed.')
  const payload = row.value.slice(0, separator)
  const signature = row.value.slice(separator + 1)
  if (!verifyHmacRow(payload, signature)) throw new Error('The authenticated integrity chain boundary failed verification.')
  const parsed = JSON.parse(payload) as ChainBoundaries
  for (const item of [parsed.activity, parsed.custody]) {
    if (!Number.isSafeInteger(item.id) || !Number.isSafeInteger(item.minVersion) || ![2, 3].includes(item.minVersion)) throw new Error('The authenticated integrity chain boundary is invalid.')
  }
  return parsed[chain]
}

function headKey(chain: 'activity' | 'custody', caseId?: string): string {
  return chain === 'activity' ? 'integrity_head:activity' : `integrity_head:custody:${caseId}`
}

function writeHead(chain: 'activity' | 'custody', caseId?: string): void {
  const db = getDB()
  const where = chain === 'activity' ? '' : ' WHERE case_id = @caseId'
  const params = chain === 'activity' ? {} : { caseId }
  const row = db.prepare(`SELECT COUNT(*) AS n, (SELECT row_hash FROM ${chain}${where} ORDER BY id DESC LIMIT 1) AS head FROM ${chain}${where}`).get(params) as { n: number; head: string | null }
  const body = JSON.stringify({ chain, caseId: caseId ?? null, n: row.n, head: row.head ?? '' })
  db.prepare('INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)').run(headKey(chain, caseId), `${body}.${hmacRow(body)}`)
}

export function writeActivityHead(): void { writeHead('activity') }
export function writeCustodyHead(caseId: string): void { writeHead('custody', caseId) }

function verifyHead(chain: 'activity' | 'custody', caseId?: string): boolean {
  const db = getDB()
  const row = db.prepare('SELECT value FROM settings WHERE key = ?').get(headKey(chain, caseId)) as { value: string } | undefined
  if (!row) return false
  const sep = row.value.lastIndexOf('.')
  if (sep < 0) return false
  const body = row.value.slice(0, sep)
  if (!verifyHmacRow(body, row.value.slice(sep + 1))) return false
  let saved: { chain: string; caseId: string | null; n: number; head: string }
  try { saved = JSON.parse(body) as typeof saved } catch { return false }
  const where = chain === 'activity' ? '' : ' WHERE case_id = @caseId'
  const params = chain === 'activity' ? {} : { caseId }
  const current = db.prepare(`SELECT COUNT(*) AS n, (SELECT row_hash FROM ${chain}${where} ORDER BY id DESC LIMIT 1) AS head FROM ${chain}${where}`).get(params) as { n: number; head: string | null }
  return saved.chain === chain && saved.caseId === (caseId ?? null) && saved.n === current.n && saved.head === (current.head ?? '')
}

export function hasChainHeadAnchors(): boolean {
  const row = getDB().prepare('SELECT value FROM settings WHERE key = ?').get(BOUNDARY_KEY) as { value: string } | undefined
  if (!row) return false
  try {
    const payload = row.value.slice(0, row.value.lastIndexOf('.'))
    return (JSON.parse(payload) as ChainBoundaries).headsInitialized === true
  } catch { return false }
}

export function verifyActivityHead(): boolean { return !hasChainHeadAnchors() || verifyHead('activity') }
export function verifyCustodyHead(caseId: string): boolean { return !hasChainHeadAnchors() || verifyHead('custody', caseId) }

/** Refuses to append (and re-sign) on top of a chain that no longer matches its anchor. */
export function assertHeadIntact(chain: 'activity' | 'custody', caseId?: string): void {
  if (hasChainHeadAnchors() && !verifyHead(chain, caseId)) {
    throw new Error(`The ${chain} chain does not match its signed anchor; no new records will be appended.`)
  }
}

/** One-time upgrade after the existing row HMAC chains have been independently verified. */
export function initializeChainHeadAnchors(): void {
  const db = getDB()
  if (hasChainHeadAnchors()) return
  const caseIds = (db.prepare('SELECT id FROM cases').all() as { id: string }[]).map(row => row.id)
  const tx = db.transaction(() => {
    writeActivityHead()
    for (const caseId of caseIds) writeCustodyHead(caseId)
    const current = db.prepare('SELECT value FROM settings WHERE key = ?').get(BOUNDARY_KEY) as { value: string }
    const oldPayload = current.value.slice(0, current.value.lastIndexOf('.'))
    const updated = { ...(JSON.parse(oldPayload) as ChainBoundaries), headsInitialized: true }
    const payload = JSON.stringify(updated)
    db.prepare('UPDATE settings SET value = ? WHERE key = ?').run(`${payload}.${hmacRow(payload)}`, BOUNDARY_KEY)
  })
  tx()
}

export function hmacRow(payload: string): string {
  return createHmac('sha256', getIntegrityKey()).update(payload).digest('hex')
}

export function verifyHmacRow(payload: string, expected: string): boolean {
  const actual = Buffer.from(hmacRow(payload), 'hex')
  const target = Buffer.from(expected, 'hex')
  return actual.length === target.length && timingSafeEqual(actual, target)
}
