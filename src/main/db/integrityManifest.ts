import { createHash } from 'crypto'
import { getDB } from './index'
import { checkActivityIntegrity } from './activity'
import { checkCustodyIntegrity } from './custody'

interface ChainHead { count: number; head: string }
interface ManifestBody {
  format: 'LogScan integrity checkpoint' | 'ArtifactScope integrity checkpoint'
  version: 1
  created_at: string
  activity: ChainHead
  custody: Array<{ case_id: string } & ChainHead>
}

export interface IntegrityManifest extends ManifestBody { sha256: string }

export interface ManifestVerification {
  valid: boolean
  reason: string | null
  activity: { matches: boolean; expected: ChainHead | null; actual: ChainHead; chain_valid: boolean }
  custody: Array<{ case_id: string; matches: boolean; expected: ChainHead | null; actual: ChainHead; chain_valid: boolean }>
  missing_cases: string[]
  new_cases: string[]
}

function chainHead(table: 'activity' | 'custody', caseId?: string): ChainHead {
  const where = table === 'custody' ? ' WHERE case_id = @caseId' : ''
  const query = `SELECT COUNT(*) AS count, (SELECT row_hash FROM ${table}${where} ORDER BY id DESC LIMIT 1) AS head FROM ${table}${where}`
  const row = (table === 'custody' ? getDB().prepare(query).get({ caseId }) : getDB().prepare(query).get()) as { count: number; head: string | null }
  return { count: Number(row.count), head: row.head ?? '' }
}

/** True when the chain still contains the checkpoint: same hash at the same position, possibly followed by newer rows. */
function extendsCheckpoint(table: 'activity' | 'custody', expected: ChainHead, caseId?: string): boolean {
  if (expected.count === 0) return expected.head === ''
  const where = table === 'custody' ? ' WHERE case_id = @caseId' : ''
  const query = getDB().prepare(`SELECT row_hash FROM ${table}${where} ORDER BY id LIMIT 1 OFFSET @offset`)
  const row = query.get(table === 'custody' ? { caseId, offset: expected.count - 1 } : { offset: expected.count - 1 }) as { row_hash: string } | undefined
  return row?.row_hash === expected.head
}

function caseIds(): string[] {
  return (getDB().prepare(`
    SELECT id AS case_id FROM cases
    UNION SELECT substr(key, length('integrity_head:custody:') + 1) AS case_id
      FROM settings WHERE key LIKE 'integrity_head:custody:%'
    UNION SELECT DISTINCT case_id FROM custody
    ORDER BY case_id
  `).all() as { case_id: string }[]).map(row => row.case_id)
}

function checksum(body: ManifestBody): string {
  return createHash('sha256').update(JSON.stringify(body)).digest('hex')
}

export function createIntegrityManifest(): IntegrityManifest {
  const activityCheck = checkActivityIntegrity()
  if (!activityCheck.valid) throw new Error(`Cannot checkpoint an invalid activity chain (${activityCheck.reason ?? 'integrity failure'}).`)
  const custody = caseIds().map(case_id => {
    const checked = checkCustodyIntegrity(case_id)
    if (!checked.valid) throw new Error(`Cannot checkpoint invalid custody for case ${case_id} (${checked.reason ?? 'integrity failure'}).`)
    return { case_id, ...chainHead('custody', case_id) }
  })
  const body: ManifestBody = {
    format: 'LogScan integrity checkpoint',
    version: 1,
    created_at: new Date().toISOString(),
    activity: chainHead('activity'),
    custody,
  }
  return { ...body, sha256: checksum(body) }
}

export function verifyIntegrityManifest(value: unknown): ManifestVerification {
  const manifest = value as Partial<IntegrityManifest> | null
  const fail = (reason: string): ManifestVerification => ({ valid: false, reason, activity: { matches: false, expected: null, actual: chainHead('activity'), chain_valid: false }, custody: [], missing_cases: [], new_cases: [] })
  if (!manifest || (manifest.format !== 'LogScan integrity checkpoint' && manifest.format !== 'ArtifactScope integrity checkpoint') || manifest.version !== 1 || !manifest.activity || !Array.isArray(manifest.custody) || typeof manifest.sha256 !== 'string') return fail('Unsupported or malformed integrity checkpoint.')
  if (!Number.isSafeInteger(manifest.activity.count) || typeof manifest.activity.head !== 'string' || manifest.custody.some(item => !item || typeof item.case_id !== 'string' || !Number.isSafeInteger(item.count) || typeof item.head !== 'string')) return fail('Checkpoint chain fields are malformed.')
  const body: ManifestBody = { format: manifest.format, version: 1, created_at: String(manifest.created_at ?? ''), activity: manifest.activity, custody: manifest.custody }
  if (!/^[a-f0-9]{64}$/i.test(manifest.sha256) || checksum(body) !== manifest.sha256.toLowerCase()) return fail('The checkpoint file checksum is invalid or the file was edited.')
  const actualActivity = chainHead('activity')
  const activityValid = checkActivityIntegrity().valid
  const expectedCases = new Map(manifest.custody.map(item => [item.case_id, item]))
  const currentIds = caseIds()
  const currentSet = new Set(currentIds)
  const expectedSet = new Set(expectedCases.keys())
  const custody = [...new Set([...currentIds, ...expectedCases.keys()])].map(case_id => {
    const expected = expectedCases.get(case_id) ?? null
    const actual = chainHead('custody', case_id)
    const chain_valid = currentSet.has(case_id) ? checkCustodyIntegrity(case_id).valid : true
    return { case_id, matches: chain_valid && (!expected || extendsCheckpoint('custody', expected, case_id)), expected, actual, chain_valid }
  })
  const activityMatches = activityValid && extendsCheckpoint('activity', manifest.activity)
  // A case without custody rows can be deleted legitimately.
  const missing_cases = [...expectedSet].filter(id => !currentSet.has(id) && (expectedCases.get(id)?.count ?? 0) > 0)
  const new_cases = [...currentSet].filter(id => !expectedSet.has(id))
  const valid = activityMatches && custody.every(item => item.matches) && missing_cases.length === 0
  return { valid, reason: valid ? null : 'The current database does not match the external checkpoint. Treat the whole database as untrusted.', activity: { matches: activityMatches, expected: manifest.activity, actual: actualActivity, chain_valid: activityValid }, custody, missing_cases, new_cases }
}
