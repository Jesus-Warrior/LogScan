import fs from 'fs'
import os from 'os'
import path from 'path'
import { createHash } from 'crypto'
import { vi } from 'vitest'

export interface AppOptions { keyring?: boolean; backend?: string; userData?: string }

/**
 * Loads a pristine copy of the main-process modules against a new (or given) userData directory.
 * Modules keep singletons (open database, cached key), so every call resets the module registry.
 */
export async function loadApp(options: AppOptions = {}) {
  vi.resetModules()
  const mock = await import('./mocks/electron')
  const userData = options.userData ?? fs.mkdtempSync(path.join(os.tmpdir(), 'logscan-test-'))
  mock.state.userData = userData
  mock.state.keyring = options.keyring ?? true
  mock.state.backend = options.backend ?? 'gnome_libsecret'
  mock.state.shouldReEncrypt = false
  mock.state.failAsyncEncryption = false
  mock.state.weakKeyring = false
  mock.state.sealVersion = 1
  mock.state.handlers.clear()
  mock.state.listeners.clear()
  mock.state.windows = []
  mock.state.focused = null
  mock.state.opened = []
  mock.state.utilityChildren = []
  const dbModule = await import('../src/main/db/index')
  const integrity = await import('../src/main/db/integrity')
  const activity = await import('../src/main/db/activity')
  const custody = await import('../src/main/db/custody')
  const cases = await import('../src/main/db/cases')
  const evidence = await import('../src/main/db/evidence')
  const migration = await import('../src/main/db/migration')
  dbModule.initDB()
  return { mock, userData, getDB: dbModule.getDB, integrity, activity, custody, cases, evidence, migration }
}
export type App = Awaited<ReturnType<typeof loadApp>>

export function newCase(app: App, number = 'C-1', name = 'Case') {
  return app.cases.createCase({ name, case_number: number, investigator: 'Ana', agency: '', status: 'open', priority: 'medium', description: '', tags: '' })
}

export function tempFile(contents: string | Buffer, name = 'evidence.bin'): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'logscan-file-'))
  const file = path.join(dir, name)
  fs.writeFileSync(file, contents)
  return file
}

export function dropTriggers(app: App): void {
  app.getDB().exec('DROP TRIGGER IF EXISTS activity_no_update; DROP TRIGGER IF EXISTS activity_no_delete; DROP TRIGGER IF EXISTS custody_no_update; DROP TRIGGER IF EXISTS custody_no_delete; DROP TRIGGER IF EXISTS evidence_intake_immutable;')
}

/** SHA-256 chain exactly as the original (pre-HMAC) application wrote custody rows. */
export function insertLegacyCustodyChain(app: App, caseId: string, timestampPrefix = '2025-01-0'): void {
  const db = app.getDB()
  let prev = ''
  ;['intake', 'transfer'].forEach((action, i) => {
    const timestamp = `${timestampPrefix}${i + 1}T00:00:00.000Z`
    const hash = createHash('sha256').update(JSON.stringify({ case_id: caseId, action, actor: 'Ana', description: '', timestamp, prev_hash: prev })).digest('hex')
    db.prepare('INSERT INTO custody (case_id, action, actor, description, timestamp, hash_version, prev_hash, row_hash) VALUES (?, ?, ?, ?, ?, 1, ?, ?)').run(caseId, action, 'Ana', '', timestamp, prev, hash)
    prev = hash
  })
}

/** Simulates a database written by builds that predate the authenticated boundary marker. */
export function removeBoundaryMarker(app: App): void {
  app.getDB().prepare("DELETE FROM settings WHERE key LIKE 'integrity_head:%'").run() // a pre-boundary database has no anchors either
  app.getDB().prepare("DELETE FROM settings WHERE key = 'integrity_chain_boundaries'").run()
}
