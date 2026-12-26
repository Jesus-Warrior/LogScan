import fs from 'fs'
import os from 'os'
import path from 'path'
import { describe, expect, it } from 'vitest'
import { migrateLegacyUserData } from '../src/main/userDataMigration'

describe('LogScan user-data migration', () => {
  it('copies the prior database and sidecars without deleting the source profile', () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'logscan-migration-'))
    const appData = path.join(root, 'appdata')
    const oldProfile = path.join(appData, 'ArtifactScope')
    const newProfile = path.join(appData, 'LogScan')
    fs.mkdirSync(oldProfile, { recursive: true })
    fs.writeFileSync(path.join(oldProfile, 'artifactscope.db'), 'database')
    fs.writeFileSync(path.join(oldProfile, 'artifactscope.db-wal'), 'wal')
    fs.mkdirSync(path.join(oldProfile, 'Local Storage'), { recursive: true })
    fs.writeFileSync(path.join(oldProfile, 'Local Storage', 'prefs'), 'preferences')

    expect(migrateLegacyUserData(newProfile, appData)).toBe(oldProfile)
    expect(fs.readFileSync(path.join(newProfile, 'logscan.db'), 'utf8')).toBe('database')
    expect(fs.readFileSync(path.join(newProfile, 'logscan.db-wal'), 'utf8')).toBe('wal')
    expect(fs.readFileSync(path.join(newProfile, 'Local Storage', 'prefs'), 'utf8')).toBe('preferences')
    expect(fs.existsSync(path.join(oldProfile, 'artifactscope.db'))).toBe(true)
  })

  it('does not overwrite a database already created in the LogScan profile', () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'logscan-migration-'))
    const appData = path.join(root, 'appdata')
    const oldProfile = path.join(appData, 'artifactscope')
    const newProfile = path.join(appData, 'LogScan')
    fs.mkdirSync(oldProfile, { recursive: true })
    fs.mkdirSync(newProfile, { recursive: true })
    fs.writeFileSync(path.join(oldProfile, 'artifactscope.db'), 'old database')
    fs.writeFileSync(path.join(newProfile, 'logscan.db'), 'current database')

    expect(migrateLegacyUserData(newProfile, appData)).toBeNull()
    expect(fs.readFileSync(path.join(newProfile, 'logscan.db'), 'utf8')).toBe('current database')
  })

  it('keeps the old encryption state file and skips instance locks', () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'logscan-migration-'))
    const appData = path.join(root, 'appdata')
    const oldProfile = path.join(appData, 'ArtifactScope')
    const newProfile = path.join(appData, 'LogScan')
    fs.mkdirSync(oldProfile, { recursive: true })
    fs.mkdirSync(newProfile, { recursive: true })
    fs.writeFileSync(path.join(oldProfile, 'artifactscope.db'), 'database')
    fs.writeFileSync(path.join(oldProfile, 'Local State'), 'old key')
    fs.writeFileSync(path.join(oldProfile, 'SingletonLock'), 'lock')
    fs.writeFileSync(path.join(newProfile, 'Local State'), 'new key')

    migrateLegacyUserData(newProfile, appData)

    expect(fs.readFileSync(path.join(newProfile, 'Local State'), 'utf8')).toBe('old key')
    expect(fs.existsSync(path.join(newProfile, 'SingletonLock'))).toBe(false)
    expect(fs.existsSync(path.join(newProfile, 'logscan.db.partial'))).toBe(false)
  })

  it('replaces the leftovers of an interrupted copy', () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'logscan-migration-'))
    const appData = path.join(root, 'appdata')
    const oldProfile = path.join(appData, 'ArtifactScope')
    const newProfile = path.join(appData, 'LogScan')
    fs.mkdirSync(path.join(oldProfile, 'Local Storage'), { recursive: true })
    fs.mkdirSync(path.join(newProfile, 'Local Storage'), { recursive: true })
    fs.writeFileSync(path.join(oldProfile, 'artifactscope.db'), 'database')
    fs.writeFileSync(path.join(oldProfile, 'artifactscope.db-wal'), 'complete wal')
    fs.writeFileSync(path.join(oldProfile, 'Local Storage', 'prefs'), 'preferences')
    fs.writeFileSync(path.join(newProfile, 'logscan.db-wal'), 'comp')
    fs.writeFileSync(path.join(newProfile, 'logscan.db-shm'), 'stale')
    fs.writeFileSync(path.join(newProfile, 'Local Storage', 'prefs'), 'pref')

    migrateLegacyUserData(newProfile, appData)

    expect(fs.readFileSync(path.join(newProfile, 'logscan.db-wal'), 'utf8')).toBe('complete wal')
    expect(fs.readFileSync(path.join(newProfile, 'Local Storage', 'prefs'), 'utf8')).toBe('preferences')
    expect(fs.existsSync(path.join(newProfile, 'logscan.db-shm'))).toBe(false)
  })
})
