import fs from 'fs'
import path from 'path'

const CURRENT_DATABASE = 'logscan.db'
const LEGACY_DATABASE = 'artifactscope.db'

function renamedDatabaseName(name: string): string {
  if (name === LEGACY_DATABASE) return CURRENT_DATABASE
  if (name.startsWith(LEGACY_DATABASE + '-')) return CURRENT_DATABASE + name.slice(LEGACY_DATABASE.length)
  return name
}

/**
 * Copies the old profile into the new LogScan profile before SQLite is opened.
 * A finished LogScan database is never overwritten; the old profile is never removed.
 */
export function migrateLegacyUserData(userDataDirectory: string, appDataDirectory: string): string | null {
  fs.mkdirSync(userDataDirectory, { recursive: true })
  const currentDatabasePath = path.join(userDataDirectory, CURRENT_DATABASE)
  if (fs.existsSync(currentDatabasePath)) return null

  const inPlaceLegacyDatabase = path.join(userDataDirectory, LEGACY_DATABASE)
  if (fs.existsSync(inPlaceLegacyDatabase)) {
    for (const suffix of ['', '-wal', '-shm']) {
      const from = path.join(userDataDirectory, LEGACY_DATABASE + suffix)
      const to = path.join(userDataDirectory, CURRENT_DATABASE + suffix)
      if (fs.existsSync(from) && !fs.existsSync(to)) fs.renameSync(from, to)
    }
    return userDataDirectory
  }

  const candidates = ['ArtifactScope', 'artifactscope'].map(name => path.join(appDataDirectory, name))
  const source = candidates.find(candidate => {
    try { return path.resolve(candidate) !== path.resolve(userDataDirectory) && fs.existsSync(path.join(candidate, LEGACY_DATABASE)) }
    catch { return false }
  })
  if (!source) return null

  // Copy files before the main database so a WAL is present before SQLite opens.
  const entries = fs.readdirSync(source).sort((a, b) => {
    const aMain = a === LEGACY_DATABASE ? 1 : 0
    const bMain = b === LEGACY_DATABASE ? 1 : 0
    return aMain - bMain
  })
  // Without a finished database, anything already here is a leftover of an interrupted copy (or
  // files Chromium has just created), so it is replaced. A stale WAL must never meet the new database.
  for (const suffix of ['-wal', '-shm']) fs.rmSync(currentDatabasePath + suffix, { force: true })
  for (const entry of entries) {
    // Chromium's single-instance locks belong to the old process.
    if (entry.startsWith('Singleton')) continue
    const destination = path.join(userDataDirectory, renamedDatabaseName(entry))
    // The main database goes last and appears under its final name only once it is complete.
    const target = entry === LEGACY_DATABASE ? destination + '.partial' : destination
    fs.cpSync(path.join(source, entry), target, { recursive: true, force: true })
    if (target !== destination) fs.renameSync(target, destination)
  }
  if (!fs.existsSync(currentDatabasePath)) throw new Error('The previous LogScan database could not be copied into the new profile.')
  return source
}
