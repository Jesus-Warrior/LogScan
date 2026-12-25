import Database from 'better-sqlite3'
import { app } from 'electron'
import path from 'path'

let db: Database.Database

export function getDB(): Database.Database {
  return db
}

export function initDB(): void {
  const userDataPath = app.getPath('userData')
  const dbPath = path.join(userDataPath, 'artifactscope.db')

  db = new Database(dbPath)
  db.pragma('journal_mode = WAL')
  db.pragma('foreign_keys = ON')
  db.pragma('synchronous = NORMAL')

  runMigrations()
}

function runMigrations(): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS cases (
      id           TEXT PRIMARY KEY,
      name         TEXT NOT NULL,
      case_number  TEXT UNIQUE NOT NULL,
      investigator TEXT NOT NULL,
      agency       TEXT DEFAULT '',
      status       TEXT NOT NULL DEFAULT 'open',
      priority     TEXT NOT NULL DEFAULT 'medium',
      description  TEXT DEFAULT '',
      tags         TEXT DEFAULT '',
      created_at   TEXT NOT NULL,
      updated_at   TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS evidence (
      id           TEXT PRIMARY KEY,
      case_id      TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
      name         TEXT NOT NULL,
      type         TEXT NOT NULL,
      source_path  TEXT DEFAULT '',
      md5          TEXT DEFAULT '',
      sha256       TEXT DEFAULT '',
      size_bytes   INTEGER DEFAULT 0,
      notes        TEXT DEFAULT '',
      added_at     TEXT NOT NULL,
      added_by     TEXT DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS custody (
      id           INTEGER PRIMARY KEY AUTOINCREMENT,
      case_id      TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
      action       TEXT NOT NULL,
      actor        TEXT NOT NULL,
      description  TEXT DEFAULT '',
      timestamp    TEXT NOT NULL,
      prev_hash    TEXT DEFAULT '',
      row_hash     TEXT DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS hashes (
      hash         TEXT PRIMARY KEY,
      algorithm    TEXT NOT NULL DEFAULT 'sha256',
      classification TEXT NOT NULL DEFAULT 'unknown',
      filename     TEXT DEFAULT '',
      notes        TEXT DEFAULT '',
      added_at     TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS activity (
      id           INTEGER PRIMARY KEY AUTOINCREMENT,
      event_type   TEXT NOT NULL,
      description  TEXT NOT NULL,
      case_id      TEXT DEFAULT NULL,
      timestamp    TEXT NOT NULL,
      prev_hash    TEXT DEFAULT '',
      row_hash     TEXT DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS settings (
      key   TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_evidence_case    ON evidence(case_id);
    CREATE INDEX IF NOT EXISTS idx_custody_case     ON custody(case_id);
    CREATE INDEX IF NOT EXISTS idx_activity_type    ON activity(event_type);
    CREATE INDEX IF NOT EXISTS idx_activity_ts      ON activity(timestamp);
    CREATE INDEX IF NOT EXISTS idx_hashes_class     ON hashes(classification);
  `)

  migrateSchema()

  // Seed default settings
  const defaults: Record<string, string> = {
    investigator_name:  '',
    agency:             '',
    virustotal_api_key: '',
    theme:              'dark',
    default_hash_algo:  'sha256',
  }
  const insertSetting = db.prepare(
    'INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)'
  )
  const tx = db.transaction(() => {
    for (const [k, v] of Object.entries(defaults)) insertSetting.run(k, v)
  })
  tx()
}

function migrateSchema(): void {
  const currentVersion = Number((db.pragma('user_version', { simple: true }) as number | bigint) ?? 0)
  if (currentVersion > 2) throw new Error(`Database schema version ${currentVersion} is newer than this application supports.`)
  if (currentVersion < 1) {
    const addColumnIfMissing = (table: string, column: string, declaration: string) => {
      const columns = db.prepare(`PRAGMA table_info(${table})`).all() as { name: string }[]
      if (!columns.some(item => item.name === column)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${declaration}`)
    }
    const migrate = db.transaction(() => {
      addColumnIfMissing('cases', 'archived_at', 'TEXT DEFAULT NULL')
      addColumnIfMissing('activity', 'actor', "TEXT NOT NULL DEFAULT ''")
      addColumnIfMissing('activity', 'app_version', "TEXT NOT NULL DEFAULT ''")
      addColumnIfMissing('activity', 'metadata', "TEXT NOT NULL DEFAULT '{}'")
      addColumnIfMissing('activity', 'hash_version', 'INTEGER NOT NULL DEFAULT 1')
      addColumnIfMissing('custody', 'hash_version', 'INTEGER NOT NULL DEFAULT 1')
      db.exec(`
        CREATE TRIGGER IF NOT EXISTS activity_no_update BEFORE UPDATE ON activity
        BEGIN SELECT RAISE(ABORT, 'Activity records are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS activity_no_delete BEFORE DELETE ON activity
        BEGIN SELECT RAISE(ABORT, 'Activity records are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS custody_no_update BEFORE UPDATE ON custody
        BEGIN SELECT RAISE(ABORT, 'Custody records are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS custody_no_delete BEFORE DELETE ON custody
        BEGIN SELECT RAISE(ABORT, 'Custody records are append-only'); END;
      `)
      db.pragma('user_version = 1')
    })
    migrate()
  }
  const versionAfterV1 = Number((db.pragma('user_version', { simple: true }) as number | bigint) ?? 0)
  if (versionAfterV1 < 2) {
    const migrate = db.transaction(() => {
      db.exec(`
        CREATE TRIGGER IF NOT EXISTS evidence_intake_immutable
        BEFORE UPDATE OF source_path, md5, sha256, size_bytes ON evidence
        BEGIN SELECT RAISE(ABORT, 'Evidence intake values are immutable'); END;
      `)
      db.pragma('user_version = 2')
    })
    migrate()
  }
}
