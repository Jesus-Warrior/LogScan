import Database from 'better-sqlite3'
import fs from 'fs'
import path from 'path'
import os from 'os'

export interface TableInfo {
  name: string
  row_count: number
  columns: { name: string; type: string; notnull: boolean; dflt_value: string | null; pk: boolean }[]
}

export interface DBBrowseResult {
  path: string
  tables: TableInfo[]
  views: string[]
  size: number
  page_size: number
  page_count: number
}

export interface QueryResult {
  columns: string[]
  rows: unknown[][]
  row_count: number
  truncated: boolean
}

function withCopy<T>(filePath: string, fn: (db: Database.Database) => T): T {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'as_sqlite_'))
  try {
    const copy = path.join(dir, 'evidence.db')
    fs.copyFileSync(filePath, copy)
    if (fs.existsSync(`${filePath}-wal`)) fs.copyFileSync(`${filePath}-wal`, `${copy}-wal`)
    const db = new Database(copy, { readonly: true, fileMustExist: true })
    try { return fn(db) } finally { db.close() }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

export function browseDB(filePath: string): DBBrowseResult {
  const stat = fs.statSync(filePath)
  return withCopy(filePath, db => {
    const page_size  = (db.pragma('page_size')  as { page_size: number }[])[0]?.page_size  ?? 4096
    const page_count = (db.pragma('page_count') as { page_count: number }[])[0]?.page_count ?? 0

    const tableNames = (db.prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").all() as { name: string }[]).map(r => r.name)
    const viewNames  = (db.prepare("SELECT name FROM sqlite_master WHERE type='view'  ORDER BY name").all() as { name: string }[]).map(r => r.name)

    const tables: TableInfo[] = tableNames.map(name => {
      const cols = db.prepare(`PRAGMA table_info("${name.replace(/"/g, '""')}")`).all() as {
        name: string; type: string; notnull: number; dflt_value: string | null; pk: number
      }[]
      let row_count = 0
      try {
        row_count = (db.prepare(`SELECT COUNT(*) as c FROM "${name.replace(/"/g, '""')}"`).get() as { c: number }).c
      } catch { /* ignore */ }
      return {
        name,
        row_count,
        columns: cols.map(c => ({ name: c.name, type: c.type, notnull: Boolean(c.notnull), dflt_value: c.dflt_value, pk: Boolean(c.pk) })),
      }
    })

    return { path: filePath, tables, views: viewNames, size: stat.size, page_size, page_count }
  })
}

export function queryDB(filePath: string, sql: string): QueryResult {
  // Only allow SELECT
  const trimmed = sql.trim().toUpperCase()
  if (!trimmed.startsWith('SELECT') && !trimmed.startsWith('WITH') && !trimmed.startsWith('PRAGMA')) {
    throw new Error('Only SELECT, WITH, and PRAGMA queries are allowed.')
  }

  return withCopy(filePath, db => {
    const stmt = db.prepare(sql).raw(true).safeIntegers(true)
    const LIMIT = 2000
    const columns = stmt.columns().map(c => c.name)
    const rows: unknown[][] = []
    let total = 0
    for (const row of stmt.iterate() as IterableIterator<unknown[]>) {
      total++
      if (rows.length < LIMIT) rows.push(row.map(v => typeof v !== 'bigint' ? v : Number.isSafeInteger(Number(v)) ? Number(v) : v.toString()))
    }
    return { columns, rows, row_count: total, truncated: total > LIMIT }
  })
}
