import { describe, expect, it, vi } from 'vitest'
import fs from 'fs'
import os from 'os'
import path from 'path'
import { parseRegistry } from '../src/main/forensics/registryParser'
import { queryDB } from '../src/main/forensics/sqliteBrowser'

vi.mock('electron', () => import('./mocks/electron'))
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'as_v7_'))

/** Hive mínima: clave raíz con dos valores DWORD. */
function hive(): string {
  const h = Buffer.alloc(8192)
  h.write('regf'); h.writeUInt32LE(32, 36)
  const cell = (off: number, data: Buffer) => { h.writeInt32LE(-Math.ceil((data.length + 4) / 8) * 8, 4096 + off); data.copy(h, 4100 + off) }
  const vk = (name: string, value: number) => {
    const b = Buffer.alloc(20 + name.length)
    b.write('vk'); b.writeUInt16LE(name.length, 2); b.writeUInt32LE(0x80000004, 4); b.writeUInt32LE(value, 8); b.writeUInt32LE(4, 12); b.writeUInt16LE(1, 16); b.write(name, 20)
    return b
  }
  cell(200, vk('FirstValue', 11)); cell(264, vk('SecondValue', 22))
  const list = Buffer.alloc(8); list.writeUInt32LE(200, 0); list.writeUInt32LE(264, 4); cell(328, list)
  const nk = Buffer.alloc(80); nk.write('nk'); nk.writeUInt16LE(0x24, 2); nk.writeUInt32LE(0xffffffff, 28); nk.writeUInt32LE(2, 36); nk.writeUInt32LE(328, 40); nk.writeUInt16LE(4, 72); nk.write('ROOT', 76)
  cell(32, nk)
  const file = path.join(tmp(), 'NTUSER.DAT'); fs.writeFileSync(file, h); return file
}

describe('regresiones v7', () => {
  it('lee todos los valores del registro con su nombre exacto', () => {
    expect(parseRegistry(hive()).keys[0].values.map(v => [v.name, v.data])).toEqual([['FirstValue', 11], ['SecondValue', 22]])
  })

  it('no pierde columnas repetidas ni precisión en SQLite', async () => {
    const Database = (await import('better-sqlite3')).default
    const file = path.join(tmp(), 'a.db')
    new Database(file).exec('create table t(x)').close()
    const r = queryDB(file, 'select 1 as a, 13390000000000001 as a')
    expect(r.columns).toEqual(['a', 'a'])
    expect(r.rows).toEqual([[1, '13390000000000001']])
  })
})
