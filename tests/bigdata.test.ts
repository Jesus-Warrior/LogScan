import { describe, expect, it, vi } from 'vitest'
import fs from 'fs'
import os from 'os'
import path from 'path'
import { parseRegistry } from '../src/main/forensics/registryParser'

vi.mock('electron', () => import('./mocks/electron'))

/** Hive laid out as the regf spec describes: root key, value list, "db" record and a bare list of segment offsets. */
function hive(values: { name: string; data: Buffer; big: boolean }[]): string {
  const h = Buffer.alloc(4096 * 16)
  h.write('regf'); h.writeUInt32LE(1, 20); h.writeUInt32LE(5, 24); h.writeUInt32LE(32, 36)
  let next = 32
  const cell = (data: Buffer): number => {
    const off = next, size = Math.ceil((data.length + 4) / 8) * 8
    h.writeInt32LE(-size, 4096 + off); data.copy(h, 4100 + off); next += size; return off
  }
  const u32s = (list: number[]) => { const b = Buffer.alloc(list.length * 4); list.forEach((v, i) => b.writeUInt32LE(v, i * 4)); return b }
  const nk = Buffer.alloc(80); const root = cell(nk)
  const offsets = values.map(({ name, data, big }) => {
    let dataOffset: number
    if (big) {
      const segments: number[] = []
      for (let i = 0; i < data.length; i += 16344) segments.push(cell(data.subarray(i, i + 16344)))
      const db = Buffer.alloc(8); db.write('db'); db.writeUInt16LE(segments.length, 2); db.writeUInt32LE(cell(u32s(segments)), 4)
      dataOffset = cell(db)
    } else dataOffset = cell(data)
    const vk = Buffer.alloc(20 + name.length)
    vk.write('vk'); vk.writeUInt16LE(name.length, 2); vk.writeUInt32LE(data.length, 4); vk.writeUInt32LE(dataOffset, 8); vk.writeUInt32LE(3, 12); vk.writeUInt16LE(1, 16); vk.write(name, 20)
    return cell(vk)
  })
  nk.write('nk'); nk.writeUInt16LE(0x24, 2); nk.writeUInt32LE(0xffffffff, 28); nk.writeUInt32LE(values.length, 36); nk.writeUInt32LE(cell(u32s(offsets)), 40); nk.writeUInt16LE(4, 72); nk.write('ROOT', 76)
  nk.copy(h, 4100 + root)
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'as_db_')), 'NTUSER.DAT'); fs.writeFileSync(file, h); return file
}

describe('REG_BIG_DATA', () => {
  it('rebuilds a value byte for byte from its segments', () => {
    const data = Buffer.from(Array.from({ length: 40000 }, (_, i) => i % 251))
    const result = parseRegistry(hive([{ name: 'Big', data, big: true }]))
    expect(result.truncated).toBe(false)
    expect(Buffer.compare(result.keys[0].values[0].data as Buffer, data)).toBe(0)
  })

  it('does not treat a small value that starts with "db" as a big data record', () => {
    const data = Buffer.from('db plain bytes')
    const value = parseRegistry(hive([{ name: 'Small', data, big: false }])).keys[0].values[0]
    expect(Buffer.compare(value.data as Buffer, data)).toBe(0)
  })
})
