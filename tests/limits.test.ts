import { describe, expect, it, vi } from 'vitest'
import fs from 'fs'
import os from 'os'
import path from 'path'
import { parsePCAP } from '../src/main/forensics/pcapParser'
import { buildTimeline } from '../src/main/forensics/timeline'

vi.mock('electron', () => import('./mocks/electron'))
const folder = () => fs.mkdtempSync(path.join(os.tmpdir(), 'ls_limits_'))

describe('partial results are always announced', () => {
  it('flags a capture longer than the packet limit', () => {
    const header = Buffer.alloc(24); header.writeUInt32LE(0xa1b2c3d4, 0); header.writeUInt32LE(1, 20)
    const record = Buffer.alloc(16 + 42); record.writeUInt32LE(1700000000, 0); record.writeUInt32LE(42, 8); record.writeUInt32LE(42, 12); record.writeUInt16BE(0x0806, 16 + 12)
    const file = path.join(folder(), 'long.pcap')
    fs.writeFileSync(file, Buffer.concat([header, ...Array.from({ length: 20001 }, () => record)]))
    const result = parsePCAP(file)
    expect(result.total_packets).toBe(20000)
    expect(result.truncated).toBe(true)
  })

  it('flags a folder tree deeper than the timeline follows', async () => {
    const root = folder()
    const deep = path.join(root, ...Array.from({ length: 13 }, (_, i) => `d${i}`))
    fs.mkdirSync(deep, { recursive: true })
    fs.writeFileSync(path.join(deep, 'hidden.txt'), 'x')
    expect((await buildTimeline(root)).truncated).toBe(true)
  })
})
