import { describe, expect, it, vi } from 'vitest'
import fs from 'fs'
import os from 'os'
import path from 'path'
import { decompressRTF } from '@kenjiuno/decompressrtf'
import { htmlBodyToText, rtfToText } from '../src/main/forensics/mailText'
import { parsePCAP } from '../src/main/forensics/pcapParser'

vi.mock('electron', () => import('./mocks/electron'))

describe('mail body text', () => {
  it('decodes entities once and keeps link targets', () => {
    expect(htmlBodyToText('<p>&amp;lt;x&amp;gt;</p><a href="http://evil.example/?a=1&amp;b=2">bank</a> a < b'))
      .toBe('&lt;x&gt;\nbank (http://evil.example/?a=1&b=2) a < b')
  })

  it('stays fast on hostile markup', () => {
    const started = Date.now()
    htmlBodyToText('<script>'.repeat(100000))
    htmlBodyToText('<a '.repeat(300000))
    expect(Date.now() - started).toBeLessThan(1000)
  })

  it('reads text from compressed RTF', () => {
    const rtf = Buffer.from("{\\rtf1\\ansi{\\fonttbl{\\f0 Arial;}}Investigaci\\'f3n \\u8364?\\par fin}", 'latin1')
    const header = Buffer.alloc(16)
    header.writeUInt32LE(rtf.length + 12, 0); header.writeUInt32LE(rtf.length, 4); header.write('MELA', 8)
    const plain = Buffer.from(decompressRTF(Array.from(Buffer.concat([header, rtf])))).toString('latin1')
    expect(rtfToText(plain)).toBe('Investigación €\nfin')
  })
})

describe('PCAPNG', () => {
  it('decodes each interface with its own link type', () => {
    const block = (type: number, body: Buffer) => {
      const padded = Buffer.concat([body, Buffer.alloc((4 - (body.length % 4)) % 4)])
      const head = Buffer.alloc(8), tail = Buffer.alloc(4)
      head.writeUInt32LE(type, 0); head.writeUInt32LE(padded.length + 12, 4); tail.writeUInt32LE(padded.length + 12, 0)
      return Buffer.concat([head, padded, tail])
    }
    const words = (...values: number[]) => { const b = Buffer.alloc(values.length * 4); values.forEach((v, i) => b.writeUInt32LE(v >>> 0, i * 4)); return b }
    const ip = Buffer.from([0x45, 0, 0, 32, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0x04, 0x57, 0x08, 0xae, 0, 12, 0, 0, 1, 2, 3, 4])
    const ethernet = Buffer.concat([Buffer.alloc(12), Buffer.from([8, 0]), ip])
    const packet = (iface: number, data: Buffer) => block(6, Buffer.concat([words(iface, 0, 1, data.length, data.length), data]))
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'as_ng_')), 'mixed.pcapng')
    fs.writeFileSync(file, Buffer.concat([
      block(0x0a0d0d0a, words(0x1a2b3c4d, 1, 0xffffffff, 0xffffffff)),
      block(1, words(1, 65535)), block(1, words(101, 65535)),
      packet(0, ethernet), packet(1, ip),
    ]))
    const result = parsePCAP(file)
    expect(result.packets.map((p) => [p.protocol, p.src_ip, p.dst_port])).toEqual([['UDP', '10.0.0.1', 2222], ['UDP', '10.0.0.1', 2222]])
    expect(result.warnings.join(' ')).toContain('mixes link types')
  })
})
