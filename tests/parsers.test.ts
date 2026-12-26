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

  it('decodes accented named entities and keeps links with quoted greater-than signs and missing closing tags', () => {
    expect(htmlBodyToText('<a href="https://x.test/?q=a>b">año &oacute; &ntilde; &euro;'))
      .toBe('año ó ñ € (https://x.test/?q=a>b)')
  })

  it('keeps nested links', () => {
    expect(htmlBodyToText('<a href="https://outer.test"><a href="https://inner.test">label</a></a>'))
      .toBe('label (https://inner.test) (https://outer.test)')
  })

  it('keeps hyperlink destinations from RTF fields', () => {
    expect(rtfToText('{\\rtf1{\\field{\\*\\fldinst HYPERLINK \"https://x.test/?q=a>b\"}{\\fldrslt label}}'))
      .toContain('(https://x.test/?q=a>b)')
  })

  it('keeps only the exact href attribute, not similarly named attributes', () => {
    expect(htmlBodyToText('<a data-href="https://fake.test" hrefish="https://also-fake.test" href="https://real.test">link</a>'))
      .toBe('link (https://real.test)')
  })

  it('does not let a stray quote hide following attributes', () => {
    expect(htmlBodyToText('<a broken" href=https://valid.test>link</a>'))
      .toBe('link (https://valid.test)')
  })

  it('decodes punctuation entities and normalizes non-breaking spaces', () => {
    expect(htmlBodyToText('¿&iexcl; &mdash; &laquo;x&raquo; 90&deg; a&nbsp;b &constructor;'))
      .toBe('¿¡ — «x» 90° a b &constructor;')
  })

  it('keeps a long RTF destination and marks its visible truncation', () => {
    const destination = 'https://phishing.test/' + 'x'.repeat(5000)
    const rtf = '{\\rtf1{\\field{\\*\\fldinst HYPERLINK "' + destination + '"}{\\fldrslt click}}}'
    const result = rtfToText(rtf)
    expect(result).toContain('(' + destination.slice(0, 4000) + '…[truncated])')
    expect(result).not.toContain(destination)
  })

  it('extracts the target of an RTF local HYPERLINK', () => {
    const rtf = '{\\rtf1{\\field{\\*\\fldinst HYPERLINK \\l "seccion"}{\\fldrslt section link}}}'
    const result = rtfToText(rtf)
    expect(result).toContain('(seccion)')
    expect(result).not.toContain('(\\l)')
  })

  it('extracts destinations from nested RTF fields', () => {
    const rtf = '{\\rtf1{\\field{\\*\\fldinst HYPERLINK "https://outer.test"}{\\fldrslt outer {\\field{\\*\\fldinst HYPERLINK "https://inner.test"}{\\fldrslt inner}}}}}'
    const result = rtfToText(rtf)
    expect(result).toContain('(https://outer.test)')
    expect(result).toContain('(https://inner.test)')
  })

  it('scans malformed RTF without unbounded hyperlink backtracking', () => {
    const hostile = '{\\rtf1 ' + ('\\fldinst broken '.repeat(20000)) + 'x'.repeat(500000) + '}'
    const started = Date.now()
    rtfToText(hostile)
    expect(Date.now() - started).toBeLessThan(1000)
  })

  it('warns when an email body is truncated', async () => {
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'mail-limit-')), 'large.eml')
    fs.writeFileSync(file, 'From: sender@example.test\r\nSubject: Large\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n' + 'x'.repeat(2_000_001))
    const { parseEmail } = await import('../src/main/forensics/emailParser')
    const parsed = await parseEmail(file)
    expect(parsed.body_text).toHaveLength(2_000_000)
    expect(parsed.warnings.join(' ')).toContain('truncated')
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
