import fs from 'fs'
import os from 'os'
import path from 'path'
import { describe, expect, it } from 'vitest'
import { loadApp } from './helpers'
import { detectMagicBytes as detect } from '../src/main/forensics/magicBytes'
import { luhn } from '../src/main/forensics/iocHunter'
import { webkitToDate } from '../src/main/forensics/browserArtifacts'

const ftyp = (brand: string) => Buffer.concat([Buffer.from([0, 0, 0, 0x18]), Buffer.from(`ftyp${brand}`), Buffer.alloc(32)])
const pad = (hex: string) => Buffer.concat([Buffer.from(hex, 'hex'), Buffer.alloc(48)])

describe('Luhn (regression E5)', () => {
  it('accepts valid test numbers and rejects invalid ones', () => {
    for (const n of ['4111111111111111', '378282246310005', '5555555555554444']) expect(luhn(n), n).toBe(true)
    for (const n of ['4111111111111112', '1234567812345678', '12345']) expect(luhn(n), n).toBe(false)
  })
})

describe('WebKit timestamps (regression E4)', () => {
  it('converts microseconds since 1601 and tolerates empty or absurd values', () => {
    const us = (Date.UTC(2024, 0, 1) + 11644473600000) * 1000
    expect(webkitToDate(us)).toBe('2024-01-01T00:00:00.000Z'); expect(webkitToDate(0)).toBe('')
    expect(webkitToDate(Number.MAX_SAFE_INTEGER * 1e6)).toBe('')
  })
})

describe('file type detection', () => {
  it('recognises RIFF containers, MP4 family brands and renamed files', () => {
    const riff = (kind: string) => Buffer.concat([Buffer.from('RIFF'), Buffer.alloc(4), Buffer.from(kind), Buffer.alloc(32)])
    expect(detect(riff('WAVE'), 'a.wav')).toMatchObject({ type: 'WAV', mismatch: false })
    expect(detect(riff('WEBP'), 'a.webp').type).toBe('WEBP')
    expect(detect(ftyp('isom'), 'a.mp4')).toMatchObject({ type: 'MP4', mismatch: false })
    expect(detect(ftyp('heic'), 'IMG.heic')).toMatchObject({ type: 'HEIC', mismatch: false })
    expect(detect(ftyp('M4A '), 'a.m4a')).toMatchObject({ type: 'M4A', mismatch: false })
    expect(detect(ftyp('isom'), 'a.m4a')).toMatchObject({ type: 'MP4', mismatch: true })   // brand wins over extension
  })

  it('separates Java class files from Mach-O fat binaries by content, not name', () => {
    expect(detect(pad('cafebabe0000003d'), 'payload.bin').type).toBe('CLASS')
    expect(detect(pad('cafebabe00000002'), 'tool').type).toBe('MACHOFAT')
  })

  it('does not call arbitrary text an E01 image', () => {
    expect(detect(Buffer.from('EVF is just text here'), 'n.txt').type).not.toBe('E01')
    expect(detect(pad('455646090d0aff00'), 'disk.E01').type).toBe('E01')
  })
})

describe('IOC hunter (end to end)', () => {
  it('finds indicators and only reports Luhn-valid card numbers', async () => {
    await loadApp()
    const { huntIOCs } = await import('../src/main/forensics/iocHunter')
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ioc-')), 'sample.txt')
    fs.writeFileSync(file, 'visit http://evil.example.com/a ip 203.0.113.9 card 4111111111111111 bad card 4111111111111112 mail a@b.org')
    const result = await huntIOCs(file)
    const cards = result.matches.filter(m => m.type.startsWith('Credit Card')).map(m => m.value)
    expect(cards).toEqual(['4111111111111111']); expect(result.matches.some(m => m.value.includes('203.0.113.9'))).toBe(true)
  })
})

describe('string extraction', () => {
  it('flags truncation instead of silently dropping data', async () => {
    await loadApp()
    const { extractStringsDetailed: extractStrings } = await import('../src/main/forensics/stringExtractor')
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'str-')), 's.bin')
    fs.writeFileSync(file, Buffer.from(Array.from({ length: 60000 }, (_, i) => `string-number-${i}\0`).join(''), 'latin1'))
    const result = await extractStrings(file, 4)
    expect(result.truncated).toBe(true); expect(result.truncated_strings).toBeGreaterThan(0)
  })
})

describe('email HTML text fallback', () => {
  it('extracts readable text without invoking the optional HTML converter', async () => {
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'mail-')), 'html-only.eml')
    fs.writeFileSync(file, 'From: sender@example.test\r\nTo: analyst@example.test\r\nSubject: Test\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><head><title>Hidden</title></head><body><p>Hello &amp; goodbye</p><script>not body text</script></body></html>')
    const { parseEmail } = await import('../src/main/forensics/emailParser')
    const parsed = await parseEmail(file)
    expect(parsed.body_text).toContain('Hello & goodbye')
    expect(parsed.body_text).not.toContain('not body text')
  })
})
