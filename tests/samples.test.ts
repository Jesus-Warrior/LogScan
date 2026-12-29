// Real evidence samples are never committed. Point LOGSCAN_SAMPLES at a folder holding test copies of
// .msg, .eml, .pcap/.pcapng and registry hives (.dat/.hive) to run them through the parsers.
import { describe, expect, it, vi } from 'vitest'
import fs from 'fs'
import path from 'path'
import { parseEmail } from '../src/main/forensics/emailParser'
import { parsePCAP } from '../src/main/forensics/pcapParser'
import { parseRegistry } from '../src/main/forensics/registryParser'

vi.mock('electron', () => import('./mocks/electron'))

const folder = process.env.LOGSCAN_SAMPLES
const files = folder && fs.existsSync(folder) ? fs.readdirSync(folder) : []
const matching = (pattern: RegExp) => files.filter((name) => pattern.test(name)).map((name) => [name, path.join(folder!, name)])

describe.skipIf(!files.length)('real samples', () => {
  it.each(matching(/\.(msg|eml)$/i))('reads the mail %s', async (_name, file) => {
    const mail = await parseEmail(file)
    expect(mail.subject || mail.from || mail.body_text || mail.body_html).toBeTruthy()
  })

  it.each(matching(/\.(pcap|pcapng|cap)$/i))('reads the capture %s', (_name, file) => {
    expect(parsePCAP(file).total_packets).toBeGreaterThan(0)
  })

  it.each(matching(/\.(dat|hive)$/i))('reads the registry hive %s', (_name, file) => {
    const hive = parseRegistry(file)
    expect(hive.keys.length).toBeGreaterThan(0)
  })
})
