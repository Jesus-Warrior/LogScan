import { describe, expect, it, vi } from 'vitest'
import fs from 'fs'
import os from 'os'
import path from 'path'
import { MAX_HIVE_BYTES, parseRegistry } from '../src/main/forensics/registryParser'

vi.mock('electron', () => import('./mocks/electron'))

describe('registry size limit', () => {
  it('rejects an oversized hive before loading it into memory', () => {
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ls_hive_')), 'huge.hive')
    fs.writeFileSync(file, 'regf')
    fs.truncateSync(file, MAX_HIVE_BYTES + 1) // sparse: no real disk use
    try { expect(() => parseRegistry(file)).toThrow(/larger than/) }
    finally { fs.rmSync(file) }
  })
})
