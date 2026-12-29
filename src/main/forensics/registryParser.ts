import fs from 'fs'

export interface RegistryValue {
  name: string
  type: string
  data: string | number | string[] | Buffer
  data_display: string
}

export interface RegistryKey {
  name: string
  path: string
  last_written: string
  values: RegistryValue[]
  subkeys: string[]
}

export interface RegistryResult {
  root_key: string
  keys: RegistryKey[]
  common_artifacts: Record<string, unknown>
  truncated: boolean
  warnings: string[]
}

const VALUE_TYPES: Record<number, string> = {
  0: 'REG_NONE', 1: 'REG_SZ', 2: 'REG_EXPAND_SZ', 3: 'REG_BINARY',
  4: 'REG_DWORD', 5: 'REG_DWORD_BIG_ENDIAN', 6: 'REG_LINK', 7: 'REG_MULTI_SZ',
  8: 'REG_RESOURCE_LIST', 9: 'REG_FULL_RESOURCE_DESCRIPTOR', 10: 'REG_RESOURCE_REQUIREMENTS',
  11: 'REG_QWORD',
}

const BIG_DATA_SEGMENT_BYTES = 16344
const MAX_BIG_DATA_VALUE_BYTES = 32 * 1024 * 1024

function readLE32(buf: Buffer, off: number): number { return buf.readUInt32LE(off) }
function readLE64(buf: Buffer, off: number): bigint { return buf.readBigUInt64LE(off) }
function readFiletime(buf: Buffer, off: number): string {
  const ft = readLE64(buf, off)
  const ms = Number(ft / 10000n) - 11644473600000
  if (ms <= 0) return ''
  try { return new Date(ms).toISOString() } catch { return '' }
}

// The whole hive is held in memory; real hives are far smaller than this.
export const MAX_HIVE_BYTES = 1024 * 1024 * 1024

export function parseRegistry(filePath: string): RegistryResult {
  if (fs.statSync(filePath).size > MAX_HIVE_BYTES) throw new Error('This registry hive is larger than the 1 GB limit and was not analyzed.')
  const buf = fs.readFileSync(filePath)
  if (buf.length < 4096) throw new Error('File too small to be a registry hive.')

  const sig = buf.slice(0, 4).toString('ascii')
  if (sig !== 'regf') throw new Error('Not a valid registry hive (expected "regf" signature).')

  const rootCellOffset = readLE32(buf, 36) + 4096 // hbin offset
  const keys: RegistryKey[] = []
  const warnings = ['Registry transaction logs (.LOG1/.LOG2) are not replayed; hive data may omit uncommitted changes.']
  let truncated = false

  function getCell(offset: number): Buffer | null {
    if (offset < 4096 || offset >= buf.length - 4) return null
    const size = buf.readInt32LE(offset)
    if (size >= 0) return null // free cell
    const cellSize = -size
    if (offset + cellSize > buf.length) return null
    return buf.slice(offset + 4, offset + cellSize)
  }

  function listOffsets(relativeOffset: number, seen = new Set<number>()): number[] {
    if (relativeOffset === 0xFFFFFFFF) return []
    if (seen.has(relativeOffset) || seen.size > 10000) { truncated = true; return [] }
    seen.add(relativeOffset)
    const cell = getCell(relativeOffset + 4096)
    if (!cell || cell.length < 4) { truncated = true; return [] }
    const sig = cell.subarray(0, 2).toString('ascii')
    const count = cell.readUInt16LE(2)
    if (sig === 'ri') {
      const child: number[] = []
      if (4 + count * 4 > cell.length) truncated = true
      for (let i = 0; i < count && 4 + i * 4 + 4 <= cell.length; i++) child.push(...listOffsets(readLE32(cell, 4 + i * 4), seen))
      return child
    }
    if (!['li', 'lf', 'lh'].includes(sig)) { truncated = true; return [] }
    const stride = sig === 'li' ? 4 : 8
    const offsets: number[] = []
    if (4 + count * stride > cell.length) truncated = true
    for (let i = 0; i < count && 4 + i * stride + 4 <= cell.length; i++) offsets.push(readLE32(cell, 4 + i * stride))
    return offsets
  }

  function parseNK(offset: number, parentPath = ''): RegistryKey | null {
    const cell = getCell(offset)
    if (!cell || cell.length < 76 || cell.slice(0, 2).toString('ascii') !== 'nk') return null
    if (keys.length >= 20000) { truncated = true; return null }

    const flags = cell.readUInt16LE(2)
    const lastWritten = readFiletime(cell, 4)
    const subkeyCount = readLE32(cell, 20)
    const subkeyListOffset = readLE32(cell, 28)
    const valueCount = readLE32(cell, 36)
    const valueListOffset = readLE32(cell, 40)
    const nameLength = cell.readUInt16LE(72)
    if (cell.length < 76 + nameLength) return null
    const name = cell.slice(76, 76 + nameLength).toString(flags & 0x20 ? 'ascii' : 'utf16le')
    const keyPath = parentPath ? `${parentPath}\\${name}` : name

    // Values
    const values: RegistryValue[] = []
    if (valueCount > 0 && valueListOffset !== 0xFFFFFFFF) {
      const valueList = getCell(valueListOffset + 4096)
      if (valueCount > 5000 || !valueList || valueCount > Math.floor(valueList.length / 4)) truncated = true
      for (let i = 0; valueList && i < Math.min(valueCount, 5000, Math.floor(valueList.length / 4)); i++) {
        const vkOffset = readLE32(valueList, i * 4) + 4096
        const vkCell = getCell(vkOffset)
        if (!vkCell || vkCell.length < 20 || vkCell.slice(0, 2).toString('ascii') !== 'vk') continue

        const valNameLen = vkCell.readUInt16LE(2)
        const dataLen = readLE32(vkCell, 4) & 0x7FFFFFFF
        const dataOffset = readLE32(vkCell, 8)
        const dataType = readLE32(vkCell, 12)
        const valName = valNameLen > 0
          ? vkCell.slice(20, 20 + valNameLen).toString(vkCell.readUInt16LE(16) & 1 ? 'latin1' : 'utf16le')
          : '(Default)'

        let dataDisplay = ''
        let data: RegistryValue['data'] = ''
        try {
          const isInline = (readLE32(vkCell, 4) & 0x80000000) !== 0
          const valueCell = isInline ? null : getCell(dataOffset + 4096)
          let rawData = isInline
            ? vkCell.slice(8, 12)
            : valueCell?.slice(0, dataLen) ?? Buffer.alloc(0)

          // Only values over one segment use a "db" record (hive format 1.4+); smaller data may start with the same bytes.
          const isBigData = !isInline && dataLen > BIG_DATA_SEGMENT_BYTES && buf.readUInt32LE(24) > 3 && valueCell?.subarray(0, 2).toString('ascii') === 'db'
          if (isBigData && valueCell) {
            const segmentCount = valueCell.readUInt16LE(2)
            const segmentList = getCell(readLE32(valueCell, 4) + 4096)
            const segments: Buffer[] = []
            let decodedLength = 0
            if (dataLen > MAX_BIG_DATA_VALUE_BYTES || segmentCount > 4096 || !segmentList || segmentList.length < 4) {
              truncated = true
              dataDisplay = `REG_BIG_DATA (${dataLen} bytes) exceeds parser limits or has an invalid segment list`
              if (!warnings.some(warning => warning.startsWith('REG_BIG_DATA'))) warnings.push('Some REG_BIG_DATA values are incomplete because their segment list is invalid or exceeds the 32 MiB parser limit.')
              rawData = Buffer.alloc(0)
            } else {
              // The segment list is a bare array of cell offsets, with no signature or count of its own.
              const count = Math.min(segmentCount, Math.floor(segmentList.length / 4))
              if (count !== segmentCount) truncated = true
              for (let segment = 0; segment < count && decodedLength < dataLen; segment++) {
                const part = getCell(readLE32(segmentList, segment * 4) + 4096)
                if (!part) { truncated = true; break }
                const take = Math.min(part.length, BIG_DATA_SEGMENT_BYTES, dataLen - decodedLength)
                segments.push(part.subarray(0, take))
                decodedLength += take
              }
              rawData = Buffer.concat(segments, decodedLength)
              if (decodedLength !== dataLen) {
                truncated = true
                dataDisplay = `REG_BIG_DATA incomplete: expected ${dataLen} bytes, found ${decodedLength}`
                if (!warnings.some(warning => warning.startsWith('REG_BIG_DATA'))) warnings.push('Some REG_BIG_DATA values are incomplete because one or more data segments are missing.')
              }
            }
          }
          if (!isInline && !isBigData && (!valueCell || valueCell.length < dataLen)) {
            truncated = true
            dataDisplay = `Value incomplete: expected ${dataLen} bytes, found ${valueCell?.length ?? 0}`
            warnings.push(`Registry value “${valName}” is incomplete.`)
            values.push({ name: valName, type: VALUE_TYPES[dataType] ?? `Type(${dataType})`, data: '', data_display: dataDisplay })
            continue
          }
          if (isBigData && rawData.length < dataLen) {
            values.push({ name: valName, type: VALUE_TYPES[dataType] ?? `Type(${dataType})`, data: '', data_display: dataDisplay || `REG_BIG_DATA incomplete: expected ${dataLen} bytes, found ${rawData.length}` })
            continue
          }

          switch (dataType) {
            case 1: case 2: data = rawData.toString('utf16le').replace(/\0/g,''); dataDisplay = dataDisplay || String(data); break
            case 3: dataDisplay = Array.from(rawData.slice(0,64)).map(b=>b.toString(16).padStart(2,'0')).join(' '); data = rawData; break
            case 4: data = rawData.readUInt32LE(0); dataDisplay = `${data} (0x${(data as number).toString(16).toUpperCase()})`; break
            case 7: data = rawData.toString('utf16le').split('\0').filter(Boolean); dataDisplay = (data as string[]).join(', '); break
            case 11: data = Number(rawData.readBigUInt64LE(0)); dataDisplay = String(data); break
            default: dataDisplay = Array.from(rawData.slice(0,32)).map(b=>b.toString(16).padStart(2,'0')).join(' ')
          }
        } catch { /* skip */ }
        values.push({ name: valName, type: VALUE_TYPES[dataType] ?? `Type(${dataType})`, data, data_display: dataDisplay })
      }
    }

    // Subkey names
    const subkeys: string[] = []
    if (subkeyCount > 0 && subkeyListOffset !== 0xFFFFFFFF) {
      const offsets = listOffsets(subkeyListOffset)
      if (offsets.length < subkeyCount) truncated = true
      for (const relOffset of offsets) {
        const skCell = getCell(relOffset + 4096)
        if (!skCell || skCell.length < 78) continue
        const skNameLen = skCell.readUInt16LE(72)
        const skFlags = skCell.readUInt16LE(2)
        if (skCell.length < 76 + skNameLen) continue
        subkeys.push(skCell.slice(76, 76 + skNameLen).toString(skFlags & 0x20 ? 'ascii' : 'utf16le'))
      }
    }

    const key: RegistryKey = { name, path: keyPath, last_written: lastWritten, values, subkeys }
    keys.push(key)

    // Recurse into subkeys (depth limited)
    if (subkeyCount > 0 && subkeyListOffset !== 0xFFFFFFFF && keyPath.split('\\').length < 64) {
      for (const relOffset of listOffsets(subkeyListOffset)) parseNK(relOffset + 4096, keyPath)
    } else if (subkeyCount > 0) {
      truncated = true
    }
    return key
  }

  const rootKey = parseNK(rootCellOffset)
  const rootName = rootKey?.name ?? 'ROOT'

  // Common artifact extraction
  const artifacts: Record<string, unknown> = {}
  const runKey = keys.find(k => /Run$/.test(k.name))
  if (runKey) {
    artifacts.run_keys = Object.fromEntries(runKey.values.map(v => [v.name, v.data_display]))
  }

  return { root_key: rootName, keys, common_artifacts: artifacts, truncated, warnings }
}
