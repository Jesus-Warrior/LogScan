import fs from 'fs'

export interface Packet {
  index: number
  timestamp: string
  src_ip: string
  dst_ip: string
  src_port: number
  dst_port: number
  protocol: string
  length: number
  info: string
}

export interface ConnectionKey { src_ip: string; dst_ip: string; src_port: number; dst_port: number; proto: string }
export interface Connection extends ConnectionKey { packet_count: number; total_bytes: number; first_seen: string; last_seen: string }

export interface PCAPResult {
  total_packets: number
  total_bytes: number
  link_type: number
  is_big_endian: boolean
  truncated: boolean
  start_time: string
  end_time: string
  duration_seconds: number
  packets: Packet[]
  connections: Connection[]
  protocols: { protocol: string; count: number }[]
  top_talkers: { ip: string; sent: number; received: number }[]
  dns_queries: string[]
  http_requests: { method: string; host: string; path: string; ts: string }[]
  tls_sni: string[]
  warnings: string[]
}

interface PcapngInterface { linkType: number; snapLength: number; resolutionBase: 10 | 2; resolution: number; offset: number }

function normalizePcapng(input: Buffer): { buffer: Buffer; warnings: string[]; linkTypes: number[] } {
  const records: Buffer[] = []
  const warnings: string[] = []
  let pos = 0
  let little = true
  let interfaces: PcapngInterface[] = []
  const linkTypes: number[] = [] // one entry per record, in order
  let linkType: number | null = null
  while (pos + 12 <= input.length) {
    const isSection = input.readUInt32BE(pos) === 0x0A0D0D0A
    if (isSection) {
      if (pos + 28 > input.length) throw new Error('Truncated PCAPNG section header.')
      const bom = input.readUInt32BE(pos + 8)
      if (bom === 0x1A2B3C4D) little = false
      else if (bom === 0x4D3C2B1A) little = true
      else throw new Error('Invalid PCAPNG byte-order marker.')
      interfaces = []
    }
    const read32 = (offset: number) => little ? input.readUInt32LE(offset) : input.readUInt32BE(offset)
    const read16 = (offset: number) => little ? input.readUInt16LE(offset) : input.readUInt16BE(offset)
    const type = isSection ? 0x0A0D0D0A : read32(pos)
    const length = read32(pos + 4)
    if (length < 12 || length % 4 !== 0 || pos + length > input.length || read32(pos + length - 4) !== length) {
      throw new Error(`Invalid or truncated PCAPNG block at offset ${pos}.`)
    }
    if (type === 1) { // Interface Description Block
      if (length < 20) throw new Error('Invalid PCAPNG interface block.')
      const iface: PcapngInterface = { linkType: read16(pos + 8), snapLength: read32(pos + 12), resolutionBase: 10, resolution: 6, offset: 0 }
      for (let option = pos + 16; option + 4 <= pos + length - 4;) {
        const code = read16(option), size = read16(option + 2)
        if (code === 0) break
        const data = option + 4
        if (data + size > pos + length - 4) break
        if (code === 9 && size >= 1) { const v = input[data]; iface.resolutionBase = v & 0x80 ? 2 : 10; iface.resolution = v & 0x7F }
        if (code === 14 && size >= 8) iface.offset = Number(little ? input.readBigInt64LE(data) : input.readBigInt64BE(data))
        option = data + ((size + 3) & ~3)
      }
      linkType ??= iface.linkType
      interfaces.push(iface)
    } else if (type === 6) { // Enhanced Packet Block
      if (length < 32) throw new Error('Invalid PCAPNG enhanced packet block.')
      const interfaceId = read32(pos + 8)
      const iface = interfaces[interfaceId]
      const captured = read32(pos + 20)
      const packetStart = pos + 28
      if (!iface || packetStart + captured > pos + length - 4) throw new Error('Invalid PCAPNG packet interface or length.')
      const ticks = (BigInt(read32(pos + 12)) << 32n) | BigInt(read32(pos + 16))
      const divisor = iface.resolutionBase === 10 ? 10 ** iface.resolution : 2 ** iface.resolution
      const secondsFloat = Number(ticks) / divisor + iface.offset
      const seconds = Math.floor(secondsFloat)
      if (!Number.isSafeInteger(seconds) || seconds < 0 || seconds > 0xFFFFFFFF) throw new Error('PCAPNG timestamp is outside the supported classic-PCAP range.')
      const micros = Math.max(0, Math.min(999999, Math.floor((secondsFloat - seconds) * 1e6)))
      const record = Buffer.alloc(16 + captured)
      record.writeUInt32LE(seconds, 0); record.writeUInt32LE(micros, 4)
      record.writeUInt32LE(captured, 8); record.writeUInt32LE(read32(pos + 24), 12)
      input.copy(record, 16, packetStart, packetStart + captured)
      records.push(record)
      linkTypes.push(iface.linkType)
    } else if (type === 2) {
      warnings.push('Obsolete PCAPNG Packet Block was skipped because it is not supported.')
    } else if (type === 3) { // Simple Packet Block (timestamp is not stored in this format)
      const iface = interfaces[0]
      if (length >= 16 && iface) {
        const original = read32(pos + 8)
        const captured = Math.min(original, iface.snapLength || original, length - 16)
        const record = Buffer.alloc(16 + captured)
        record.writeUInt32LE(0, 0); record.writeUInt32LE(0, 4)
        record.writeUInt32LE(captured, 8); record.writeUInt32LE(original, 12)
        input.copy(record, 16, pos + 12, pos + 12 + captured)
        records.push(record)
        linkTypes.push(iface.linkType)
        warnings.push('PCAPNG Simple Packet Block has no timestamp; affected packet times are unknown.')
      }
    }
    pos += length
  }
  if (pos !== input.length) throw new Error('Trailing bytes after the final PCAPNG block.')
  if (linkType === null) throw new Error('PCAPNG contains no supported interface or packet data.')
  const header = Buffer.alloc(24)
  header.writeUInt32LE(0xA1B2C3D4, 0); header.writeUInt16LE(2, 4); header.writeUInt16LE(4, 6)
  header.writeUInt32LE(0, 8); header.writeUInt32LE(0, 12); header.writeUInt32LE(0xFFFFFFFF, 16); header.writeUInt32LE(linkType, 20)
  return { buffer: Buffer.concat([header, ...records]), warnings, linkTypes }
}

// Link types whose frames are decoded: Ethernet, raw IP (101/228/229) and Linux cooked capture (113).
const DECODED_LINKS = new Set([1, 101, 113, 228, 229])

function readUInt16(buf: Buffer, offset: number, le: boolean): number {
  return le ? buf.readUInt16LE(offset) : buf.readUInt16BE(offset)
}

function parseIPv4(buf: Buffer, offset: number): string {
  if (offset + 4 > buf.length) return '0.0.0.0'
  return `${buf[offset]}.${buf[offset+1]}.${buf[offset+2]}.${buf[offset+3]}`
}

function parseDNS(buf: Buffer, offset: number): string | null {
  // Very simplified: only parse the first question
  try {
    let pos = offset + 12 // skip header
    const labels: string[] = []
    let maxIter = 30
    while (pos < buf.length && buf[pos] !== 0 && maxIter-- > 0) {
      const len = buf[pos++]
      if ((len & 0xC0) === 0xC0) break // compression pointer
      if (pos + len > buf.length) break
      labels.push(buf.slice(pos, pos + len).toString('ascii'))
      pos += len
    }
    return labels.join('.') || null
  } catch { return null }
}

function parseTLSSNI(buf: Buffer, offset: number): string | null {
  try {
    // ClientHello: type=0x16, version=0x03xx, then handshake record
    if (buf[offset] !== 0x16 || buf[offset+1] !== 0x03) return null
    let pos = offset + 5 // skip TLS record header (5 bytes)
    if (buf[pos] !== 0x01) return null // HandshakeType=ClientHello
    pos += 4 // handshake header
    pos += 2 + 32 // version + random
    const sessionLen = buf[pos++] ?? 0
    pos += sessionLen
    const cipherSuiteLen = readUInt16(buf, pos, false); pos += 2 + cipherSuiteLen
    const compressionLen = buf[pos++] ?? 0; pos += compressionLen
    if (pos + 2 > buf.length) return null
    const extLen = readUInt16(buf, pos, false); pos += 2
    const extEnd = pos + extLen
    while (pos + 4 <= extEnd && pos + 4 <= buf.length) {
      const extType = readUInt16(buf, pos, false)
      const extDataLen = readUInt16(buf, pos + 2, false)
      pos += 4
      if (extType === 0x00) { // server_name
        const nameType = buf[pos + 2]
        if (nameType === 0x00) {
          const nameLen = readUInt16(buf, pos + 3, false)
          return buf.slice(pos + 5, pos + 5 + nameLen).toString('ascii')
        }
      }
      pos += extDataLen
    }
    return null
  } catch { return null }
}

export function parsePCAP(filePath: string, onProgress?: (progress: { packets: number; byteOffset: number; totalBytes: number }) => void): PCAPResult {
  let buf: Buffer<ArrayBufferLike> = fs.readFileSync(filePath)
  let warnings: string[] = []
  let linkTypes: number[] | null = null
  if (buf.length >= 4 && buf.readUInt32BE(0) === 0x0A0D0D0A) {
    const normalized = normalizePcapng(buf)
    buf = normalized.buffer
    warnings = normalized.warnings
    linkTypes = normalized.linkTypes
  }
  if (buf.length < 24) throw new Error('File too small to be a PCAP.')

  const magic = buf.readUInt32LE(0)
  if (magic !== 0xa1b2c3d4 && magic !== 0xd4c3b2a1 && magic !== 0xa1b23c4d && magic !== 0x4d3cb2a1) {
    throw new Error('Not a valid PCAP file (bad magic).')
  }
  const LE = magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1 // big-endian file (microseconds or nanoseconds)
  const linkType = LE ? buf.readUInt32BE(20) : buf.readUInt32LE(20)

  const packets: Packet[] = []
  const connections = new Map<string, Connection>()
  const protoCounts: Record<string, number> = {}
  const talkers: Record<string, { sent: number; received: number }> = {}
  const dnsQueries = new Set<string>()
  const httpRequests: { method: string; host: string; path: string; ts: string }[] = []
  const tlsSNIs = new Set<string>()
  const timestamps: number[] = []
  const seenLinks = [...new Set(linkTypes ?? [linkType])]
  if (seenLinks.length > 1) warnings.push(`Capture mixes link types ${seenLinks.join(', ')}; each packet is decoded with its own.`)
  for (const link of seenLinks.filter(value => !DECODED_LINKS.has(value))) warnings.push(`Link type ${link} is not decoded; packet protocol details are incomplete.`)

  let offset = 24
  let pktIdx = 0
  let totalBytes = 0

  while (offset + 16 <= buf.length && pktIdx < 20000) {
    const tsSec  = LE ? buf.readUInt32BE(offset)     : buf.readUInt32LE(offset)
    const tsUsec = LE ? buf.readUInt32BE(offset + 4) : buf.readUInt32LE(offset + 4)
    const inclLen = LE ? buf.readUInt32BE(offset + 8) : buf.readUInt32LE(offset + 8)
    offset += 16
    if (offset + inclLen > buf.length) break

    const pktBuf = buf.slice(offset, offset + inclLen)
    totalBytes += inclLen
    const isNano = magic === 0xa1b23c4d || magic === 0x4d3cb2a1
    const hasTimestamp = tsSec !== 0 || tsUsec !== 0
    const ts = hasTimestamp ? new Date((tsSec + tsUsec / (isNano ? 1e9 : 1e6)) * 1000).toISOString() : ''
    if (hasTimestamp) timestamps.push(tsSec + tsUsec / (isNano ? 1e9 : 1e6))
    offset += inclLen

    if (pktIdx % 500 === 0) onProgress?.({ packets: pktIdx, byteOffset: offset, totalBytes: buf.length })

    let srcIP = '', dstIP = '', srcPort = 0, dstPort = 0, proto = 'Unknown', info = ''
    let ipOffset = -1
    const link = linkTypes?.[pktIdx] ?? linkType

    if (link === 101 || link === 228 || link === 229) ipOffset = 0
    else if (link === 113 && pktBuf.length >= 16) {
      const cooked = pktBuf.readUInt16BE(14)
      if (cooked === 0x0800 || cooked === 0x86DD) ipOffset = 16
      else if (cooked === 0x0806) { proto = 'ARP'; info = 'ARP' }
    } else if (link === 1 && pktBuf.length >= 14) {
      const etherType = pktBuf.readUInt16BE(12)
      if (etherType === 0x0800) ipOffset = 14       // IPv4
      else if (etherType === 0x8100 || etherType === 0x88A8) {
        if (pktBuf.length >= 18) {
          const innerType = pktBuf.readUInt16BE(16)
          if (innerType === 0x0800 || innerType === 0x86DD) ipOffset = 18
          else if (innerType === 0x0806) { proto = 'ARP'; info = 'ARP (VLAN)' }
          else info = `Unsupported VLAN inner type 0x${innerType.toString(16)}`
        }
      }
      else if (etherType === 0x86DD) ipOffset = 14 // IPv6
      else if (etherType === 0x0806) { proto = 'ARP'; info = 'ARP' }
    }

    if (ipOffset >= 0 && pktBuf.length > ipOffset + 20) {
      const isIPv6 = (pktBuf[ipOffset] >> 4) === 6
      const ihl = (pktBuf[ipOffset] & 0x0F) * 4
      let ipProto = pktBuf[ipOffset + (isIPv6 ? 6 : 9)]
      let nonInitialFragment = !isIPv6 && (pktBuf.readUInt16BE(ipOffset + 6) & 0x1FFF) !== 0
      if (isIPv6 && pktBuf.length >= ipOffset + 40) {
        const format6 = (b: Buffer) => Array.from({ length: 8 }, (_, i) => b.readUInt16BE(i * 2).toString(16)).join(':')
        srcIP = format6(pktBuf.subarray(ipOffset + 8, ipOffset + 24))
        dstIP = format6(pktBuf.subarray(ipOffset + 24, ipOffset + 40))
      } else if (!isIPv6) {
        srcIP = parseIPv4(pktBuf, ipOffset + 12)
        dstIP = parseIPv4(pktBuf, ipOffset + 16)
      }

      let transportOffset = ipOffset + (isIPv6 ? 40 : ihl)
      if (isIPv6) {
        // Walk common IPv6 extension headers to locate TCP, UDP or ICMPv6.
        for (let hops = 0; hops < 8 && [0, 43, 44, 51, 60].includes(ipProto); hops++) {
          if (transportOffset + 2 > pktBuf.length) break
          const next = pktBuf[transportOffset]
          const length = ipProto === 44 ? 8 : ipProto === 51 ? (pktBuf[transportOffset + 1] + 2) * 4 : (pktBuf[transportOffset + 1] + 1) * 8
          if (length < 8 || transportOffset + length > pktBuf.length) break
          if (ipProto === 44 && (pktBuf.readUInt16BE(transportOffset + 2) & 0xFFF8) !== 0) nonInitialFragment = true
          transportOffset += length
          ipProto = next
        }
      }
      if (!nonInitialFragment && ipProto === 6 && pktBuf.length > transportOffset + 13) {
        proto = 'TCP'
        srcPort = pktBuf.readUInt16BE(transportOffset)
        dstPort = pktBuf.readUInt16BE(transportOffset + 2)
        const tcpHL = ((pktBuf[transportOffset + 12] >> 4) & 0xF) * 4
        const payloadOffset = transportOffset + tcpHL

        if (dstPort === 80 || srcPort === 80 || dstPort === 8080) {
          const payload = pktBuf.slice(payloadOffset, payloadOffset + 512).toString('ascii', 0)
          const httpMatch = payload.match(/^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) ([^\r\n ]+) HTTP/i)
          const hostMatch = payload.match(/\bHost:\s*([^\r\n]+)/i)
          if (httpMatch) {
            proto = 'HTTP'
            httpRequests.push({ method: httpMatch[1], host: hostMatch?.[1]?.trim() ?? dstIP, path: httpMatch[2], ts })
            info = `${httpMatch[1]} ${hostMatch?.[1]?.trim() ?? dstIP}${httpMatch[2]}`
          }
        }
        if (dstPort === 443 || srcPort === 443) {
          proto = 'TLS'
          const sni = parseTLSSNI(pktBuf, payloadOffset)
          if (sni) { tlsSNIs.add(sni); info = `TLS SNI: ${sni}` }
        }
      } else if (!nonInitialFragment && ipProto === 17 && pktBuf.length > transportOffset + 8) {
        proto = 'UDP'
        srcPort = pktBuf.readUInt16BE(transportOffset)
        dstPort = pktBuf.readUInt16BE(transportOffset + 2)
        if (dstPort === 53 || srcPort === 53) {
          proto = 'DNS'
          const dnsOffset = transportOffset + 8
          const query = parseDNS(pktBuf, dnsOffset)
          if (query) { dnsQueries.add(query); info = `Query: ${query}` }
        }
      } else if (ipProto === 1 || ipProto === 58) {
        proto = ipProto === 58 ? 'ICMPv6' : 'ICMP'
        info = `Type ${pktBuf[transportOffset] ?? 0}`
      } else if (nonInitialFragment) {
        proto = 'IP Fragment'
        info = 'Non-initial fragment; transport ports unavailable'
      }

      // Track connections
      const key = `${srcIP}:${srcPort}-${dstIP}:${dstPort}:${proto}`
      const rKey = `${dstIP}:${dstPort}-${srcIP}:${srcPort}:${proto}`
      const existing = connections.get(key) ?? connections.get(rKey)
      if (existing) {
        existing.packet_count++
        existing.total_bytes += inclLen
        existing.last_seen = ts
      } else {
        connections.set(key, { src_ip: srcIP, dst_ip: dstIP, src_port: srcPort, dst_port: dstPort, proto, packet_count: 1, total_bytes: inclLen, first_seen: ts, last_seen: ts })
      }

      // Track talkers
      talkers[srcIP] = talkers[srcIP] ?? { sent: 0, received: 0 }
      talkers[dstIP] = talkers[dstIP] ?? { sent: 0, received: 0 }
      talkers[srcIP].sent     += inclLen
      talkers[dstIP].received += inclLen
    }

    protoCounts[proto] = (protoCounts[proto] ?? 0) + 1
    packets.push({ index: pktIdx, timestamp: ts, src_ip: srcIP, dst_ip: dstIP, src_port: srcPort, dst_port: dstPort, protocol: proto, length: inclLen, info })
    pktIdx++
  }

  onProgress?.({ packets: pktIdx, byteOffset: offset, totalBytes: buf.length })

  timestamps.sort()
  if (connections.size > 1000) warnings.push(`Connections were limited to 1,000 of ${connections.size}.`)
  if (dnsQueries.size > 1000) warnings.push(`DNS names were limited to 1,000 of ${dnsQueries.size}.`)
  if (httpRequests.length > 500) warnings.push(`HTTP requests were limited to 500 of ${httpRequests.length}.`)
  if (tlsSNIs.size > 500) warnings.push(`TLS SNI names were limited to 500 of ${tlsSNIs.size}.`)
  const startTs = timestamps.length > 0 ? new Date(timestamps[0] * 1000).toISOString() : ''
  const endTs   = timestamps.length > 0 ? new Date(timestamps[timestamps.length - 1] * 1000).toISOString() : ''
  const duration = timestamps.length > 1 ? timestamps[timestamps.length - 1] - timestamps[0] : 0

  return {
    total_packets: pktIdx,
    total_bytes: totalBytes,
    link_type: linkType,
    is_big_endian: LE,
    truncated: pktIdx >= 20000 && offset + 16 <= buf.length,
    start_time: startTs,
    end_time: endTs,
    duration_seconds: duration,
    packets: packets.slice(0, 5000),
    connections: Array.from(connections.values()).sort((a, b) => b.total_bytes - a.total_bytes).slice(0, 1000),
    protocols: Object.entries(protoCounts).map(([protocol, count]) => ({ protocol, count })).sort((a, b) => b.count - a.count),
    top_talkers: Object.entries(talkers).map(([ip, v]) => ({ ip, ...v })).sort((a, b) => (b.sent + b.received) - (a.sent + a.received)).slice(0, 20),
    dns_queries: Array.from(dnsQueries).sort().slice(0, 1000),
    http_requests: httpRequests.slice(0, 500),
    tls_sni: Array.from(tlsSNIs).sort().slice(0, 500),
    warnings,
  }
}
