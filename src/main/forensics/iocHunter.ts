import fs from 'fs'

export interface IOCMatch {
  type: string
  value: string
  offset: number
  context: string
  severity: 'high' | 'medium' | 'low'
}

export interface IOCHuntResult {
  total: number
  matches: IOCMatch[]
  summary: { type: string; count: number }[]
  truncated: boolean
  scanned_bytes: number
  total_bytes: number
}

const PATTERNS: { type: string; regex: RegExp; severity: IOCMatch['severity'] }[] = [
  { type: 'IPv4 Address',      regex: /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g, severity: 'medium' },
  { type: 'URL (HTTP/HTTPS)',  regex: /https?:\/\/(?:www\.)?[-a-zA-Z0-9@:%._+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b(?:[-a-zA-Z0-9()@:%_+.~#?&/=]*)/g, severity: 'high' },
  { type: 'Email Address',     regex: /\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b/g, severity: 'medium' },
  { type: 'MD5 Hash',          regex: /\b[0-9a-fA-F]{32}\b/g, severity: 'low' },
  { type: 'SHA-1 Hash',        regex: /\b[0-9a-fA-F]{40}\b/g, severity: 'low' },
  { type: 'SHA-256 Hash',      regex: /\b[0-9a-fA-F]{64}\b/g, severity: 'low' },
  { type: 'Bitcoin Address',   regex: /\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b/g, severity: 'high' },
  { type: 'Ethereum Address',  regex: /\b0x[a-fA-F0-9]{40}\b/g, severity: 'high' },
  { type: 'CVE ID',            regex: /\bCVE-\d{4}-\d{4,7}\b/gi, severity: 'high' },
  { type: 'Windows Path',      regex: /[A-Z]:\\(?:[\w\s.()\-]+\\)*[\w\s.()\-]*/g, severity: 'low' },
  { type: 'Unix Path',         regex: /\/(?:etc|home|var|usr|tmp|proc|sys|root)\/[\w./-]+/g, severity: 'low' },
  { type: 'Domain Name',       regex: /\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|gov|edu|co|info|biz|onion|xyz|ru|cn|tk|ml|top)\b/gi, severity: 'medium' },
  { type: 'Base64 (>=32 chars)', regex: /[A-Za-z0-9+/]{32,}={0,2}/g, severity: 'low' },
  { type: 'Private Key Header', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, severity: 'high' },
  { type: 'Registry Key',      regex: /HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)\\[^\s"]+/g, severity: 'medium' },
  { type: 'PowerShell Encoded', regex: /powershell.*?-[Ee](?:ncodedcommand|nc)?\s+[A-Za-z0-9+/=]{20,}/gi, severity: 'high' },
  { type: 'S3 Bucket URL',     regex: /[a-z0-9\-]+\.s3(?:\.[a-z0-9\-]+)?\.amazonaws\.com/gi, severity: 'medium' },
]

// Luhn algorithm for credit card detection
export function luhn(s: string): boolean {
  const digits = s.replace(/\D/g, '')
  if (digits.length < 13 || digits.length > 19) return false
  let sum = 0
  let double = false
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = parseInt(digits[i])
    if (double) { d *= 2; if (d > 9) d -= 9 }
    sum += d
    double = !double
  }
  return sum % 10 === 0
}

const CHUNK = 1024 * 1024
const OVERLAP = 4096
const MAX_PER_TYPE = 1000

export async function huntIOCs(filePath: string): Promise<IOCHuntResult> {
  const matches: IOCMatch[] = []
  const typeCounts: Record<string, number> = {}
  const size = fs.statSync(filePath).size
  const fd = fs.openSync(filePath, 'r')
  let position = 0
  let scannedBytes = 0

  // Each block records only the matches that START inside [position, position + CHUNK).
  // The bytes before and after are context, so boundary matches are seen whole and once.
  const recordText = (text: string, byteOffset: number, byteScale: number) => {
    const record = (type: string, value: string, local: number, severity: IOCMatch['severity'], radius: number) => {
      const offset = byteOffset + local * byteScale
      if (offset < position || offset >= position + CHUNK) return
      typeCounts[type] = (typeCounts[type] ?? 0) + 1
      if (typeCounts[type] > MAX_PER_TYPE) return
      matches.push({ type, value, offset, context: text.slice(Math.max(0, local - radius), local + value.length + radius), severity })
    }
    for (const { type, regex, severity } of PATTERNS) {
      regex.lastIndex = 0
      let found: RegExpExecArray | null
      while ((found = regex.exec(text)) !== null) record(type, found[0], found.index, severity, 40)
    }
    const cards = /\b(?:\d{4}[- ]?){3}\d{4}\b/g
    let found: RegExpExecArray | null
    while ((found = cards.exec(text)) !== null) if (luhn(found[0])) record('Credit Card (Luhn)', found[0], found.index, 'high', 20)
  }

  try {
    while (position < size) {
      const start = Math.max(0, position - OVERLAP)
      const length = Math.min(size, position + CHUNK + OVERLAP) - start
      const block = Buffer.alloc(length)
      let filled = 0
      while (filled < length) {
        const read = fs.readSync(fd, block, filled, length - filled, start + filled)
        if (!read) break
        filled += read
      }
      if (start + filled <= position) break
      const ascii = block.subarray(0, filled).toString('latin1')
      let run: RegExpExecArray | null
      const asciiRuns = /[\x09\x0a\x0d\x20-\x7e]{4,}/g
      while ((run = asciiRuns.exec(ascii)) !== null) recordText(run[0], start + run.index, 1)
      const utf16Runs = /(?:[\x20-\x7e\x09\x0a\x0d]\x00){4,}/g
      while ((run = utf16Runs.exec(ascii)) !== null) recordText(run[0].replace(/\x00/g, ''), start + run.index, 2)
      scannedBytes = Math.min(size, position + CHUNK, start + filled)
      position += CHUNK
      await new Promise<void>(resolve => setImmediate(resolve))
    }
  } finally { fs.closeSync(fd) }

  const summary = Object.entries(typeCounts).map(([type, count]) => ({ type, count }))
    .sort((a, b) => b.count - a.count)
  const total = summary.reduce((sum, row) => sum + row.count, 0)

  return { total, matches, summary, truncated: total > matches.length || scannedBytes < size, scanned_bytes: scannedBytes, total_bytes: size }
}
