import fs from 'fs'
import { createHash } from 'crypto'
import { simpleParser } from 'mailparser'
import { decompressRTF } from '@kenjiuno/decompressrtf'
import { htmlBodyToText, rtfToText, MAX_BODY_CHARS } from './mailText'
import MsgReaderImport from '@kenjiuno/msgreader'

// The package is CommonJS with a `default` export; the bundled require() returns the module object.
const MsgReader = ((MsgReaderImport as unknown as { default?: typeof MsgReaderImport }).default ?? MsgReaderImport) as typeof MsgReaderImport

export interface EmailHeader { name: string; value: string }
export interface EmailAttachment {
  filename: string
  content_type: string
  size: number
  md5: string
  sha256: string
}
export interface ReceivedHop { from: string; by: string; timestamp: string; raw: string }
export interface ParsedEmail {
  subject: string
  from: string
  to: string[]
  cc: string[]
  bcc: string[]
  date: string
  message_id: string
  headers: EmailHeader[]
  received_chain: ReceivedHop[]
  body_text: string
  body_html: string
  attachments: EmailAttachment[]
  authentication: { spf: string; dkim: string; dmarc: string }
  warnings: string[]
}

function addressList(value: { value?: Array<{ name?: string; address?: string }> } | Array<{ value?: Array<{ name?: string; address?: string }> }> | undefined): string[] {
  const groups = Array.isArray(value) ? value : value ? [value] : []
  return groups.flatMap(group => group.value ?? []).map(item => item.name ? `${item.name} <${item.address ?? ''}>` : item.address ?? '').filter(Boolean)
}

function boundBody(text: string, warnings: string[]): string {
  if (text.length <= MAX_BODY_CHARS) return text
  if (!warnings.some((warning) => warning.includes('2,000,000-character limit'))) {
    warnings.push('Message body exceeded the 2,000,000-character limit and was truncated.')
  }
  return text.slice(0, MAX_BODY_CHARS)
}

export async function parseEmail(filePath: string): Promise<ParsedEmail> {
  if (filePath.toLowerCase().endsWith('.msg')) return parseOutlookMsg(filePath)
  // Avoid running html-to-text on untrusted message content. HTML-only messages
  // get a conservative local text projection while their original HTML is kept.
  const mail = await simpleParser(fs.createReadStream(filePath), { skipHtmlToText: true })
  // headerLines keeps every occurrence (one per Received hop) with its original text.
  const headers: EmailHeader[] = mail.headerLines.map(({ line }) => {
    const colon = line.indexOf(':')
    return { name: line.slice(0, colon), value: line.slice(colon + 1).replace(/\r?\n(?=[ \t])/g, '').trim() }
  })
  const get = (name: string) => headers.find(h => h.name.toLowerCase() === name.toLowerCase())?.value ?? ''
  const received = headers.filter(h => h.name.toLowerCase() === 'received').map(h => h.value).reverse()
  const received_chain = received.map(raw => ({
    from: raw.match(/\bfrom\s+([^\s(;]+)/i)?.[1] ?? '',
    by: raw.match(/\bby\s+([^\s(;]+)/i)?.[1] ?? '',
    timestamp: raw.match(/;\s*(.+)$/)?.[1]?.trim() ?? '',
    raw,
  }))
  const authResults = get('authentication-results')
  const authentication = {
    spf: authResults.match(/\bspf=([\w-]+)/i)?.[1] ?? get('received-spf').match(/^([\w-]+)/)?.[1] ?? 'none',
    dkim: authResults.match(/\bdkim=([\w-]+)/i)?.[1] ?? 'none',
    dmarc: authResults.match(/\bdmarc=([\w-]+)/i)?.[1] ?? 'none',
  }
  const warnings: string[] = []
  if (authentication.spf === 'fail' || authentication.spf === 'softfail') warnings.push(`SPF check failed: ${authentication.spf}`)
  if (authentication.dkim === 'fail') warnings.push('DKIM signature verification failed.')
  const from = addressList(mail.from)[0] ?? get('from')
  const fromDomain = from.match(/@([\w.-]+)/)?.[1]?.toLowerCase() ?? ''
  const replyTo = get('reply-to').match(/@([\w.-]+)/)?.[1]?.toLowerCase() ?? ''
  if (fromDomain && replyTo && fromDomain !== replyTo) warnings.push(`Reply-To domain (${replyTo}) differs from From domain (${fromDomain}) — possible phishing.`)
  if (fromDomain && typeof mail.html === 'string' && mail.html.includes('href') && !mail.html.toLowerCase().includes(fromDomain)) {
    warnings.push('Links in email do not match sender domain — verify carefully.')
  }
  const attachments: EmailAttachment[] = mail.attachments.map(attachment => ({
    filename: attachment.filename ?? '(sin nombre)',
    content_type: attachment.contentType,
    size: attachment.size,
    md5: createHash('md5').update(attachment.content).digest('hex'),
    sha256: createHash('sha256').update(attachment.content).digest('hex'),
  }))
  const bodyHtml = typeof mail.html === 'string' ? boundBody(mail.html, warnings) : ''
  const bodyText = boundBody(mail.text || (bodyHtml ? htmlBodyToText(bodyHtml) : ''), warnings)
  return {
    subject: mail.subject ?? '', from, to: addressList(mail.to), cc: addressList(mail.cc), bcc: addressList(mail.bcc),
    date: mail.date?.toISOString() ?? get('date'), message_id: mail.messageId ?? get('message-id'),
    headers, received_chain, body_text: bodyText,
    body_html: bodyHtml, attachments,
    authentication, warnings,
  }
}

function parseOutlookMsg(filePath: string): ParsedEmail {
  const reader = new MsgReader(Uint8Array.from(fs.readFileSync(filePath)).buffer as ArrayBuffer)
  const data = reader.getFileData()
  if (data.error) throw new Error(`Could not parse Outlook message: ${data.error}`)
  const recipients = data.recipients ?? []
  const to = recipients.filter(r => (r.recipType ?? 'to') === 'to')
    .map(r => r.email || r.smtpAddress || r.name || '').filter(Boolean)
  const cc = recipients.filter(r => /^cc$/i.test(r.recipType ?? '')).map(r => r.email || r.smtpAddress || r.name || '').filter(Boolean)
  const bcc = recipients.filter(r => /^bcc$/i.test(r.recipType ?? '')).map(r => r.email || r.smtpAddress || r.name || '').filter(Boolean)
  const attachments = (data.attachments ?? []).map(attachment => {
    const result = reader.getAttachment(attachment)
    const content = Buffer.from(result.content)
    return {
      filename: result.fileName || attachment.fileName || attachment.name || '(sin nombre)',
      content_type: attachment.attachMimeTag || 'application/octet-stream',
      size: content.length,
      md5: createHash('md5').update(content).digest('hex'),
      sha256: createHash('sha256').update(content).digest('hex'),
    }
  })
  const headers: EmailHeader[] = [
    ['From', data.senderSmtpAddress || data.senderEmail || data.senderName || ''], ['To', to.join(', ')], ['Cc', cc.join(', ')], ['Bcc', bcc.join(', ')],
    ['Subject', data.subject ?? ''], ['Date', data.clientSubmitTime ?? data.creationTime ?? ''],
    ['Message-ID', data.messageId ?? ''],
  ].filter(([, value]) => Boolean(value)).map(([name, value]) => ({ name, value }))
  const warnings: string[] = []
  const rawHeaders = data.headers ?? ''
  const parsedHeaders: EmailHeader[] = []
  for (const line of rawHeaders.replace(/\r\n[ \t]/g, ' ').split(/\r?\n/)) {
    const colon = line.indexOf(':')
    if (colon > 0) parsedHeaders.push({ name: line.slice(0, colon).trim(), value: line.slice(colon + 1).trim() })
  }
  const allHeaders = parsedHeaders.length ? parsedHeaders : headers
  const firstHeader = (name: string) => allHeaders.find(h => h.name.toLowerCase() === name)?.value ?? ''
  const authText = allHeaders.filter(h => h.name.toLowerCase() === 'authentication-results').map(h => h.value).join(' ')
  const authentication = {
    spf: authText.match(/\bspf=([\w-]+)/i)?.[1] ?? firstHeader('received-spf').match(/^([\w-]+)/)?.[1] ?? (parsedHeaders.length ? 'none' : 'unavailable'),
    dkim: authText.match(/\bdkim=([\w-]+)/i)?.[1] ?? (parsedHeaders.length ? 'none' : 'unavailable'),
    dmarc: authText.match(/\bdmarc=([\w-]+)/i)?.[1] ?? (parsedHeaders.length ? 'none' : 'unavailable'),
  }
  const received_chain = allHeaders.filter(h => h.name.toLowerCase() === 'received').reverse().map(raw => ({
    from: raw.value.match(/\bfrom\s+([^\s(;]+)/i)?.[1] ?? '',
    by: raw.value.match(/\bby\s+([^\s(;]+)/i)?.[1] ?? '',
    timestamp: raw.value.match(/;\s*(.+)$/)?.[1]?.trim() ?? '', raw: raw.value,
  }))
  if (authentication.spf === 'fail' || authentication.spf === 'softfail') warnings.push(`SPF check failed: ${authentication.spf}`)
  if (authentication.dkim === 'fail') warnings.push('DKIM signature verification failed.')
  if (data.senderAddressType && data.senderAddressType !== 'SMTP') warnings.push(`Sender address type is ${data.senderAddressType}; the sender address may not be an Internet SMTP address.`)
  const bodyHtml = typeof data.bodyHtml === 'string' ? data.bodyHtml : data.html ? Buffer.from(data.html).toString('utf8') : ''
  let bodyText = data.body || (bodyHtml ? htmlBodyToText(bodyHtml) : '')
  if (!bodyText && data.compressedRtf?.length) {
    try {
      const decodedRtf = Buffer.from(decompressRTF(Array.from(data.compressedRtf))).toString('latin1')
      if (decodedRtf.length > MAX_BODY_CHARS) warnings.push('Message body exceeded the 2,000,000-character limit and was truncated.')
      bodyText = rtfToText(decodedRtf)
      warnings.push('Body text was extracted from compressed RTF; formatting and some non-Western characters may be lost.')
    } catch {
      warnings.push('The compressed RTF body could not be decoded; the message body is missing.')
    }
  }
  bodyText = boundBody(bodyText, warnings)
  const boundedHtml = boundBody(bodyHtml, warnings)
  return {
    subject: data.subject ?? '',
    from: data.senderName ? `${data.senderName}${data.senderSmtpAddress || data.senderEmail ? ` <${data.senderSmtpAddress || data.senderEmail}>` : ''}` : data.senderSmtpAddress || data.senderEmail || '',
    to, cc, bcc, date: firstHeader('date') || data.clientSubmitTime || data.creationTime || '', message_id: data.messageId ?? firstHeader('message-id'),
    headers: parsedHeaders.length ? parsedHeaders : headers, received_chain,
    body_text: bodyText, body_html: boundedHtml,
    attachments, authentication, warnings,
  }
}
