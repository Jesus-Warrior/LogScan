import { decodeHTMLStrict } from 'entities'
/** Plain-text projections of mail bodies. Both make a single linear pass, because the input is hostile evidence. */

export const MAX_BODY_CHARS = 2_000_000

const decodeEntities = (text: string): string => decodeHTMLStrict(text)

/** Keeps link targets next to their text: where a link really points is evidence. */
export function htmlBodyToText(input: string): string {
  const html = input.slice(0, MAX_BODY_CHARS)
  const out: string[] = []
  const hrefs: string[] = []
  let i = 0
  while (i < html.length) {
    const open = html.indexOf('<', i)
    if (open < 0) { out.push(html.slice(i)); break }
    out.push(html.slice(i, open))
    if (html.startsWith('<!--', open)) {
      const end = html.indexOf('-->', open + 4)
      i = end < 0 ? html.length : end + 3
      continue
    }
    if (!/[a-z/!?]/i.test(html[open + 1] ?? '')) { out.push('<'); i = open + 1; continue }
    let close = open + 1
    let quote = ''
    let valueExpected = false
    for (; close < html.length; close++) {
      const ch = html[close]
      if (quote) { if (ch === quote) quote = ''; continue }
      if ((ch === '"' || ch === "'") && valueExpected) { quote = ch; valueExpected = false; continue }
      if (ch === '>') break
      if (ch === '=') { valueExpected = true; continue }
      if (!/\s/.test(ch)) valueExpected = false
    }
    if (close >= html.length) { out.push(html.slice(open)); break }
    const tag = html.slice(open + 1, close)
    const match = /^(\/?)([a-z0-9]+)/i.exec(tag)
    const closing = match?.[1] === '/'
    const name = match?.[2].toLowerCase() ?? ''
    i = close + 1
    if (!closing && (name === 'script' || name === 'style' || name === 'title')) {
      const end = new RegExp('</' + name + '\\s*>', 'ig')
      end.lastIndex = i
      i = end.exec(html) ? end.lastIndex : html.length
    } else if (name === 'br' || name === 'hr' || (closing && /^(p|div|li|tr|h[1-6])$/.test(name))) {
      out.push('\n')
    } else if (name === 'a' && !closing) {
      const attributes = tag.slice(match?.[0].length ?? tag.length)
      let target = ''
      for (const [, key, doubleQuoted, singleQuoted, bare] of attributes.matchAll(/([^\s=/"'>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g)) {
        if (key.toLowerCase() === 'href') {
          target = doubleQuoted ?? singleQuoted ?? bare ?? ''
          break
        }
      }
      hrefs.push(target)
    } else if (name === 'a' && hrefs.length) {
      const href = hrefs.pop()
      if (href) out.push(' (' + href + ')')
    }
  }
  for (const href of hrefs.reverse()) if (href) out.push(' (' + href + ')')
  return decodeEntities(out.join('')).replace(/[\t\f\v \u00a0]+/g, ' ').replace(/ ?\r?\n ?/g, '\n').replace(/\n{3,}/g, '\n\n').trim()
}
const SKIPPED_DESTINATIONS = new Set(['fonttbl', 'colortbl', 'stylesheet', 'info', 'pict', 'object', 'header', 'footer', 'themedata', 'datastore'])
const CP1252 = new TextDecoder('windows-1252')

/** Text of an RTF body. Code pages other than Windows-1252 are only exact for \u escapes. */
export function rtfToText(input: string): string {
  const rtf = input.slice(0, MAX_BODY_CHARS)
  const links = [...rtf.matchAll(/\bHYPERLINK\s+(?:\\[a-z]\s+)*(?:"([^"]*)"|([^\s}"]+))/gi)]
    .map((m) => m[1] ?? m[2])
    .map((href) => href.length > 4000 ? href.slice(0, 4000) + '…[truncated]' : href)
  const token = /\\([a-z]+)(-?\d+)? ?|\\'([0-9a-f]{2})|\\([^a-z])|([{}])|[\r\n]+|([^\\{}\r\n]+)/gi
  const out: string[] = []
  let state = { skip: false, html: false, uc: 1 }
  const stack: (typeof state)[] = []
  let fallback = 0
  const emit = (text: string) => { if (!state.skip && !state.html) out.push(text) }
  let m: RegExpExecArray | null
  while ((m = token.exec(rtf)) !== null) {
    const [, word, arg, hex, symbol, brace, text] = m
    if (brace === '{') stack.push({ ...state })
    else if (brace === '}') state = stack.pop() ?? state
    else if (word) {
      if (SKIPPED_DESTINATIONS.has(word)) state.skip = true
      else if (word === 'htmlrtf') state.html = arg !== '0'
      else if (word === 'par' || word === 'line') emit('\n')
      else if (word === 'tab') emit('\t')
      else if (word === 'uc') state.uc = Number(arg ?? 1)
      else if (word === 'u' && arg) { emit(String.fromCharCode(Number(arg) & 0xffff)); fallback = state.uc }
    } else if (hex) {
      if (fallback > 0) fallback--
      else emit(CP1252.decode(Uint8Array.of(parseInt(hex, 16))))
    } else if (symbol) {
      if (symbol === '*') state.skip = true
      else if ('\\{}'.includes(symbol)) emit(symbol)
      else if (symbol === '~') emit(' ')
    } else if (text) {
      const rest = text.slice(fallback)
      fallback = Math.max(0, fallback - text.length)
      if (rest) emit(rest)
    }
  }
  const text = out.join('').replace(/\n{3,}/g, '\n\n').trim()
  return links.length ? text + (text ? '\n' : '') + links.map((href) => '(' + href + ')').join('\n') : text
}
