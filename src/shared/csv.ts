export function escapeCsvCell(value: unknown): string {
  if (value == null) return ''
  let text = typeof value === 'string' ? value : String(value)
  if (/^[\s\u0000-\u001f]*[=+@-]/.test(text)) text = `'${text}`
  if (/[",\n\r]/.test(text)) return `"${text.replace(/"/g, '""')}"`
  return text
}

export function csvRow(values: unknown[]): string {
  return values.map(escapeCsvCell).join(',')
}
