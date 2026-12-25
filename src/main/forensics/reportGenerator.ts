import { app } from 'electron'
import { getCase } from '../db/cases'
import { listEvidence } from '../db/evidence'
import { addCustody, checkCustodyIntegrity, listCustody } from '../db/custody'
import { checkActivityIntegrity, getSettings, listAllActivity } from '../db/activity'
import { calculateEvidenceHashes } from './hashCalculator'
import { logActivity } from '../util/activityLogger'

export interface ReportOptions {
  case_id: string
  title?: string
  author?: string
  agency?: string
  classification?: string
  include_evidence?: boolean
  include_custody?: boolean
  include_activity?: boolean
  executive_summary?: string
  findings?: string
  recommendations?: string
}

export async function generateReport(opts: ReportOptions): Promise<string> {
  const caseData = getCase(opts.case_id)
  if (!caseData) throw new Error(`Case ${opts.case_id} not found.`)

  const settings       = getSettings()
  const evidenceList   = opts.include_evidence !== false ? listEvidence(opts.case_id) : []
  let custodyLog       = listCustody(opts.case_id)
  const initialCustodyIntegrity = checkCustodyIntegrity(opts.case_id)
  const intakeSnapshots = new Map<string, { source_path: string; md5: string; sha256: string; size_bytes: number }>()
  const duplicateIntakes = new Set<string>()
  for (const entry of custodyLog) {
    if (entry.action !== 'evidence_intake') continue
    try {
      const snapshot = JSON.parse(entry.description) as { evidence_id: string; source_path: string; md5: string; sha256: string; size_bytes: number }
      if (snapshot.evidence_id) {
        if (intakeSnapshots.has(snapshot.evidence_id)) duplicateIntakes.add(snapshot.evidence_id)
        else intakeSnapshots.set(snapshot.evidence_id, snapshot)
      }
    } catch { /* Older descriptive custody records do not contain intake manifests. */ }
  }
  for (const evidenceId of duplicateIntakes) {
    const alreadyRecorded = custodyLog.some(entry => {
      if (entry.action !== 'evidence_intake_duplicate_detected') return false
      try { return (JSON.parse(entry.description) as { evidence_id?: string }).evidence_id === evidenceId } catch { return false }
    })
    if (!alreadyRecorded) {
      try { addCustody({ case_id: opts.case_id, action: 'evidence_intake_duplicate_detected', actor: '', timestamp: '', description: JSON.stringify({ evidence_id: evidenceId, duplicate_count: custodyLog.filter(entry => {
        if (entry.action !== 'evidence_intake') return false
        try { return (JSON.parse(entry.description) as { evidence_id?: string }).evidence_id === evidenceId } catch { return false }
      }).length }), hash_version: 3 }) } catch { /* Report the anomaly even when integrity mode blocks writes. */ }
      logActivity('evidence_intake_duplicate_detected', `Duplicate evidence intake records detected: ${evidenceId}`, opts.case_id, { evidence_id: evidenceId })
    }
  }
  const evidenceChecks: string[] = []
  if (opts.include_evidence !== false) for (const e of evidenceList) {
    const snapshot = intakeSnapshots.get(e.id)
    if (duplicateIntakes.has(e.id)) { evidenceChecks.push('ANOMALY — duplicate evidence intake records'); continue }
    if (!snapshot) {
      evidenceChecks.push(initialCustodyIntegrity.valid
        ? 'Not verified (no immutable intake record)'
        : 'NOT AUTHENTICATED (custody chain failed) — no intake record found')
      continue
    }
    if (!snapshot.source_path || (!snapshot.md5 && !snapshot.sha256)) { evidenceChecks.push('Not verified (no source path or recorded hash)'); continue }
    try {
      const current = await calculateEvidenceHashes(snapshot.source_path)
      const matches = (!snapshot.md5 || snapshot.md5.toLowerCase() === current.md5) &&
        (!snapshot.sha256 || snapshot.sha256.toLowerCase() === current.sha256) &&
        (!snapshot.size_bytes || snapshot.size_bytes === current.size)
      if (!matches) {
        const alreadyRecorded = custodyLog.some(entry => {
          if (entry.action !== 'evidence_integrity_mismatch') return false
          try {
            const details = JSON.parse(entry.description) as { evidence_id?: string; actual_sha256?: string }
            return details.evidence_id === e.id && details.actual_sha256 === current.sha256
          } catch { return false }
        })
        if (!alreadyRecorded) {
          try { addCustody({ case_id: opts.case_id, action: 'evidence_integrity_mismatch', actor: '', timestamp: '', description: JSON.stringify({ evidence_id: e.id, name: e.name, expected_sha256: snapshot.sha256, actual_sha256: current.sha256 }), hash_version: 3 }) }
          catch { /* The finding remains in the report even when custody writes are unavailable. */ }
        }
        logActivity('evidence_integrity_mismatch', `Evidence changed since intake: ${e.name}`, opts.case_id, { evidence_id: e.id, expected_sha256: snapshot.sha256, actual_sha256: current.sha256 })
      }
      evidenceChecks.push(!initialCustodyIntegrity.valid
        ? `NOT AUTHENTICATED (custody chain failed) — file ${matches ? 'matches' : 'differs from'} the stored values`
        : matches ? 'Verified (current file matches recorded hashes and size)' : 'MISMATCH — current file differs from recorded values')
    } catch {
      evidenceChecks.push(!initialCustodyIntegrity.valid
        ? 'NOT AUTHENTICATED (custody chain failed) — source file could not be checked'
        : 'Unable to verify (source file unavailable)')
    }
  }
  custodyLog = listCustody(opts.case_id)
  const allActivity    = listAllActivity()
  const activityLog    = opts.include_activity ? allActivity.filter(row => row.case_id === opts.case_id) : []
  const activityIntegrity = checkActivityIntegrity()
  const custodyIntegrity = checkCustodyIntegrity(opts.case_id)
  const custodyHmacCount = custodyLog.filter(row => (row.hash_version ?? 1) >= 2).length
  const custodyLegacyCount = custodyLog.length - custodyHmacCount
  const activityHmacCount = allActivity.filter(row => (row.hash_version ?? 1) >= 2).length
  const activityLegacyCount = allActivity.length - activityHmacCount

  const appVersion = app.getVersion()
  const now = new Date().toISOString()
  const investigator = opts.author     || settings.default_investigator || caseData.investigator
  const agency       = opts.agency     || settings.default_agency       || caseData.agency
  const title        = opts.title      || `Forensic Investigation Report — ${caseData.name}`
  const classification = opts.classification || settings.classification || 'CONFIDENTIAL'

  function esc(s: string): string {
    return (s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;')
  }
  function nl2br(s: string): string { return esc(s).replace(/\n/g,'<br>') }
  function utc(value: string): string {
    const date = new Date(value)
    return Number.isNaN(date.getTime()) ? 'Invalid date' : date.toISOString()
  }
  const safeStatus = /^[a-z0-9_-]+$/i.test(caseData.status) ? caseData.status : 'unknown'
  const safePriority = /^[a-z0-9_-]+$/i.test(caseData.priority) ? caseData.priority : 'unknown'
  let sectionNumber = 0
  const section = (label: string) => `${++sectionNumber}. ${label}`

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>${esc(title)}</title>
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: 'Segoe UI', Arial, sans-serif; color: #1a1a2e; background: #fff; font-size: 10pt; line-height: 1.6; }
  .page { max-width: 820px; margin: 0 auto; padding: 40px 48px; }
  .classification-banner { background: #dc2626; color: white; text-align: center; font-weight: 800; font-size: 9pt; letter-spacing: 2px; padding: 4px 0; margin: -40px -48px 32px; }
  .cover { text-align: center; padding: 60px 0 40px; border-bottom: 3px solid #7c3aed; margin-bottom: 40px; page-break-after: always; }
  .cover .logo { width: 64px; height: 64px; background: linear-gradient(135deg,#7c3aed,#0ea5e9); border-radius: 16px; margin: 0 auto 20px; display:flex; align-items:center; justify-content:center; }
  .cover h1 { font-size: 26pt; color: #7c3aed; margin: 10px 0 4px; }
  .cover h2 { font-size: 14pt; color: #555; font-weight: 400; margin-bottom: 30px; }
  .cover table { margin: 0 auto; text-align: left; border-collapse: collapse; }
  .cover table td { padding: 5px 14px; font-size: 10pt; }
  .cover table td:first-child { font-weight: 600; color: #7c3aed; }
  h2.section { font-size: 13pt; color: #7c3aed; border-bottom: 2px solid #e8e0ff; padding-bottom: 6px; margin: 34px 0 14px; }
  h3.sub { font-size: 11pt; color: #333; margin: 18px 0 8px; }
  p { margin-bottom: 8px; }
  .narrative { background: #faf9ff; border-left: 3px solid #7c3aed; padding: 12px 16px; border-radius: 0 8px 8px 0; margin: 10px 0; }
  table.report { width: 100%; border-collapse: collapse; margin: 10px 0; font-size: 9pt; }
  table.report th { background: #7c3aed; color: #fff; padding: 7px 10px; text-align: left; font-weight: 600; }
  table.report td { padding: 6px 10px; border-bottom: 1px solid #f0ecff; vertical-align: top; }
  table.report tr:nth-child(even) td { background: #faf9ff; }
  .badge { display:inline-block; padding:2px 8px; border-radius:20px; font-size:8pt; font-weight:600; }
  .badge-open { background:#d1fae5; color:#065f46; }
  .badge-closed,.badge-archived { background:#f3f4f6; color:#374151; }
  .badge-critical,.badge-high { background:#fee2e2; color:#991b1b; }
  .badge-medium { background:#fef3c7; color:#92400e; }
  .badge-low { background:#dbeafe; color:#1e40af; }
  .custody-entry { padding:10px 14px; border-left:3px solid #7c3aed; margin:8px 0; background:#faf9ff; border-radius:0 8px 8px 0; }
  .custody-entry .ts { font-size:8pt; color:#888; }
  .custody-entry .action { font-weight:600; color:#7c3aed; }
  .hash-chain { font-family:Consolas,monospace; font-size:7pt; color:#aaa; word-break:break-all; }
  .footer { margin-top:40px; padding-top:16px; border-top:1px solid #ddd; font-size:8pt; color:#888; display:flex; justify-content:space-between; }
  @media print { .page { padding:0; } }
</style>
</head>
<body>
<div class="page">
<div class="classification-banner">${esc(classification)}</div>

<!-- Cover -->
<div class="cover">
  <div class="logo">
    <svg viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2" width="36" height="36">
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
    </svg>
  </div>
  <h1>ArtifactScope</h1>
  <h2>${esc(title)}</h2>
  <table>
    <tr><td>Case Name:</td><td><strong>${esc(caseData.name)}</strong></td></tr>
    <tr><td>Case Number:</td><td>${esc(caseData.case_number)}</td></tr>
    <tr><td>Investigator:</td><td>${esc(investigator)}</td></tr>
    <tr><td>Agency:</td><td>${esc(agency)}</td></tr>
    <tr><td>Status:</td><td><span class="badge badge-${safeStatus}">${esc(caseData.status.toUpperCase())}</span></td></tr>
    <tr><td>Priority:</td><td><span class="badge badge-${safePriority}">${esc(caseData.priority.toUpperCase())}</span></td></tr>
    <tr><td>Generated:</td><td>${now}</td></tr>
    <tr><td>Case Opened:</td><td>${utc(caseData.created_at)}</td></tr>
    <tr><td>Classification:</td><td><strong style="color:#dc2626">${esc(classification)}</strong></td></tr>
  </table>
</div>

<!-- Executive Summary -->
<h2 class="section">${section('Executive Summary')}</h2>
${opts.executive_summary
  ? `<div class="narrative">${nl2br(opts.executive_summary)}</div>`
  : `<p>${esc(caseData.description || 'No description provided.')}</p>
     <p>This report records case data and findings entered or produced in ArtifactScope ${esc(appVersion)}. Review the methods and underlying evidence independently before relying on conclusions.</p>`
}

${opts.findings ? `
<!-- Findings -->
<h2 class="section">${section('Findings')}</h2>
<div class="narrative">${nl2br(opts.findings)}</div>` : ''}

${opts.recommendations ? `
<!-- Recommendations -->
<h2 class="section">${section('Recommendations')}</h2>
<div class="narrative">${nl2br(opts.recommendations)}</div>` : ''}

<!-- Evidence Inventory -->
${opts.include_evidence !== false ? `<h2 class="section">${section('Evidence Inventory')}</h2>` : ''}
${opts.include_evidence === false ? '' : evidenceList.length === 0
  ? '<p style="color:#888">No evidence items recorded for this case.</p>'
  : `<table class="report">
  <thead><tr><th>#</th><th>Name</th><th>Type</th><th>Source Path</th><th>MD5</th><th>SHA-256</th><th>Size</th><th>Current File Check</th><th>Added (UTC)</th></tr></thead>
  <tbody>
    ${evidenceList.map((e, i) => {
      const snapshot = intakeSnapshots.get(e.id)
      return `
    <tr>
      <td>${i+1}</td>
      <td>${esc(e.name)}</td>
      <td>${esc(e.type)}</td>
      <td style="font-family:monospace;font-size:8pt">${esc(snapshot?.source_path ?? e.source_path)}</td>
      <td style="font-family:monospace;font-size:8pt;word-break:break-all">${esc(snapshot?.md5 || '—')}</td>
      <td style="font-family:monospace;font-size:8pt;word-break:break-all">${esc(snapshot?.sha256 || '—')}</td>
      <td>${(snapshot?.size_bytes ?? 0) > 0 ? ((snapshot?.size_bytes ?? 0) / 1024).toFixed(1) + ' KB' : '—'}</td>
      <td>${esc(evidenceChecks[i])}</td>
      <td>${utc(e.added_at)}</td>
    </tr>`
    }).join('')}
  </tbody>
</table>
${evidenceList.some(e => e.notes) ? evidenceList.filter(e => e.notes).map(e => `<p style="margin-top:6px"><strong>${esc(e.name)}:</strong> ${esc(e.notes)}</p>`).join('') : ''}`
}

<!-- Chain of Custody -->
${opts.include_custody !== false ? `<h2 class="section" style="margin-top:40px">${section('Chain of Custody')}</h2>
<p style="margin-bottom:12px">Custody integrity: ${custodyIntegrity.valid ? 'chain consistent' : `failed at custody entry ${custodyIntegrity.broken_at}`} (${custodyHmacCount} HMAC-authenticated, ${custodyLegacyCount} legacy SHA-256 v1 without authentication). Head hash: <span class="hash-chain">${esc(custodyLog[custodyLog.length - 1]?.row_hash || '(empty chain)')}</span>. Activity integrity: ${activityIntegrity.valid ? 'chain consistent' : `failed at activity record ${activityIntegrity.broken_at}`} (${activityHmacCount} HMAC-authenticated, ${activityLegacyCount} legacy SHA-256 v1 without authentication). Head hash: <span class="hash-chain">${esc(allActivity[allActivity.length - 1]?.row_hash || '(empty chain)')}</span>. HMAC checks rely on the protected key available to this installation; they do not establish acquisition circumstances or identity beyond the local investigator record.</p>` : ''}
${opts.include_custody === false ? '' : custodyLog.length === 0
  ? '<p style="color:#888">No custody entries recorded.</p>'
  : custodyLog.map(c => `
<div class="custody-entry">
  <div class="ts">${utc(c.timestamp)}</div>
  <div class="action">${esc(c.action)}</div>
  <div>${esc(c.description)}</div>
  <div class="hash-chain">Hash: ${esc(c.row_hash)} | Prev: ${esc(c.prev_hash || '(genesis)')}</div>
</div>`).join('')}

${opts.include_activity ? `<h2 class="section" style="margin-top:40px">${section('Activity Log')}</h2>
${activityLog.length === 0 ? '<p style="color:#888">No activity entries recorded for this case.</p>' : `<table class="report"><thead><tr><th>Time (UTC)</th><th>Event</th><th>Description</th><th>Hash</th></tr></thead><tbody>${activityLog.map(row => `<tr><td>${utc(row.timestamp)}</td><td>${esc(row.event_type)}</td><td>${esc(row.description)}</td><td style="font-family:monospace;font-size:8pt;word-break:break-all">${esc(row.row_hash)}</td></tr>`).join('')}</tbody></table>`}` : ''}

<!-- Methodology -->
<h2 class="section">${section('Methodology &amp; Disclaimer')}</h2>
<p>For each evidence item with a readable source path and a recorded hash, this report recalculates the current file's hashes and size and compares them with the stored intake values. A match confirms only that the current file matches those recorded values; it does not independently establish when or how the original acquisition occurred. Items without readable files or stored hashes are marked accordingly. Custody and activity records use a locally protected HMAC key when secure system storage is available.</p>
<p style="margin-top:8px;color:#666;font-style:italic">This report was generated automatically. The investigator is responsible for reviewing findings and drawing conclusions in conjunction with a qualified forensic examiner's analysis.</p>

<!-- Footer -->
<div class="footer">
  <span>ArtifactScope ${esc(appVersion)} — ${esc(classification)}</span>
  <span>Case #${esc(caseData.case_number)} — ${now}</span>
</div>

</div>
</body>
</html>`

  return html
}
