import { ipcMain, dialog, BrowserWindow, shell, safeStorage, app, utilityProcess, type UtilityProcess } from 'electron'
import * as cases from './db/cases'
import * as evidence from './db/evidence'
import * as custody from './db/custody'
import * as hashdb from './db/hashdb'
import * as activity from './db/activity'
import { getDB } from './db'
import { analyzeFile } from './forensics/fileAnalyzer'
import { getSystemInfo } from './forensics/systemInfo'
import { getBrowserArtifacts, listBrowserProfiles } from './forensics/browserArtifacts'
import { analyzeLog } from './forensics/logAnalyzer'
import { buildTimeline, timelineToCSV } from './forensics/timeline'
import { analyzeImage } from './forensics/imageForensics'
import { huntIOCs } from './forensics/iocHunter'
import { browseDB, queryDB } from './forensics/sqliteBrowser'
import { parseEmail } from './forensics/emailParser'
import { analyzeArchive } from './forensics/archiveAnalyzer'
import type { PCAPResult } from './forensics/pcapParser'
import { parseRegistry } from './forensics/registryParser'
import { analyzeDiskImage } from './forensics/diskImage'
import { generateReport } from './forensics/reportGenerator'
import { getSettings, setSettings } from './db/activity'
import { logActivity } from './util/activityLogger'
import { getHexPage } from './forensics/hexView'
import { extractStrings } from './forensics/stringExtractor'
import { calculateHashes } from './forensics/hashCalculator'
import path from 'path'
import fs from 'fs'
import { getIntegrityRuntimeStatus, setIntegrityRuntimeStatus } from './integrityStatus'
import { disableIntegrityWrites, integrityWritesAvailable, isUnprotectedSecret } from './db/integrity'
import { createIntegrityManifest, verifyIntegrityManifest } from './db/integrityManifest'

const authorizedFiles = new Set<string>()
const authorizedDirectories = new Set<string>()
const pcapJobs = new Map<string, { child: UtilityProcess; ownerId: number }>()

function markIntegrityFailure(reason: string, caseId: string | null = null): void {
  const current = getIntegrityRuntimeStatus()
  setIntegrityRuntimeStatus({
    mode: 'limited',
    reason,
    caseId: caseId ?? current.caseId,
    databasePath: path.join(app.getPath('userData'), 'logscan.db'),
  })
}

function parsePCAPInUtility(filePath: string, taskId: string, sender: Electron.WebContents): Promise<PCAPResult> {
  if (!taskId || taskId.length > 128) return Promise.reject(new Error('Invalid PCAP job identifier.'))
  if (pcapJobs.has(taskId)) return Promise.reject(new Error('A PCAP job with this identifier is already running.'))
  const child = utilityProcess.fork(path.join(__dirname, 'pcapWorker.js'), [], { serviceName: 'LogScan PCAP Analysis' })
  pcapJobs.set(taskId, { child, ownerId: sender.id })

  return new Promise((resolve, reject) => {
    let settled = false
    const finish = (error: Error | null, result?: PCAPResult) => {
      if (settled) return
      settled = true
      pcapJobs.delete(taskId)
      child.kill()
      if (error) reject(error)
      else resolve(result as PCAPResult)
    }
    // UtilityProcess hands the parent the message itself (only the child gets { data }).
    child.on('message', (raw) => {
      const message = raw as { type?: string; taskId?: string; error?: string; result?: PCAPResult; phase?: string; packets?: number; percent?: number }
      if (message.taskId !== taskId) return
      if (message.type === 'progress') {
        if (!sender.isDestroyed()) sender.send(`progress:${taskId}`, { phase: message.phase, packets: message.packets, percent: message.percent })
      } else if (message.type === 'result') {
        finish(null, message.result)
      } else if (message.type === 'error') {
        finish(new Error(message.error ?? 'PCAP analysis failed.'))
      }
    })
    child.on('exit', (code) => {
      if (!settled) finish(new Error(code === 0 ? 'PCAP worker exited without returning a result.' : 'PCAP analysis was cancelled or the worker stopped unexpectedly.'))
    })
    child.postMessage({ taskId, filePath })
  })
}

function grantPath(filePath: string): void {
  const resolved = fs.realpathSync(filePath)
  if (fs.statSync(resolved).isDirectory()) authorizedDirectories.add(resolved)
  else authorizedFiles.add(resolved)
}

function assertAuthorizedPath(filePath: string): string {
  let resolved: string
  try { resolved = fs.realpathSync(filePath) } catch { throw new Error('The selected path does not exist or is unavailable.') }
  const insideGrantedDirectory = [...authorizedDirectories].some(root => {
    const relative = path.relative(root, resolved)
    return relative === '' || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative))
  })
  if (!authorizedFiles.has(resolved) && !insideGrantedDirectory) throw new Error('Select this file or folder through LogScan before using it.')
  return resolved
}

async function wrap<T>(fn: () => T | Promise<T>): Promise<{ data: T | null; error: string | null }> {
  // try/await also converts errors thrown synchronously by fn into { error }, as the renderer expects.
  try {
    return { data: await fn(), error: null }
  } catch (err) {
    return { data: null, error: err instanceof Error ? err.message : String(err) }
  }
}

function openExternalSafely(value: string): Promise<void> {
  let url: URL
  try { url = new URL(value) } catch { throw new Error('Invalid external URL.') }
  if (!['http:', 'https:', 'mailto:'].includes(url.protocol)) {
    throw new Error('Only http, https, and mailto links can be opened.')
  }
  return shell.openExternal(url.toString())
}

export function registerIPCHandlers(): void {
  ipcMain.handle('integrity:status', () => ({ data: getIntegrityRuntimeStatus(), error: null }))
  ipcMain.handle('integrity:export-manifest', () => wrap(async () => {
    if (!integrityWritesAvailable()) throw new Error('Cannot export a trusted checkpoint while integrity protection is unavailable.')
    const win = BrowserWindow.getFocusedWindow()
    const options = { defaultPath: path.join(app.getPath('documents'), 'LogScan-integrity.json'), filters: [{ name: 'Integrity checkpoint', extensions: ['json'] }] }
    const saved = win ? await dialog.showSaveDialog(win, options) : await dialog.showSaveDialog(options)
    if (saved.canceled || !saved.filePath) return null
    const userData = path.resolve(app.getPath('userData'))
    const output = path.resolve(saved.filePath)
    const realUserData = fs.realpathSync(userData)
    const realParent = fs.realpathSync(path.dirname(output))
    const realOutput = fs.existsSync(output) ? fs.realpathSync(output) : path.join(realParent, path.basename(output))
    const relative = path.relative(realUserData, realOutput)
    if (relative === '' || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative))) {
      throw new Error('Save the checkpoint outside LogScan’s database folder so it can detect an older database being restored.')
    }
    fs.writeFileSync(output, JSON.stringify(createIntegrityManifest(), null, 2), { encoding: 'utf8', mode: 0o600 })
    return output
  }))
  ipcMain.handle('integrity:verify-manifest', () => wrap(async () => {
    const win = BrowserWindow.getFocusedWindow()
    const picked = win
      ? await dialog.showOpenDialog(win, { properties: ['openFile'], filters: [{ name: 'Integrity checkpoint', extensions: ['json'] }] })
      : await dialog.showOpenDialog({ properties: ['openFile'], filters: [{ name: 'Integrity checkpoint', extensions: ['json'] }] })
    if (picked.canceled || !picked.filePaths[0]) return null
    const stat = fs.statSync(picked.filePaths[0])
    if (stat.size > 1024 * 1024) throw new Error('Integrity checkpoint exceeds the 1 MiB size limit.')
    const manifest = JSON.parse(fs.readFileSync(picked.filePaths[0], 'utf8')) as unknown
    const result = verifyIntegrityManifest(manifest)
    if (!result.valid) {
      disableIntegrityWrites()
      const failedCase = [...result.custody].find(item => !item.matches)?.case_id ?? null
      markIntegrityFailure(result.reason ?? 'The database does not match the external integrity checkpoint.', failedCase)
    }
    return result
  }))
  ipcMain.on('path:authorize-drop', (event, filePath: string) => {
    const isAppWindow = BrowserWindow.getAllWindows().some(win => win.webContents === event.sender)
    if (!isAppWindow || typeof filePath !== 'string') return
    try { grantPath(filePath) } catch { /* Invalid native file references are ignored. */ }
  })

  // ── File dialogs ──────────────────────────────────────────────────────────
  ipcMain.handle('dialog:open-file', async (_, opts) => {
    const win = BrowserWindow.getFocusedWindow()
    if (!win) return null
    const result = await dialog.showOpenDialog(win, opts)
    if (result.canceled) return null
    result.filePaths.forEach(grantPath)
    return result.filePaths
  })

  ipcMain.handle('dialog:open-dir', async () => {
    const win = BrowserWindow.getFocusedWindow()
    if (!win) return null
    const result = await dialog.showOpenDialog(win, { properties: ['openDirectory'] })
    if (result.canceled || !result.filePaths[0]) return null
    grantPath(result.filePaths[0])
    return result.filePaths[0]
  })

  ipcMain.handle('dialog:save-file', async (_, opts) => {
    const win = BrowserWindow.getFocusedWindow()
    if (!win) return null
    const result = await dialog.showSaveDialog(win, opts)
    return result.canceled || !result.filePath ? null : result.filePath
  })

  // ── Cases ─────────────────────────────────────────────────────────────────
  ipcMain.handle('cases:list',   () => wrap(() => cases.listCases()))
  ipcMain.handle('cases:get',    (_, id: string) => wrap(() => cases.getCase(id)))
  ipcMain.handle('cases:create', (_, data) => wrap(() => {
    const c = cases.createCase(data)
    logActivity('case_create', `Case "${data.name}" created`, c.id)
    return c
  }))
  ipcMain.handle('cases:update', (_, id, data) => wrap(() => {
    const before = cases.getCase(id)
    const updated = cases.updateCase(id, data)
    logActivity('case_update', `Case "${updated.name}" updated`, id, { before, after: updated })
    return updated
  }))
  ipcMain.handle('cases:delete', (_, id: string) => wrap(() => {
    const existing = cases.getCase(id)
    cases.deleteCase(id)
    if (existing) logActivity('case_delete', `Case "${existing.name}" deleted`, id)
  }))

  // ── Evidence ──────────────────────────────────────────────────────────────
  ipcMain.handle('evidence:list',   (_, caseId) => wrap(() => evidence.listEvidence(caseId)))
  ipcMain.handle('evidence:add',    (_, data) => wrap(async () => {
    let evidenceData = { ...data }
    if (data.source_path) {
      data.source_path = assertAuthorizedPath(data.source_path)
      const hashes = await calculateHashes(data.source_path)
      if (data.sha256 && data.sha256.toLowerCase() !== hashes.sha256) throw new Error('The supplied SHA-256 does not match the selected file.')
      if (data.md5 && data.md5.toLowerCase() !== hashes.md5) throw new Error('The supplied MD5 does not match the selected file.')
      evidenceData = { ...data, md5: hashes.md5, sha256: hashes.sha256, size_bytes: hashes.size }
    }
    const e = getDB().transaction(() => {
      const item = evidence.addEvidence(evidenceData)
      custody.addCustody({
        case_id: item.case_id,
        action: 'evidence_intake',
        actor: '',
        timestamp: '',
        description: JSON.stringify({ evidence_id: item.id, name: item.name, source_path: item.source_path, md5: item.md5, sha256: item.sha256, size_bytes: item.size_bytes }),
        hash_version: 2,
      })
      return item
    })()
    logActivity('evidence_add', `Evidence "${data.name}" added to case ${data.case_id}`, data.case_id, { evidence_id: e.id, source_path: e.source_path, md5: e.md5, sha256: e.sha256, size_bytes: e.size_bytes })
    return e
  }))
  ipcMain.handle('evidence:update', (_, id, data) => wrap(() => {
    const existing = evidence.getEvidence(id)
    if (!existing) throw new Error('Evidence record not found.')
    const updated = getDB().transaction(() => {
      evidence.updateEvidence(id, data)
      const current = evidence.getEvidence(id)
      const changes = Object.fromEntries(Object.keys(data ?? {}).filter(key => ['name', 'type', 'notes'].includes(key)).map(key => [key, { before: (existing as any)[key], after: (current as any)?.[key] }]))
      custody.addCustody({ case_id: existing.case_id, action: 'evidence_update', actor: '', timestamp: '', description: JSON.stringify({ evidence_id: id, changes }), hash_version: 3 })
      return { current, changes }
    })()
    const changes = updated.changes
    logActivity('evidence_update', `Evidence "${existing.name}" updated`, existing.case_id, { evidence_id: id, changes })
    return updated.current
  }))
  ipcMain.handle('evidence:delete', (_, id) => wrap(() => {
    const existing = evidence.getEvidence(id)
    if (existing) getDB().transaction(() => {
      custody.addCustody({
        case_id: existing.case_id,
        action: 'evidence_delete',
        actor: '',
        timestamp: '',
        description: JSON.stringify({ evidence_id: existing.id, name: existing.name, source_path: existing.source_path, md5: existing.md5, sha256: existing.sha256, size_bytes: existing.size_bytes }),
        hash_version: 2,
      })
      evidence.deleteEvidence(id)
    })()
    else evidence.deleteEvidence(id)
    if (existing) logActivity('evidence_delete', `Evidence "${existing.name}" deleted`, existing.case_id)
  }))

  // ── Custody log ───────────────────────────────────────────────────────────
  ipcMain.handle('custody:list',    (_, caseId) => wrap(() => custody.listCustody(caseId)))
  ipcMain.handle('custody:check-integrity', (_, caseId: string) => wrap(() => {
    const result = custody.checkCustodyIntegrity(caseId)
    if (!result.valid) {
      disableIntegrityWrites()
      markIntegrityFailure(`Custody integrity check failed: ${result.reason ?? 'chain mismatch'}`, caseId)
    }
    return result
  }))
  ipcMain.handle('custody:add',     (_, data)   => wrap(() => {
    if (['evidence_intake', 'evidence_delete', 'evidence_integrity_mismatch', 'evidence_intake_duplicate_detected', 'evidence_update'].includes(data?.action)) throw new Error('This custody action is reserved for internal evidence operations.')
    const row = custody.addCustody(data)
    logActivity('custody_add', `Custody event "${row.action}" recorded`, row.case_id)
    return row
  }))

  // ── Activity log ──────────────────────────────────────────────────────────
  ipcMain.handle('activity:list',   (_, limit) => wrap(() => activity.listActivity(limit)))
  ipcMain.handle('activity:search', (_, query) => wrap(() => activity.searchActivity(query)))
  ipcMain.handle('activity:check-integrity', () => wrap(() => {
    const result = activity.checkActivityIntegrity()
    if (!result.valid) {
      disableIntegrityWrites()
      markIntegrityFailure(`Activity integrity check failed: ${result.reason ?? 'chain mismatch'}`)
    }
    return result
  }))

  // ── Hash DB ───────────────────────────────────────────────────────────────
  ipcMain.handle('hashdb:list',       () => wrap(() => hashdb.listHashes()))
  ipcMain.handle('hashdb:lookup',     (_, hash) => wrap(() => hashdb.lookupHash(hash)))
  ipcMain.handle('hashdb:add',        (_, entry) => wrap(() => hashdb.addHash(entry)))
  ipcMain.handle('hashdb:import-csv', (_, filePath) => wrap(() => hashdb.importCSV(assertAuthorizedPath(filePath))))
  ipcMain.handle('hashdb:stats',      () => wrap(() => hashdb.getStats()))
  ipcMain.handle('hashdb:delete',     (_, hash) => wrap(() => hashdb.deleteHash(hash)))

  // ── Settings ──────────────────────────────────────────────────────────────
  ipcMain.handle('settings:get', () => wrap(async () => {
    const s = getSettings()
    let storedKey = s.virustotal_api_key ?? s.vt_api_key ?? ''
    if (storedKey && !storedKey.startsWith('enc:v1:') && await safeStorage.isAsyncEncryptionAvailable()) {
      const sealed = await safeStorage.encryptStringAsync(storedKey)
      if (!isUnprotectedSecret(sealed)) {
        storedKey = `enc:v1:${sealed.toString('base64')}`
        setSettings({ virustotal_api_key: storedKey })
        activity.deleteSettings(['vt_api_key'])
      }
    }
    const keyConfigured = Boolean(storedKey)
    delete s.virustotal_api_key
    delete s.vt_api_key
    delete s.integrity_hmac_key
    // inject runtime info
    return { ...s, vt_api_key: '', vt_api_key_configured: String(keyConfigured), db_path: path.join(app.getPath('userData'), 'logscan.db'), app_version: app.getVersion() }
  }))
  ipcMain.handle('settings:set', (_, data: Record<string, string>) => wrap(async () => {
    const { vt_api_key, clear_vt_api_key, ...regularSettings } = data
    const allowedSettings = new Set(['theme', 'default_investigator', 'default_agency', 'hash_algorithm', 'max_string_length', 'entropy_threshold', 'auto_hash_db_lookup', 'show_hex_ascii', 'timeline_max_depth'])
    const invalidKeys = Object.keys(regularSettings).filter(key => !allowedSettings.has(key))
    if (invalidKeys.length) throw new Error(`Unsupported settings: ${invalidKeys.join(', ')}`)
    setSettings(regularSettings)
    if (clear_vt_api_key === 'true') {
      activity.deleteSettings(['virustotal_api_key', 'vt_api_key'])
    } else if (vt_api_key) {
      if (!await safeStorage.isAsyncEncryptionAvailable()) throw new Error('Secure storage is unavailable; the VirusTotal key was not saved.')
      const sealed = await safeStorage.encryptStringAsync(vt_api_key)
      if (isUnprotectedSecret(sealed)) throw new Error('The keyring is unavailable; the VirusTotal key was not saved.')
      setSettings({ virustotal_api_key: `enc:v1:${sealed.toString('base64')}` })
      activity.deleteSettings(['vt_api_key'])
    }
    logActivity('settings_update', 'Application settings updated', undefined, { keys: [...Object.keys(regularSettings), ...(vt_api_key || clear_vt_api_key === 'true' ? ['virus_total_key_configuration'] : [])] })
  }))

  // ── File Analyzer ─────────────────────────────────────────────────────────
  ipcMain.handle('file:analyze', (_, filePath: string) => wrap(async () => {
    filePath = assertAuthorizedPath(filePath)
    const result = await analyzeFile(filePath)
    logActivity('file_analyze', `File analyzed: ${path.basename(filePath)}`, undefined, { path: filePath, sha256: result.hashes.sha256 })
    return result
  }))
  ipcMain.handle('file:hash',    (_, filePath: string) => wrap(async () => {
    filePath = assertAuthorizedPath(filePath)
    const hashes = await calculateHashes(filePath)
    logActivity('file_hash', `File hashes calculated: ${path.basename(filePath)}`, undefined, { path: filePath, sha256: hashes.sha256, size_bytes: hashes.size })
    return hashes
  }))
  ipcMain.handle('file:hex',     (_, filePath: string, page: number) => wrap(() => {
    filePath = assertAuthorizedPath(filePath)
    logActivity('file_hex_view', `Hex page viewed: ${path.basename(filePath)}`, undefined, { path: filePath, page })
    return getHexPage(filePath, page)
  }))
  ipcMain.handle('file:strings', (_, filePath: string, minLen: number) => wrap(() => {
    filePath = assertAuthorizedPath(filePath)
    const minimumLength = minLen || 4
    logActivity('file_strings', `Strings extracted: ${path.basename(filePath)}`, undefined, { path: filePath, min_length: minimumLength })
    return extractStrings(filePath, minimumLength)
  }))

  // ── System Info ───────────────────────────────────────────────────────────
  ipcMain.handle('system:info', () => wrap(async () => {
    const result = await getSystemInfo()
    logActivity('system_info', 'Live system information collected')
    return result
  }))

  // ── Browser Artifacts ─────────────────────────────────────────────────────
  ipcMain.handle('browser:profiles', () => wrap(() => {
    return listBrowserProfiles()
  }))
  ipcMain.handle('browser:artifacts', (_, profilePath: string, browser: string) => wrap(async () => {
    const selected = listBrowserProfiles().find(profile => profile.profilePath === profilePath && profile.browser === browser)
    if (!selected) throw new Error('Select a browser profile from the list before analyzing it.')
    const win = BrowserWindow.getFocusedWindow()
    if (!win) throw new Error('A focused LogScan window is required to analyze this profile.')
    const confirmation = await dialog.showMessageBox(win, {
      type: 'warning', title: 'Analyze browser profile?',
      message: `LogScan will read browser artifacts from the ${browser} profile “${selected.name}”.`,
      detail: 'This may include history, downloads, bookmarks, searches, and cookies. Continue only when authorized.',
      buttons: ['Analyze', 'Cancel'], defaultId: 1, cancelId: 1, noLink: true,
    })
    if (confirmation.response !== 0) throw new Error('Browser profile analysis was canceled.')
    profilePath = fs.realpathSync(selected.profilePath)
    const result = getBrowserArtifacts(profilePath, browser)
    logActivity('browser_collect', `Browser artifacts extracted: ${browser}`)
    return result
  }))
  ipcMain.handle('image:preview', (_, filePath: string) => wrap(() => {
    const authorizedPath = assertAuthorizedPath(filePath)
    const ext = path.extname(authorizedPath).toLowerCase()
    const mime = ({ '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.png': 'image/png', '.gif': 'image/gif', '.webp': 'image/webp', '.bmp': 'image/bmp', '.tif': 'image/tiff', '.tiff': 'image/tiff' } as Record<string, string>)[ext]
    if (!mime) throw new Error('Preview is available only for supported image formats.')
    const maxBytes = 8 * 1024 * 1024
    const descriptor = fs.openSync(authorizedPath, 'r')
    let data: Buffer
    try {
      if (fs.fstatSync(descriptor).size > maxBytes) throw new Error('Image preview is limited to files of 8 MiB or less.')
      const bounded = Buffer.alloc(maxBytes + 1)
      const bytesRead = fs.readSync(descriptor, bounded, 0, bounded.length, 0)
      if (bytesRead > maxBytes) throw new Error('Image preview is limited to files of 8 MiB or less.')
      data = bounded.subarray(0, bytesRead)
    } finally { fs.closeSync(descriptor) }
    return `data:${mime};base64,${data.toString('base64')}`
  }))
  ipcMain.handle('browser:collect', () => wrap(async () => {
    const win = BrowserWindow.getFocusedWindow()
    if (!win) throw new Error('A focused LogScan window is required to collect browser artifacts.')
    const confirmation = await dialog.showMessageBox(win, {
      type: 'warning',
      title: 'Analyze browser profiles?',
      message: 'LogScan will read browser history, downloads, bookmarks, searches, and cookies from detected profiles.',
      detail: 'Continue only when you are authorized to examine this data.',
      buttons: ['Analyze', 'Cancel'],
      defaultId: 1,
      cancelId: 1,
      noLink: true,
    })
    if (confirmation.response !== 0) throw new Error('Browser artifact collection was canceled.')
    const profiles = listBrowserProfiles()
    const allHistory: unknown[] = []
    const allDownloads: unknown[] = []
    const allCookies: unknown[] = []
    const allBookmarks: unknown[] = []
    const errors: string[] = []
    const browsersFound = new Set<string>()
    const capitalize = (s: string) => s.charAt(0).toUpperCase() + s.slice(1)

    for (const p of profiles) {
      try {
        const arts = getBrowserArtifacts(p.profilePath, p.browser)
        errors.push(...arts.errors)
        const bname = capitalize(p.browser)
        browsersFound.add(bname)

        allHistory.push(...arts.history.map(h => ({ ...h, browser: bname, profile: p.name })))

        allDownloads.push(...arts.downloads.map(d => ({
          url: d.url,
          target_path: d.filename,
          start_time: d.start_time,
          end_time: d.end_time,
          received_bytes: d.size,
          total_bytes: d.size,
          state: d.state === 'Complete' ? 1 : d.state === 'Error' ? 2 : 0,
          browser: bname,
        })))

        allCookies.push(...arts.cookies.map(c => ({
          host: c.host,
          name: c.name,
          value: '',
          path: c.path,
          expires: c.expires,
          secure: c.is_secure,
          httponly: c.is_httponly,
          browser: bname,
        })))

        allBookmarks.push(...arts.bookmarks.map(b => ({
          name: b.title,
          url: b.url,
          folder: '',
          added: b.added,
          browser: bname,
        })))

      } catch (error) { errors.push(`${p.browser} / ${p.name}: ${error instanceof Error ? error.message : String(error)}`) }
    }

    logActivity('browser_collect', `Browser artifacts collected from ${browsersFound.size} browser(s)`)
    return {
      history: allHistory,
      downloads: allDownloads,
      cookies: allCookies,
      bookmarks: allBookmarks,
      browsers_found: [...browsersFound],
      errors,
    }
  }))

  // ── Log Analyzer ──────────────────────────────────────────────────────────
  ipcMain.handle('log:analyze', (_, filePath: string) => wrap(async () => {
    filePath = assertAuthorizedPath(filePath)
    const result = await analyzeLog(filePath)
    logActivity('log_analyze', `Log file analyzed: ${path.basename(filePath)}`, undefined, { path: filePath, parsed_records: result.entries?.length ?? 0 })
    return result
  }))

  // ── Filesystem Timeline ───────────────────────────────────────────────────
  ipcMain.handle('timeline:build', (_, dirPath: string) => wrap(async () => {
    dirPath = assertAuthorizedPath(dirPath)
    const result = await buildTimeline(dirPath)
    logActivity('timeline_build', `Timeline built for: ${dirPath}`)
    return result
  }))
  ipcMain.handle('timeline:export-csv', (_, dirPath: string) => wrap(() => {
    dirPath = assertAuthorizedPath(dirPath)
    const result = buildTimeline(dirPath)
    const csv = timelineToCSV(result)
    logActivity('timeline_export_csv', `Timeline exported: ${dirPath}`, undefined, { path: dirPath, event_count: result.total })
    return csv
  }))

  // ── Image Forensics ───────────────────────────────────────────────────────
  ipcMain.handle('image:analyze', (_, filePath: string) => wrap(async () => {
    filePath = assertAuthorizedPath(filePath)
    const result = await analyzeImage(filePath)
    logActivity('image_analyze', `Image forensics: ${path.basename(filePath)}`, undefined, { path: filePath, sha256: result.hashes.sha256 })
    return result
  }))

  // ── IOC Hunter ────────────────────────────────────────────────────────────
  ipcMain.handle('ioc:hunt', (_, filePath: string) => wrap(async () => {
    filePath = assertAuthorizedPath(filePath)
    const result = await huntIOCs(filePath)
    logActivity('ioc_hunt', `IOC hunt: ${path.basename(filePath)}`, undefined, { path: filePath, sha256: (await calculateHashes(filePath)).sha256 })
    return result
  }))

  // ── SQLite Browser ────────────────────────────────────────────────────────
  ipcMain.handle('sqlite:browse', (_, filePath: string) => wrap(() => {
    filePath = assertAuthorizedPath(filePath)
    const result = browseDB(filePath)
    logActivity('sqlite_browse', `SQLite database browsed: ${path.basename(filePath)}`, undefined, { path: filePath, table_count: result.tables.length })
    return result
  }))
  ipcMain.handle('sqlite:query',  (_, filePath: string, sql: string) => wrap(() => {
    filePath = assertAuthorizedPath(filePath)
    const result = queryDB(filePath, sql)
    logActivity('sqlite_query', `SQLite query executed: ${path.basename(filePath)}`, undefined, { path: filePath, sql, row_count: result.row_count, truncated: result.truncated })
    return result
  }))

  // ── Email Analyzer ────────────────────────────────────────────────────────
  ipcMain.handle('email:parse', (_, filePath: string) => wrap(async () => {
    filePath = assertAuthorizedPath(filePath)
    const result = await parseEmail(filePath)
    logActivity('email_parse', `Email parsed: ${path.basename(filePath)}`, undefined, { path: filePath })
    return result
  }))

  // ── Archive Analyzer ──────────────────────────────────────────────────────
  ipcMain.handle('archive:analyze', (_, filePath: string) => wrap(async () => {
    filePath = assertAuthorizedPath(filePath)
    const result = await analyzeArchive(filePath)
    logActivity('archive_analyze', `Archive analyzed: ${path.basename(filePath)}`, undefined, { path: filePath, entry_count: result.entries?.length ?? 0 })
    return result
  }))

  // ── PCAP Analyzer ─────────────────────────────────────────────────────────
  ipcMain.handle('pcap:parse', (event, filePath: string, taskId: string) => wrap(async () => {
    filePath = assertAuthorizedPath(filePath)
    const result = await parsePCAPInUtility(filePath, taskId, event.sender)
    logActivity('pcap_parse', `PCAP analyzed: ${path.basename(filePath)}`)
    return result
  }))
  ipcMain.handle('pcap:cancel', (event, taskId: string) => wrap(() => {
    const job = pcapJobs.get(taskId)
    if (!job || job.ownerId !== event.sender.id) return false
    pcapJobs.delete(taskId)
    job.child.kill()
    return true
  }))

  // ── Registry Analyzer ─────────────────────────────────────────────────────
  ipcMain.handle('registry:parse', (_, filePath: string) => wrap(async () => {
    filePath = assertAuthorizedPath(filePath)
    const result = parseRegistry(filePath)
    logActivity('registry_parse', `Registry hive parsed: ${path.basename(filePath)}`)
    return result
  }))

  // ── Disk Image ────────────────────────────────────────────────────────────
  ipcMain.handle('disk:analyze', (_, filePath: string) => wrap(async () => {
    filePath = assertAuthorizedPath(filePath)
    const result = analyzeDiskImage(filePath)
    logActivity('disk_analyze', `Disk image analyzed: ${path.basename(filePath)}`)
    return result
  }))

  // ── Report Generator ──────────────────────────────────────────────────────
  ipcMain.handle('report:generate', (_, opts) => wrap(async () => {
    if (!integrityWritesAvailable() && opts?.include_evidence !== false) {
      throw new Error('Report export with case evidence is blocked because the integrity audit is unavailable. Configure the system keyring and restore a verified database first.')
    }
    const report = await generateReport(opts)
    logActivity('report_generate', `Report generated for case ${opts?.case_id}`)
    return report
  }))
  ipcMain.handle('report:print-pdf', (_, htmlContent: string) => wrap(async () => {
    if (!integrityWritesAvailable()) throw new Error('PDF export is blocked because the integrity audit is unavailable. Configure the system keyring and restore a verified database first.')
    const win = new BrowserWindow({ show: false, webPreferences: { sandbox: true, contextIsolation: true, nodeIntegration: false, javascript: false } })
    const dir = fs.mkdtempSync(path.join(app.getPath('temp'), 'as_pdf_'))
    try {
      const source = path.join(dir, 'report.html')
      const csp = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">`
      fs.writeFileSync(source, htmlContent.replace('<head>', `<head>${csp}`), { mode: 0o600 })
      await win.loadFile(source)
      const pdfBuffer = await win.webContents.printToPDF({ printBackground: true, pageSize: 'A4' })
      const parent = BrowserWindow.getFocusedWindow()
      const saveOptions = { defaultPath: 'LogScan_Report.pdf', filters: [{ name: 'PDF', extensions: ['pdf'] }] }
      const save = parent ? await dialog.showSaveDialog(parent, saveOptions) : await dialog.showSaveDialog(saveOptions)
      if (save.canceled || !save.filePath) return null
      fs.writeFileSync(save.filePath, pdfBuffer)
      logActivity('report_export_pdf', 'PDF report exported', undefined, { path: save.filePath, sha256: (await calculateHashes(save.filePath)).sha256 })
      return save.filePath
    } finally {
      win.destroy()
      fs.rmSync(dir, { recursive: true, force: true })
    }
  }))

  // ── Window controls ───────────────────────────────────────────────────────
  ipcMain.handle('window:is-maximized', () => {
    const win = BrowserWindow.getFocusedWindow() ?? BrowserWindow.getAllWindows()[0]
    return win?.isMaximized() ?? false
  })
  ipcMain.handle('window:platform', () => process.platform)

  // ── Utilities ─────────────────────────────────────────────────────────────
  ipcMain.handle('util:file-exists', (_, filePath: string) => {
    try { return fs.existsSync(assertAuthorizedPath(filePath)) } catch { return false }
  })

  ipcMain.handle('util:read-file-text', (_, filePath: string, limit: number) => {
    filePath = assertAuthorizedPath(filePath)
    const size = Math.min(limit || 65536, 1024 * 1024)
    const buf = Buffer.allocUnsafe(size)
    const fd = fs.openSync(filePath, 'r')
    try {
      const bytesRead = fs.readSync(fd, buf, 0, size, 0)
      return buf.slice(0, bytesRead).toString('utf8')
    } finally {
      fs.closeSync(fd)
    }
  })

  ipcMain.handle('util:open-external', (_, url: string) => wrap(() => openExternalSafely(url)))

  ipcMain.handle('util:open-file', async (_, extensions?: string[]) => {
    const win = BrowserWindow.getFocusedWindow()
    if (!win) return null
    const filters = extensions && extensions.length > 0 && !extensions.includes('*')
      ? [{ name: 'Files', extensions: extensions.filter(e => e !== '*') }, { name: 'All Files', extensions: ['*'] }]
      : [{ name: 'All Files', extensions: ['*'] }]
    const result = await dialog.showOpenDialog(win, { properties: ['openFile'], filters })
    if (result.canceled || !result.filePaths[0]) return null
    grantPath(result.filePaths[0])
    return result.filePaths[0]
  })

  ipcMain.handle('util:open-directory', async () => {
    const win = BrowserWindow.getFocusedWindow()
    if (!win) return null
    const result = await dialog.showOpenDialog(win, { properties: ['openDirectory'] })
    if (result.canceled || !result.filePaths[0]) return null
    grantPath(result.filePaths[0])
    return result.filePaths[0]
  })

  ipcMain.handle('util:save-file', async (_, content: string, defaultName: string) => {
    const win = BrowserWindow.getFocusedWindow()
    if (!win) return null
    const ext = path.extname(defaultName).slice(1) || 'txt'
    const result = await dialog.showSaveDialog(win, {
      defaultPath: defaultName,
      filters: [{ name: 'Files', extensions: [ext] }, { name: 'All Files', extensions: ['*'] }],
    })
    if (result.canceled || !result.filePath) return null
    fs.writeFileSync(result.filePath, content, 'utf8')
    return result.filePath
  })
}
