import { app, shell, BrowserWindow, ipcMain, dialog } from 'electron'
import { join } from 'path'
import { electronApp, optimizer, is } from '@electron-toolkit/utils'
import { getDB, initDB } from './db/index'
import { canOfferBoundaryMigration, disableIntegrityWrites, initializeChainHeadAnchors, initializeIntegrityKey } from './db/integrity'
import { checkActivityIntegrity } from './db/activity'
import { checkCustodyIntegrity } from './db/custody'
import { assessBoundaryMigration, performBoundaryMigration } from './db/migration'
import { registerIPCHandlers } from './ipc'
import { setIntegrityRuntimeStatus } from './integrityStatus'
import { migrateLegacyUserData } from './userDataMigration'
import { claimSingleInstance } from './singleInstance'

let mainWindow: BrowserWindow | null = null

// The OS keyring files the encryption key under the app name, so the internal name stays the
// original one: renaming it would make the existing integrity key unreadable. The data folder is
// LogScan's own. This runs before 'ready' so Chromium loads the copied "Local State" (Windows).
const userDataPath = app.getPath('userData')
const keyringName = app.getName() === 'LogScan' ? 'ArtifactScope' : 'artifactscope'
app.setName(keyringName)
app.setPath('userData', userDataPath)
// The lock is taken before the migration so that only one process ever copies or writes the profile.
const isPrimaryInstance = claimSingleInstance(app, () => mainWindow)
let profileMigrationError: unknown = null
if (!isPrimaryInstance) app.exit(0)
else {
  try {
    migrateLegacyUserData(userDataPath, app.getPath('appData'))
  } catch (error) {
    profileMigrationError = error
  }
}

function createWindow(): BrowserWindow {
  mainWindow = new BrowserWindow({
    width: 1440,
    height: 920,
    minWidth: 1100,
    minHeight: 700,
    show: false,
    autoHideMenuBar: true,
    backgroundColor: '#080b14',
    titleBarStyle: process.platform === 'darwin' ? 'hiddenInset' : 'hidden',
    trafficLightPosition: process.platform === 'darwin' ? { x: 16, y: 16 } : undefined,
    frame: process.platform === 'darwin',
    webPreferences: {
      preload: join(__dirname, '../preload/index.js'),
      sandbox: true,
      contextIsolation: true,
      nodeIntegration: false,
    },
  })

  mainWindow.on('ready-to-show', () => {
    mainWindow!.show()
  })

  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    try {
      const parsed = new URL(url)
      if (['http:', 'https:', 'mailto:'].includes(parsed.protocol)) void shell.openExternal(parsed.toString())
    } catch { /* Reject malformed or unsupported URLs. */ }
    return { action: 'deny' }
  })

  // The renderer is a single-page app; navigation away from its loaded document
  // is never needed and could expose privileged IPC to an unexpected origin.
  mainWindow.webContents.on('will-navigate', event => event.preventDefault())

  if (is.dev && process.env['ELECTRON_RENDERER_URL']) {
    mainWindow.loadURL(process.env['ELECTRON_RENDERER_URL'])
  } else {
    mainWindow.loadFile(join(__dirname, '../renderer/index.html'))
  }

  return mainWindow
}

app.whenReady().then(async () => {
  if (!isPrimaryInstance) return
  if (profileMigrationError) throw profileMigrationError
  electronApp.setAppUserModelId('io.logscan.app')

  app.on('browser-window-created', (_, window) => {
    optimizer.watchWindowShortcuts(window)
  })

  ipcMain.on('window:minimize', () => mainWindow?.minimize())
  ipcMain.on('window:maximize', () => {
    if (mainWindow?.isMaximized()) mainWindow.unmaximize()
    else mainWindow?.maximize()
  })
  ipcMain.on('window:close', () => mainWindow?.close())

  initDB()
  const databasePath = join(app.getPath('userData'), 'logscan.db')
  setIntegrityRuntimeStatus({ mode: 'protected', reason: null, caseId: null, databasePath })
  let invalidCustodyCase: string | null = null
  try {
    await initializeIntegrityKey()
    const activityIntegrity = checkActivityIntegrity()
    const custodyCaseIds = getDB().prepare(`
      SELECT id FROM cases
      UNION SELECT substr(key, length('integrity_head:custody:') + 1) FROM settings WHERE key LIKE 'integrity_head:custody:%'
    `).all() as { id: string }[]
    const invalidCustody = custodyCaseIds.find(row => !checkCustodyIntegrity(row.id).valid)
    invalidCustodyCase = invalidCustody?.id ?? null
    if (!activityIntegrity.valid || invalidCustody) throw new Error('No se pueden inicializar las anclas de cabeza: una cadena existente no verifica.')
    initializeChainHeadAnchors()
  } catch (err) {
    disableIntegrityWrites()
    const detail = err instanceof Error ? err.message : String(err)
    setIntegrityRuntimeStatus({ mode: 'limited', reason: detail, caseId: invalidCustodyCase, databasePath })
    let handled = false
    if (canOfferBoundaryMigration()) {
      handled = true
      try {
        const assessment = assessBoundaryMigration()
        if (assessment.safe) {
          const legacyNote = assessment.legacyPreHmacCases.length
            ? `\n\nHay ${assessment.legacyPreHmacCases.length} caso(s) con custodia anterior a la protección HMAC. Se aceptan, pero esos registros no quedan autenticados.`
            : ''
          const choice = await dialog.showMessageBox({
            type: 'warning',
            title: 'Actualizar ancla de integridad',
            message: 'Esta base verificada todavía no tiene el marcador de corte de integridad.',
            detail: `LogScan comprobó las cadenas existentes. Si confirmas, guardará un marcador autenticado para esta instalación. Conserva una copia de los informes anteriores fuera de este equipo.${legacyNote}`,
            buttons: ['Verificar y actualizar', 'Abrir en modo limitado'],
            defaultId: 1,
            cancelId: 1,
            noLink: true,
          })
          if (choice.response === 0) {
            try {
              performBoundaryMigration()
              initializeChainHeadAnchors()
              setIntegrityRuntimeStatus({ mode: 'protected', reason: null, caseId: null, databasePath })
            } catch (migrationError) {
              disableIntegrityWrites()
              const migrationDetail = migrationError instanceof Error ? migrationError.message : String(migrationError)
              setIntegrityRuntimeStatus({ mode: 'limited', reason: migrationDetail, caseId: invalidCustodyCase, databasePath })
              await dialog.showMessageBox({ type: 'error', title: 'No se pudo actualizar la protección', message: 'LogScan seguirá en modo limitado.', detail: migrationDetail, buttons: ['Continuar'] })
            }
          }
        } else {
          setIntegrityRuntimeStatus({ mode: 'limited', reason: assessment.reasons.join('; '), caseId: invalidCustodyCase, databasePath })
          await dialog.showMessageBox({
            type: 'error',
            title: 'No se puede migrar el ancla de integridad',
            message: 'Una o más cadenas no se pudieron validar con la clave protegida existente.',
            detail: `${assessment.reasons.join('\n')}\n\nNo se creó un marcador nuevo. LogScan seguirá en modo limitado para evitar legitimar registros alterados. Antes de restaurar una copia, conserva el archivo actual: ${join(app.getPath('userData'), 'logscan.db')}`,
            buttons: ['Continuar'],
          })
        }
      } catch (verificationError) {
        const verificationDetail = verificationError instanceof Error ? verificationError.message : String(verificationError)
        setIntegrityRuntimeStatus({ mode: 'limited', reason: verificationDetail, caseId: invalidCustodyCase, databasePath })
        await dialog.showMessageBox({ type: 'error', title: 'No se pudo verificar la base', message: 'No se creó un marcador nuevo. LogScan seguirá en modo limitado.', detail: verificationDetail, buttons: ['Continuar'] })
      }
    }
    if (!handled) {
      await dialog.showMessageBox({
        type: 'warning',
        title: 'Protección de integridad no disponible',
        message: 'LogScan iniciará en modo limitado.',
        detail: `${detail}\n\nLa protección no se volverá a inicializar automáticamente. Configura el llavero del sistema o restaura una copia íntegra para habilitar las operaciones protegidas.`,
        buttons: ['Continuar'],
      })
    }
  }
  registerIPCHandlers()
  createWindow()

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow()
  })
}).catch(async (err) => {
  const detail = err instanceof Error ? err.message : String(err)
  await dialog.showMessageBox({ type: 'error', title: 'No se pudo iniciar LogScan', message: detail })
  app.quit()
})

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit()
})

export { mainWindow }
