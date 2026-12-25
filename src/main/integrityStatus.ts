import { BrowserWindow } from 'electron'

export interface IntegrityRuntimeStatus {
  mode: 'protected' | 'limited'
  reason: string | null
  caseId: string | null
  databasePath: string
}

let status: IntegrityRuntimeStatus = {
  mode: 'protected',
  reason: null,
  caseId: null,
  databasePath: '',
}

export function setIntegrityRuntimeStatus(next: IntegrityRuntimeStatus): void {
  status = { ...next }
  for (const window of BrowserWindow.getAllWindows()) {
    if (!window.isDestroyed()) window.webContents.send('integrity:status-changed', status)
  }
}

export function getIntegrityRuntimeStatus(): IntegrityRuntimeStatus {
  return { ...status }
}
