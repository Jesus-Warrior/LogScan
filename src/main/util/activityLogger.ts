import { addActivity } from '../db/activity'
import { BrowserWindow } from 'electron'
import { disableIntegrityWrites } from '../db/integrity'
import { getIntegrityRuntimeStatus, setIntegrityRuntimeStatus } from '../integrityStatus'

export function logActivity(eventType: string, description: string, caseId?: string, details: Record<string, unknown> = {}): void {
  try {
    addActivity(eventType, description, caseId, details)
  } catch (error) {
    console.error('[ArtifactScope] Audit event could not be written:', eventType, error)
    const cause = error instanceof Error ? error.message : String(error)
    const message = `No se pudo guardar un evento en el registro de auditoría: ${cause}`
    disableIntegrityWrites()
    const current = getIntegrityRuntimeStatus()
    setIntegrityRuntimeStatus({ ...current, mode: 'limited', reason: message, caseId: caseId ?? current.caseId })
    for (const window of BrowserWindow.getAllWindows()) {
      if (!window.isDestroyed()) window.webContents.send('audit-log:error', message)
    }
  }
}
