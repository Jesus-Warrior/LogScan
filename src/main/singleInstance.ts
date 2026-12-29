import type { App, BrowserWindow } from 'electron'

/**
 * Two copies writing the same database would fork the signed chains. Returns false when another
 * instance already owns this profile; the caller must quit without touching any data.
 */
export function claimSingleInstance(app: Pick<App, 'requestSingleInstanceLock' | 'on'>, getWindow: () => BrowserWindow | null): boolean {
  if (!app.requestSingleInstanceLock()) return false
  app.on('second-instance', () => {
    const window = getWindow()
    if (!window) return
    if (window.isMinimized()) window.restore()
    window.focus()
  })
  return true
}
