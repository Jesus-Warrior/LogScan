// Minimal Electron stand-in so the main-process modules run under plain Node.
// `state` is mutated by tests/helpers.ts before the application modules are imported.
export const state = {
  userData: '',
  keyring: true,
  backend: 'gnome_libsecret' as string,
  version: '1.0.0',
  handlers: new Map<string, (event: unknown, ...args: unknown[]) => unknown>(),
  listeners: new Map<string, (event: unknown, ...args: unknown[]) => unknown>(),
  windows: [] as { webContents: unknown }[],
  focused: null as { webContents: unknown } | null,
  openDialogResult: { canceled: false, filePaths: [] as string[] },
  messageBoxResponse: 0,
  opened: [] as string[],
  utilityChildren: [] as UtilityProcessMock[],
}

export class UtilityProcessMock extends EventEmitter {
  messages: unknown[] = []
  postMessage(message: unknown) { this.messages.push(message) }
  kill() { return true }
}

export const app = {
  getPath: () => state.userData,
  getVersion: () => state.version,
}

export const safeStorage = {
  isEncryptionAvailable: () => state.keyring,
  getSelectedStorageBackend: () => state.backend,
  encryptString: (value: string) => Buffer.from(`ENC:${value}`),
  decryptString: (buffer: Buffer) => buffer.toString().replace(/^ENC:/, ''),
}

export const ipcMain = {
  handle: (channel: string, fn: (event: unknown, ...args: unknown[]) => unknown) => { state.handlers.set(channel, fn) },
  on: (channel: string, fn: (event: unknown, ...args: unknown[]) => unknown) => { state.listeners.set(channel, fn) },
}

export const dialog = {
  showOpenDialog: async () => state.openDialogResult,
  showSaveDialog: async () => ({ canceled: true, filePath: undefined }),
  showMessageBox: async () => ({ response: state.messageBoxResponse }),
}

export class BrowserWindow {
  webContents = {}
  static getAllWindows() { return state.windows }
  static getFocusedWindow() { return state.focused }
}

export const shell = { openExternal: async (url: string) => { state.opened.push(url) } }
export const utilityProcess = {
  fork: () => { const child = new UtilityProcessMock(); state.utilityChildren.push(child); return child as any },
}
import { EventEmitter } from 'events'
