// Test-only entry point: the built app with the REAL keyring. Only dialogs are stubbed.
const { app, dialog, safeStorage } = require('electron')
const path = require('path')

app.setName('logscan')
app.setPath('userData', path.join(app.getPath('appData'), 'logscan'))
dialog.showMessageBox = async () => ({ response: 0 })

// LEGACY_SEAL reproduces what versions before the async API wrote: keys sealed with the synchronous methods.
if (process.env.LEGACY_SEAL) {
  safeStorage.isAsyncEncryptionAvailable = async () => safeStorage.isEncryptionAvailable()
  safeStorage.encryptStringAsync = async (value) => safeStorage.encryptString(value)
  safeStorage.decryptStringAsync = async (data) => ({ result: safeStorage.decryptString(data), shouldReEncrypt: false })
}

require(path.join(__dirname, '../../out/main/index.js'))
