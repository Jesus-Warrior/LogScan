// Test-only entry point: isolated profile, stubbed keyring and dialogs, then the built app.
const { app, dialog, safeStorage } = require('electron')
const path = require('path')

app.setPath('userData', process.env.SMOKE_USER_DATA)
safeStorage.isEncryptionAvailable = () => true
safeStorage.getSelectedStorageBackend = () => 'gnome_libsecret'
safeStorage.encryptString = (value) => Buffer.from(value)
safeStorage.decryptString = (value) => value.toString()
dialog.showOpenDialog = async () => ({ canceled: false, filePaths: [global.smokePick] })
dialog.showMessageBox = async () => ({ response: 0 })

require(process.env.SMOKE_ENTRY || path.join(__dirname, '../../out/main/index.js'))
