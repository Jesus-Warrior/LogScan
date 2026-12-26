// Test-only entry point: isolated profile, stubbed keyring and dialogs, then the built app.
const { app, dialog, safeStorage } = require('electron')
const path = require('path')

app.setPath('userData', process.env.SMOKE_USER_DATA)
safeStorage.isEncryptionAvailable = () => true
safeStorage.getSelectedStorageBackend = () => 'gnome_libsecret'
safeStorage.encryptString = (value) => Buffer.from(value)
safeStorage.decryptString = (value) => value.toString()
const smokeFiles = [process.env.SMOKE_PCAP_PATH, process.env.SMOKE_EMAIL_PATH]
let nextSmokeFile = 0
dialog.showOpenDialog = async () => ({ canceled: false, filePaths: [smokeFiles[nextSmokeFile++]] })
dialog.showMessageBox = async () => ({ response: 0 })

require(process.env.SMOKE_ENTRY || path.join(__dirname, '../../out/main/index.js'))
