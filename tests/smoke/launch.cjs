// Test-only entry point: isolated profile, stubbed keyring and dialogs, then the built app.
const { app, dialog, safeStorage } = require('electron')
const path = require('path')

app.setPath('userData', process.env.SMOKE_USER_DATA)
safeStorage.isAsyncEncryptionAvailable = async () => true
safeStorage.getSelectedStorageBackend = () => 'gnome_libsecret'
safeStorage.encryptStringAsync = async (value) => Buffer.from(value)
safeStorage.decryptStringAsync = async (value) => ({ result: value.toString(), shouldReEncrypt: false })
const smokeFiles = [process.env.SMOKE_PCAP_PATH, process.env.SMOKE_EMAIL_PATH]
let nextSmokeFile = 0
// The smoke test sets global.smokePick to choose later fixtures.
dialog.showOpenDialog = async () => ({ canceled: false, filePaths: [global.smokePick ?? smokeFiles[nextSmokeFile++]] })
dialog.showMessageBox = async () => ({ response: 0 })

require(process.env.SMOKE_ENTRY || path.join(__dirname, '../../out/main/index.js'))
