import { resolve } from 'path'
import { defineConfig, externalizeDepsPlugin } from 'electron-vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  main: {
    build: {
      rollupOptions: {
        input: {
          index: resolve('src/main/index.ts'),
          pcapWorker: resolve('src/main/forensics/pcapWorker.ts'),
        },
        output: { entryFileNames: '[name].js' },
      },
    },
    plugins: [externalizeDepsPlugin()],
    resolve: {
      alias: {
        '@main': resolve('src/main')
      }
    }
  },
  preload: {
    // Keep preload dependencies bundled. Sandboxed Electron preloads can only
    // require Electron and Node built-ins, so external package requires fail
    // before contextBridge exposes window.bridge.
  },
  renderer: {
    resolve: {
      alias: {
        '@renderer': resolve('src/renderer/src')
      }
    },
    plugins: [react()]
  }
})
