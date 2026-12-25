import React, { useEffect, useState } from 'react'
import TitleBar from './TitleBar'
import Sidebar from './Sidebar'
import StatusBar from './StatusBar'
import AppRouter from '../../router'
import { AnimatePresence, motion } from 'framer-motion'
import { useLocation, useNavigate } from 'react-router-dom'
import { useUIStore } from '../../stores/uiStore'
import { attachShortcuts } from '../../lib/shortcuts'
import { CommandPalette } from '../CommandPalette'
import { ShortcutsHelp } from '../ShortcutsHelp'
import { WelcomeModal } from '../WelcomeModal'
import { GlobalFileDrop } from '../GlobalFileDrop'
import { applyAccent, getAccent, getDensity, pushRecentPage } from '../../lib/storage'
import { useToast } from '../ui/Toast'

interface IntegrityStatus {
  mode: 'protected' | 'limited'
  reason: string | null
  caseId: string | null
  databasePath: string
}

export default function Shell(): React.JSX.Element {
  const { error, success } = useToast()
  const [integrityStatus, setIntegrityStatus] = useState<IntegrityStatus | null>(null)
  const location = useLocation()
  const navigate = useNavigate()
  const { togglePalette, setPaletteOpen, toggleHelp, paletteOpen, helpOpen } = useUIStore()

  // Apply persisted accent + density on mount
  useEffect(() => {
    applyAccent(getAccent())
    document.documentElement.dataset.density = getDensity()
    let active = true
    window.bridge.integrity.status().then(result => {
      if (active && result.data) setIntegrityStatus(result.data as IntegrityStatus)
    }).catch(() => {
      if (active) setIntegrityStatus({ mode: 'limited', reason: 'No se pudo consultar el estado de integridad.', caseId: null, databasePath: 'No disponible' })
    })
    const stopAuditListener = window.bridge.onAuditLogError(() => {
      window.bridge.integrity.status().then(result => {
        if (active && result.data) setIntegrityStatus(result.data as IntegrityStatus)
      }).catch(() => {
        if (active) setIntegrityStatus({ mode: 'limited', reason: 'Falló la escritura de auditoría y no se pudo consultar el estado de integridad.', caseId: null, databasePath: integrityStatus?.databasePath || 'No disponible' })
      })
    })
    const stopIntegrityListener = window.bridge.onIntegrityStatusChanged(status => {
      if (active && status && typeof status === 'object') setIntegrityStatus(status as IntegrityStatus)
    })
    return () => { active = false; stopAuditListener(); stopIntegrityListener() }
  }, [])

  async function copyDatabasePath() {
    if (!integrityStatus?.databasePath) return
    try {
      await navigator.clipboard.writeText(integrityStatus.databasePath)
      success('Ruta copiada', 'La ubicación de la base quedó en el portapapeles.')
    } catch {
      error('No se pudo copiar la ruta', integrityStatus.databasePath)
    }
  }

  // Track visited pages for "recent pages"
  useEffect(() => {
    pushRecentPage(location.pathname)
  }, [location.pathname])

  // Wire global shortcuts
  useEffect(() => {
    return attachShortcuts([
      { id: 'palette', keys: 'mod+k', label: 'Command palette',  category: 'general', global: true, run: () => togglePalette() },
      { id: 'help',    keys: '?',     label: 'Show shortcuts',    category: 'general', run: () => toggleHelp() },
      { id: 'esc',     keys: 'escape',label: 'Close overlay',     category: 'general', global: true,
        run: () => { if (paletteOpen) setPaletteOpen(false); else if (helpOpen) useUIStore.getState().setHelpOpen(false) } },
      { id: 'g-d', keys: 'g d', label: 'Dashboard',  category: 'navigate', run: () => navigate('/dashboard') },
      { id: 'g-c', keys: 'g c', label: 'Cases',       category: 'navigate', run: () => navigate('/cases') },
      { id: 'g-a', keys: 'g a', label: 'Activity',    category: 'navigate', run: () => navigate('/activity') },
      { id: 'g-f', keys: 'g f', label: 'File',        category: 'navigate', run: () => navigate('/file-analyzer') },
      { id: 'g-h', keys: 'g h', label: 'Hash DB',     category: 'navigate', run: () => navigate('/hash-db') },
      { id: 'g-t', keys: 'g t', label: 'Timeline',    category: 'navigate', run: () => navigate('/timeline') },
      { id: 'g-s', keys: 'g s', label: 'Settings',    category: 'navigate', run: () => navigate('/settings') },
      { id: 'g-w', keys: 'g w', label: 'Watchlist',   category: 'navigate', run: () => navigate('/watchlist') },
      { id: 'g-x', keys: 'g x', label: 'Compare',     category: 'navigate', run: () => navigate('/compare') },
      {
        id: 'focus-search', keys: '/', label: 'Focus search', category: 'general',
        run: () => {
          // Find any visible text input that looks like a search and focus it.
          const candidates = Array.from(document.querySelectorAll<HTMLInputElement>('input[type="search"], input[placeholder*="earch" i], input[placeholder*="ilter" i]'))
          const visible = candidates.find(el => el.offsetParent !== null)
          if (visible) { visible.focus(); visible.select() }
        },
      },
    ])
  }, [navigate, togglePalette, toggleHelp, paletteOpen, helpOpen, setPaletteOpen])

  return (
    <div className="flex flex-col h-screen bg-surface-0">
      <TitleBar />
      {integrityStatus?.mode === 'limited' && (
        <section role="alert" aria-live="assertive" className="shrink-0 border-b border-danger/50 bg-danger/10 px-4 py-3 text-danger">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0 space-y-1">
              <p className="text-sm font-semibold">Protección de integridad no disponible. Desconfía de esta base de datos.</p>
              <p className="text-xs text-white">Causa: {integrityStatus.reason || 'No se pudo verificar la cadena.'}{integrityStatus.caseId ? ` · Caso afectado: ${integrityStatus.caseId}` : ''}</p>
              <p className="text-xs text-muted">Las consultas y análisis siguen disponibles, pero no se registran de forma fiable en auditoría. La creación y modificación de casos/evidencia está bloqueada; los informes con evidencia de casos y su exportación a PDF también. Configura el llavero del sistema (Secret Service, GNOME Keyring o KWallet en Linux) y restaura una base verificada antes de reanudar escrituras protegidas.</p>
              <p className="break-all font-mono text-[11px] text-muted">Base: {integrityStatus.databasePath || 'No disponible'}</p>
            </div>
            <button type="button" onClick={copyDatabasePath} className="shrink-0 rounded border border-danger/40 px-3 py-1.5 text-xs text-white hover:bg-danger/15">
              Copiar ruta de base
            </button>
          </div>
        </section>
      )}
      <div className="flex flex-1 overflow-hidden">
        <Sidebar />
        <main className="flex-1 overflow-hidden relative">
          <AnimatePresence mode="wait" initial={false}>
            <motion.div
              key={location.pathname}
              initial={{ opacity: 0, y: 4 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.12 }}
              className="absolute inset-0 overflow-auto"
            >
              <AppRouter location={location} />
            </motion.div>
          </AnimatePresence>
        </main>
      </div>
      <StatusBar />
      <CommandPalette />
      <ShortcutsHelp />
      <WelcomeModal />
      <GlobalFileDrop />
    </div>
  )
}
