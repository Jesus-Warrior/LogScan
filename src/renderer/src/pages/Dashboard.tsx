import React, { useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Activity, Archive, ArrowUpRight, BookKey, Clock3, FileOutput, FileSearch,
  FolderKanban, Globe, HardDrive, Hash, Image, Mail, Monitor, Network,
  Search, Shield, SlidersHorizontal, Star, TableProperties, Eye, GitCompare,
  FileText, Settings, ScanSearch,
} from 'lucide-react'
import { api } from '../lib/api'
import { timeAgo } from '../lib/format'
import { recentFiles, type RecentFile } from '../lib/storage'
import { useCaseStore } from '../stores/caseStore'
import { ActivityHeatmap } from '../components/ActivityHeatmap'
import { Button } from '../components/ui/Button'
import { useUIStore } from '../stores/uiStore'

type ToolCategory = 'Analyze' | 'Artifacts' | 'Investigate' | 'Casework'
interface ToolItem {
  title: string
  description: string
  category: ToolCategory
  route: string
  icon: React.ComponentType<{ className?: string }>
  tag: string
}

const TOOLS: ToolItem[] = [
  { title: 'File Analyzer', description: 'Hashes, file signatures, entropy, strings and hex view.', category: 'Analyze', route: '/file-analyzer', icon: FileSearch, tag: 'Evidence' },
  { title: 'Image Forensics', description: 'Inspect metadata, GPS data and image indicators.', category: 'Analyze', route: '/image-forensics', icon: Image, tag: 'Evidence' },
  { title: 'Strings & IOC Hunter', description: 'Extract text and locate common indicators of compromise.', category: 'Analyze', route: '/strings', icon: ScanSearch, tag: 'IOC' },
  { title: 'Archive Analyzer', description: 'Review archive contents and flag suspicious paths.', category: 'Analyze', route: '/archive', icon: Archive, tag: 'Evidence' },
  { title: 'Compare Files', description: 'Compare hashes, metadata, entropy and file details.', category: 'Analyze', route: '/compare', icon: GitCompare, tag: 'Compare' },
  { title: 'Browser Artifacts', description: 'Review browser history, downloads, cookies and bookmarks.', category: 'Artifacts', route: '/browser', icon: Globe, tag: 'Artifacts' },
  { title: 'System Information', description: 'Capture a snapshot of the current system.', category: 'Artifacts', route: '/system', icon: Monitor, tag: 'Live data' },
  { title: 'Registry Analyzer', description: 'Inspect Windows registry hives and key values.', category: 'Artifacts', route: '/registry', icon: BookKey, tag: 'Windows' },
  { title: 'Email Analyzer', description: 'Review message headers, content and attachments.', category: 'Artifacts', route: '/email', icon: Mail, tag: 'Email' },
  { title: 'Log Analyzer', description: 'Search and group events from system log files.', category: 'Investigate', route: '/log-analyzer', icon: FileText, tag: 'Logs' },
  { title: 'Network / PCAP', description: 'Inspect packet captures, protocols and conversations.', category: 'Investigate', route: '/network', icon: Network, tag: 'Network' },
  { title: 'Timeline', description: 'Build a file activity timeline from a directory.', category: 'Investigate', route: '/timeline', icon: Clock3, tag: 'Timeline' },
  { title: 'SQLite Browser', description: 'Browse a database and run read-only queries.', category: 'Investigate', route: '/sqlite', icon: TableProperties, tag: 'Database' },
  { title: 'Disk Image', description: 'Inspect partition information from a disk image.', category: 'Investigate', route: '/disk-image', icon: HardDrive, tag: 'Disk' },
  { title: 'Cases', description: 'Organize investigations, evidence and notes.', category: 'Casework', route: '/cases', icon: FolderKanban, tag: 'Casework' },
  { title: 'Activity Log', description: 'Review recorded actions and check log integrity.', category: 'Casework', route: '/activity', icon: Activity, tag: 'Audit' },
  { title: 'Hash Database', description: 'Look up and manage known file hashes.', category: 'Casework', route: '/hash-db', icon: Hash, tag: 'Knowledge' },
  { title: 'Watchlist', description: 'Track hashes, domains, IP addresses and patterns.', category: 'Casework', route: '/watchlist', icon: Eye, tag: 'Monitoring' },
  { title: 'Reports', description: 'Prepare a case report for review and export.', category: 'Casework', route: '/reports', icon: FileOutput, tag: 'Reports' },
  { title: 'Settings', description: 'Configure investigator details and preferences.', category: 'Casework', route: '/settings', icon: Settings, tag: 'Preferences' },
]

const FILTERS = ['All tools', 'Analyze', 'Artifacts', 'Investigate', 'Casework'] as const

type CaseSummary = { id: string; name: string; case_number: string; status: string; priority: string; investigator: string; updated_at: string }
type ActivityItem = { id: number; event_type: string; description: string; timestamp: string }
type HashStats = { total: number; known_bad: number }

export default function Dashboard(): React.JSX.Element {
  const navigate = useNavigate()
  const { activeCase } = useCaseStore()
  const { togglePalette } = useUIStore()
  const [cases, setCases] = useState<CaseSummary[]>([])
  const [activity, setActivity] = useState<ActivityItem[]>([])
  const [hashStats, setHashStats] = useState<HashStats>({ total: 0, known_bad: 0 })
  const [recents, setRecents] = useState<RecentFile[]>([])
  const [loading, setLoading] = useState(true)
  const [filter, setFilter] = useState<(typeof FILTERS)[number]>('All tools')
  const [query, setQuery] = useState('')

  useEffect(() => {
    Promise.all([api.cases.list(), api.activity.list(500), api.hashdb.stats()]).then(([caseResult, activityResult, hashResult]) => {
      setCases((caseResult.data as CaseSummary[]) ?? [])
      setActivity((activityResult.data as ActivityItem[]) ?? [])
      setHashStats((hashResult.data as HashStats) ?? { total: 0, known_bad: 0 })
    }).finally(() => setLoading(false))
    const syncRecents = () => setRecents(recentFiles())
    syncRecents()
    window.addEventListener('artifactscope:recents-changed', syncRecents)
    return () => window.removeEventListener('artifactscope:recents-changed', syncRecents)
  }, [])

  const visibleTools = useMemo(() => TOOLS.filter(tool => {
    const categoryMatch = filter === 'All tools' || tool.category === filter
    const text = `${tool.title} ${tool.description} ${tool.category} ${tool.tag}`.toLowerCase()
    return categoryMatch && text.includes(query.trim().toLowerCase())
  }), [filter, query])

  const openCases = cases.filter(item => item.status === 'open').length
  const stats = [
    { label: 'Forensic tools', value: TOOLS.length, detail: 'Ready to use', icon: Shield, tint: 'lime' },
    { label: 'Open cases', value: loading ? '—' : openCases, detail: `${cases.length} total cases`, icon: FolderKanban, tint: 'lime' },
    { label: 'Hash records', value: loading ? '—' : hashStats.total.toLocaleString(), detail: `${hashStats.known_bad.toLocaleString()} known bad`, icon: Hash, tint: 'amber' },
    { label: 'Activity events', value: loading ? '—' : activity.length.toLocaleString(), detail: 'Most recent records', icon: Activity, tint: 'red' },
  ]

  return (
    <div className="min-h-full bg-surface-0 px-5 pb-10 pt-7 sm:px-8 lg:px-10">
      <div className="mx-auto max-w-7xl space-y-8">
        <header className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-[0.2em] text-muted">
            <span className="h-2 w-2 rounded-full bg-primary-500 shadow-[0_0_12px_rgba(198,255,0,.65)]" />
            Forensic workspace
          </div>
          <div className="flex items-center gap-2">
            {activeCase && <button onClick={() => navigate(`/cases/${activeCase.id}`)} className="hidden max-w-52 truncate rounded-lg border border-surface-4 bg-surface-1 px-3 py-2 text-xs text-muted hover:border-primary-500/50 hover:text-white sm:block">Active · {activeCase.case_number}</button>}
            <Button variant="primary" size="sm" icon={<FolderKanban className="h-4 w-4" />} onClick={() => navigate('/cases')}>New case</Button>
          </div>
        </header>

        <section className="relative overflow-hidden rounded-3xl border border-surface-4 bg-surface-1/70 px-5 py-9 text-center sm:px-10 sm:py-12">
          <div className="pointer-events-none absolute left-1/2 top-0 h-56 w-[34rem] -translate-x-1/2 rounded-full bg-primary-500/[0.07] blur-3xl" />
          <div className="relative mx-auto max-w-3xl">
            <div className="mx-auto mb-5 inline-flex items-center gap-2 rounded-full border border-primary-500/35 bg-primary-500/[0.08] px-3 py-1.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-primary-300">
              <Shield className="h-3.5 w-3.5" /> Digital forensics · Local analysis
            </div>
            <h1 className="text-4xl font-bold tracking-tight text-white sm:text-6xl">Artifact<span className="text-primary-400">Scope</span></h1>
            <p className="mx-auto mt-4 max-w-2xl text-sm leading-6 text-muted sm:text-base">
              A focused workspace for digital investigations. Analyze files, recover artifacts and document your findings from one place.
            </p>
            <div className="mt-6 flex flex-wrap justify-center gap-3">
              <button onClick={() => navigate('/file-analyzer')} className="inline-flex items-center gap-2 rounded-lg bg-primary-500 px-4 py-2.5 text-sm font-semibold text-surface-0 transition hover:bg-primary-400">
                <FileSearch className="h-4 w-4" /> Analyze evidence <ArrowUpRight className="h-4 w-4" />
              </button>
              <button onClick={togglePalette} className="inline-flex items-center gap-2 rounded-lg border border-surface-4 bg-surface-2 px-4 py-2.5 text-sm font-medium text-white transition hover:border-primary-500/50">
                <Search className="h-4 w-4 text-primary-400" /> Find a tool <kbd className="ml-2 rounded border border-surface-4 bg-surface-1 px-1.5 py-0.5 font-mono text-[10px] text-muted">Ctrl K</kbd>
              </button>
            </div>
          </div>
        </section>

        <section aria-label="Workspace summary" className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {stats.map(item => (
            <div key={item.label} className="flex items-center gap-3 rounded-2xl border border-surface-4 bg-surface-2 px-4 py-4 transition hover:border-surface-4/80">
              <div className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-xl ${item.tint === 'amber' ? 'bg-amber-500/10 text-amber-400' : item.tint === 'red' ? 'bg-red-500/10 text-red-400' : 'bg-primary-500/10 text-primary-400'}`}>
                <item.icon className="h-5 w-5" />
              </div>
              <div className="min-w-0">
                <p className={`text-2xl font-bold leading-none ${item.tint === 'amber' ? 'text-amber-400' : item.tint === 'red' ? 'text-red-400' : 'text-primary-400'}`}>{item.value}</p>
                <p className="mt-1 text-xs font-medium text-white">{item.label}</p>
                <p className="mt-0.5 truncate text-[10px] text-muted">{item.detail}</p>
              </div>
            </div>
          ))}
        </section>

        <section>
          <div className="mb-4 flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
            <div>
              <div className="mb-1 flex items-center gap-2 text-primary-400"><SlidersHorizontal className="h-4 w-4" /><span className="text-[10px] font-bold uppercase tracking-[0.2em]">Toolbox</span></div>
              <h2 className="text-xl font-semibold text-white">Investigation tools <span className="ml-2 text-sm font-normal text-muted">{visibleTools.length} tools</span></h2>
            </div>
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
              <div className="relative min-w-56 flex-1 sm:flex-none">
                <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" />
                <input type="search" value={query} onChange={event => setQuery(event.target.value)} placeholder="Search tools…" aria-label="Search tools" className="h-9 w-full rounded-lg border border-surface-4 bg-surface-1 pl-9 pr-3 text-xs text-white outline-none placeholder:text-muted/70 focus:border-primary-500/70 sm:w-56" />
              </div>
              <div className="flex flex-wrap gap-1.5">
                {FILTERS.map(item => (
                  <button key={item} onClick={() => setFilter(item)} className={`rounded-full border px-3 py-2 text-[11px] font-semibold transition ${filter === item ? 'border-primary-500 bg-primary-500 text-surface-0' : 'border-surface-4 bg-surface-1 text-muted hover:border-primary-500/40 hover:text-white'}`}>{item}</button>
                ))}
              </div>
            </div>
          </div>

          {visibleTools.length ? (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
              {visibleTools.map(tool => (
                <button key={tool.route} onClick={() => navigate(tool.route)} className="group relative min-h-36 rounded-2xl border border-surface-4 bg-surface-2 p-4 text-left transition duration-200 hover:-translate-y-0.5 hover:border-primary-500/40 hover:bg-surface-2/90 hover:shadow-[0_12px_32px_rgba(0,0,0,.18)] focus-visible:outline-primary-500">
                  <div className="flex items-start justify-between">
                    <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-primary-400/10 bg-primary-500/[0.10] text-primary-400 transition group-hover:bg-primary-500/[0.17]">
                      <tool.icon className="h-5 w-5" />
                    </div>
                    <span className="rounded-full border border-surface-4 px-2 py-1 text-[10px] font-medium text-muted">{tool.tag}</span>
                  </div>
                  <h3 className="mt-4 text-sm font-semibold text-white transition group-hover:text-primary-300">{tool.title}</h3>
                  <p className="mt-1 max-w-sm text-xs leading-5 text-muted">{tool.description}</p>
                  <ArrowUpRight className="absolute bottom-4 right-4 h-4 w-4 text-primary-500 opacity-0 transition group-hover:translate-x-0.5 group-hover:-translate-y-0.5 group-hover:opacity-100" />
                </button>
              ))}
            </div>
          ) : (
            <div className="rounded-2xl border border-dashed border-surface-4 bg-surface-1 py-12 text-center text-sm text-muted">No tools match that search.</div>
          )}
        </section>

        <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <div className="rounded-2xl border border-surface-4 bg-surface-2 p-5">
            <div className="mb-4 flex items-center justify-between">
              <div><p className="text-[10px] font-bold uppercase tracking-[0.18em] text-muted">Investigation</p><h2 className="mt-1 text-base font-semibold text-white">Active case</h2></div>
              <FolderKanban className="h-5 w-5 text-primary-400" />
            </div>
            {activeCase ? <button onClick={() => navigate(`/cases/${activeCase.id}`)} className="w-full rounded-xl border border-surface-4 bg-surface-1 p-4 text-left transition hover:border-primary-500/40">
              <div className="flex items-center justify-between gap-4"><span className="truncate text-sm font-semibold text-white">{activeCase.name}</span><span className="shrink-0 rounded-full bg-primary-500/10 px-2.5 py-1 font-mono text-[10px] text-primary-300">#{activeCase.case_number}</span></div>
              <p className="mt-2 text-xs text-muted">{activeCase.investigator} · {activeCase.status} · {activeCase.priority} priority</p>
              <span className="mt-4 inline-flex items-center gap-1 text-xs font-semibold text-primary-400">Open case <ArrowUpRight className="h-3.5 w-3.5" /></span>
            </button> : <div className="rounded-xl border border-dashed border-surface-4 bg-surface-1 px-4 py-6 text-center"><p className="text-sm text-white">No active case selected</p><p className="mt-1 text-xs text-muted">Choose a case to keep it close while you investigate.</p><button onClick={() => navigate('/cases')} className="mt-3 text-xs font-semibold text-primary-400 hover:text-primary-300">Browse cases</button></div>}
          </div>
          <div className="rounded-2xl border border-surface-4 bg-surface-2 p-5">
            <div className="mb-4 flex items-center justify-between"><div><p className="text-[10px] font-bold uppercase tracking-[0.18em] text-muted">Latest changes</p><h2 className="mt-1 text-base font-semibold text-white">Recent activity</h2></div><button onClick={() => navigate('/activity')} className="text-xs font-semibold text-primary-400 hover:text-primary-300">View all</button></div>
            {loading ? <div className="space-y-3"><div className="skeleton h-9 rounded-lg" /><div className="skeleton h-9 rounded-lg" /><div className="skeleton h-9 rounded-lg" /></div> : activity.length ? <div className="space-y-1">{activity.slice(0, 4).map(row => <div key={row.id} className="flex items-start gap-3 rounded-lg px-2 py-2 hover:bg-surface-1"><span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-primary-500" /><div className="min-w-0 flex-1"><p className="truncate text-xs text-white">{row.description}</p><p className="mt-1 text-[10px] text-muted">{timeAgo(row.timestamp)}</p></div></div>)}</div> : <p className="rounded-xl border border-dashed border-surface-4 bg-surface-1 px-4 py-6 text-center text-xs text-muted">No activity recorded yet.</p>}
          </div>
        </section>

        {activity.length > 0 && <section className="rounded-2xl border border-surface-4 bg-surface-2 p-5"><div className="mb-4 flex items-center justify-between"><div><p className="text-[10px] font-bold uppercase tracking-[0.18em] text-muted">Overview</p><h2 className="mt-1 text-base font-semibold text-white">Investigation activity</h2></div><span className="text-[10px] text-muted">Last five weeks</span></div><ActivityHeatmap activities={activity} days={35} /></section>}

        {recents.length > 0 && <section><div className="mb-3 flex items-center justify-between"><h2 className="text-base font-semibold text-white">Recently opened</h2><span className="text-xs text-muted">{recents.length} files</span></div><div className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-3">{recents.slice(0, 6).map((file: RecentFile) => <button key={file.path} onClick={() => navigate(file.page)} className="flex min-w-0 items-center gap-3 rounded-xl border border-surface-4 bg-surface-1 px-3 py-3 text-left transition hover:border-primary-500/40"><div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-primary-500/10 text-primary-400"><FileSearch className="h-4 w-4" /></div><div className="min-w-0"><p className="truncate text-xs font-medium text-white">{file.label}</p><p className="mt-1 text-[10px] text-muted">{file.kind} · {timeAgo(file.at)}</p></div><Star className="ml-auto h-3.5 w-3.5 shrink-0 text-muted/60" /></button>)}</div></section>}
      </div>
    </div>
  )
}
