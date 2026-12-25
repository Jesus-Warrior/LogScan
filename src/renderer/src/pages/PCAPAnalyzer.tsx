import React, { useEffect, useRef, useState } from 'react'
import { Wifi, Search } from 'lucide-react'
import { AlertTriangle } from 'lucide-react'
import { Card, CardHeader, CardTitle } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { Badge } from '../components/ui/Badge'
import { Input } from '../components/ui/Input'
import { Tabs, TabsList, TabsTrigger, TabsContent } from '../components/ui/Tabs'
import { Spinner } from '../components/ui/Progress'
import { Table, Column } from '../components/ui/Table'
import { DropZone } from '../components/ui/DropZone'
import { api } from '../lib/api'
import { formatBytes } from '../lib/format'
import type { PCAPResult as BackendPCAPResult } from '../../../main/forensics/pcapParser'
import { useToast } from '../components/ui/Toast'

interface Connection {
  src_ip: string; src_port: number; dst_ip: string; dst_port: number
  protocol: string; packets: number; bytes: number
}

interface DNSQuery { name: string }
interface HTTPRequest { method: string; host: string; path: string }
interface TLSEntry { sni: string }

interface TopTalker { ip: string; bytes: number }

interface PCAPResult {
  total_packets: number; total_bytes: number; duration_s: number
  start_time: string; end_time: string
  link_type: number; is_big_endian: boolean
  truncated: boolean
  warnings: string[]
  protocol_breakdown: Record<string, number>
  connections: Connection[]
  dns_queries: DNSQuery[]
  http_requests: HTTPRequest[]
  tls_sni: TLSEntry[]
  top_talkers: TopTalker[]
}

function toView(data: BackendPCAPResult): PCAPResult {
  return {
    total_packets: data.total_packets,
    total_bytes: data.total_bytes,
    duration_s: data.duration_seconds,
    start_time: data.start_time,
    end_time: data.end_time,
    link_type: data.link_type,
    is_big_endian: data.is_big_endian,
    truncated: data.truncated,
    warnings: data.warnings,
    protocol_breakdown: Object.fromEntries(data.protocols.map(item => [item.protocol, item.count])),
    connections: data.connections.map(c => ({ src_ip: c.src_ip, src_port: c.src_port, dst_ip: c.dst_ip, dst_port: c.dst_port, protocol: c.proto, packets: c.packet_count, bytes: c.total_bytes })),
    dns_queries: data.dns_queries.map(name => ({ name })),
    http_requests: data.http_requests.map(({ method, host, path }) => ({ method, host, path })),
    tls_sni: data.tls_sni.map(sni => ({ sni })),
    top_talkers: data.top_talkers.map(t => ({ ip: t.ip, bytes: t.sent + t.received })),
  }
}

const PROTO_COLORS: Record<string, 'danger' | 'warning' | 'primary' | 'accent' | 'success' | 'muted'> = {
  TCP: 'primary', UDP: 'accent', ICMP: 'warning', DNS: 'success', HTTP: 'warning', TLS: 'success', Other: 'muted',
}

export default function PCAPAnalyzer(): React.JSX.Element {
  const { error } = useToast()
  const [result, setResult] = useState<PCAPResult | null>(null)
  const [loading, setLoading] = useState(false)
  const [activeJob, setActiveJob] = useState<string | null>(null)
  const [progress, setProgress] = useState<{ phase: string; packets: number; percent: number }>({ phase: 'reading', packets: 0, percent: 0 })
  const cancelledJob = useRef<string | null>(null)
  const [connSearch, setConnSearch] = useState('')
  const [dnsSearch, setDnsSearch] = useState('')

  useEffect(() => {
    if (!activeJob) return
    return api.onProgress(activeJob, data => {
      if (data && typeof data === 'object') setProgress(data as { phase: string; packets: number; percent: number })
    })
  }, [activeJob])

  async function handleFiles(paths: string[]) {
    const path = paths[0]
    if (!path) return
    setLoading(true)
    setResult(null)
    setProgress({ phase: 'reading', packets: 0, percent: 0 })
    const taskId = crypto.randomUUID()
    cancelledJob.current = null
    setActiveJob(taskId)
    const r = await api.pcap.parse(path, taskId)
    setActiveJob(null)
    setLoading(false)
    if (cancelledJob.current === taskId) { cancelledJob.current = null; return }
    if (r.error) { error('PCAP analysis failed', r.error); return }
    if (r.data) setResult(toView(r.data as BackendPCAPResult))
  }

  async function cancelAnalysis() {
    if (!activeJob) return
    cancelledJob.current = activeJob
    await api.pcap.cancel(activeJob)
    setActiveJob(null)
    setLoading(false)
  }

  const filteredConns = (result?.connections ?? []).filter(c =>
    !connSearch || c.src_ip.includes(connSearch) || c.dst_ip.includes(connSearch) ||
    c.protocol.toLowerCase().includes(connSearch.toLowerCase())
  )
  const filteredDns = (result?.dns_queries ?? []).filter(d =>
    !dnsSearch || d.name.toLowerCase().includes(dnsSearch.toLowerCase())
  )

  const connCols: Column<Connection>[] = [
    { key: 'src_ip', header: 'Source', render: r => <span className="font-mono text-xs text-white">{r.src_ip}:{r.src_port}</span> },
    { key: 'dst_ip', header: 'Destination', render: r => <span className="font-mono text-xs text-accent-400">{r.dst_ip}:{r.dst_port}</span> },
    { key: 'protocol', header: 'Protocol', width: '80px', render: r => <Badge variant={PROTO_COLORS[r.protocol] ?? 'muted'}>{r.protocol}</Badge> },
    { key: 'packets', header: 'Packets', width: '80px', sortable: true },
    { key: 'bytes', header: 'Bytes', width: '100px', sortable: true, render: r => <span className="text-xs">{formatBytes(r.bytes)}</span> },
  ]

  const dnsCols: Column<DNSQuery>[] = [
    { key: 'name', header: 'Domain', render: r => <span className="font-mono text-xs text-white">{r.name}</span> },
  ]

  const httpCols: Column<HTTPRequest>[] = [
    { key: 'method', header: 'Method', width: '80px', render: r => <Badge variant={r.method === 'POST' ? 'warning' : 'primary'}>{r.method}</Badge> },
    { key: 'host', header: 'Host', width: '160px', render: r => <span className="font-mono text-xs text-white">{r.host}</span> },
    { key: 'path', header: 'Path', render: r => <span className="font-mono text-xs text-muted">{r.path}</span> },
  ]

  const tlsCols: Column<TLSEntry>[] = [
    { key: 'sni', header: 'SNI (Hostname)', render: r => <span className="font-mono text-xs text-white">{r.sni}</span> },
  ]

  const talkerCols: Column<TopTalker>[] = [
    { key: 'ip', header: 'IP Address', render: r => <span className="font-mono text-xs text-white">{r.ip}</span> },
    { key: 'bytes', header: 'Bytes', width: '100px', sortable: true, render: r => <span className="text-xs">{formatBytes(r.bytes)}</span> },
  ]

  return (
    <div className="p-6 space-y-4">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Wifi className="w-5 h-5 text-primary-400" />
          <h1 className="text-lg font-bold text-white">PCAP Analyzer</h1>
        </div>
        {result && (
          <Button size="sm" variant="ghost" onClick={() => setResult(null)}>Analyze Another</Button>
        )}
      </div>

      {!result && !loading && (
        <DropZone
          onFiles={handleFiles}
          label="Drop a PCAP file to analyze"
          hint=".pcap and .pcapng — parses IPv4/IPv6 packets, connections, DNS, HTTP, and TLS SNI. Decodes Ethernet, raw IP and Linux cooked captures."
          className="min-h-48"
        />
      )}

      {loading && (
        <Card className="flex flex-col items-center justify-center py-16 gap-4">
          <Spinner className="w-8 h-8" />
          <p className="text-sm text-muted">{progress.phase === 'reading' ? 'Reading capture in a separate process…' : `Parsed ${progress.packets.toLocaleString()} packets…`}</p>
          <div className="h-1.5 w-64 overflow-hidden rounded bg-surface-700"><div className="h-full bg-primary-500 transition-all" style={{ width: `${Math.max(progress.percent, 3)}%` }} /></div>
          <Button size="sm" variant="ghost" onClick={cancelAnalysis}>Cancel analysis</Button>
        </Card>
      )}

      {result && (
        <>
          {result.truncated && <Card className="flex items-center gap-2 border-warning/30 text-warning"><AlertTriangle className="w-4 h-4" />Analysis reached the 20,000 packet limit. Totals and findings are incomplete.</Card>}
          {result.warnings.map((warning, index) => <Card key={index} className="flex items-center gap-2 border-warning/30 text-warning text-sm"><AlertTriangle className="w-4 h-4 shrink-0" />{warning}</Card>)}
          {/* Summary stats */}
          <div className="grid grid-cols-4 gap-4">
            {[
              { label: 'Total Packets', value: result.total_packets.toLocaleString(), color: 'text-white', bg: 'bg-primary-600/20' },
              { label: 'Total Data', value: formatBytes(result.total_bytes), color: 'text-accent-400', bg: 'bg-accent-500/20' },
              { label: 'Connections', value: result.connections.length.toLocaleString(), color: 'text-success', bg: 'bg-success/20' },
              { label: 'Duration', value: `${result.duration_s.toFixed(1)}s`, color: 'text-warning', bg: 'bg-warning/20' },
            ].map(s => (
              <Card key={s.label} className="flex items-center gap-3">
                <div className={`w-10 h-10 rounded-xl ${s.bg} flex items-center justify-center`}>
                  <Wifi className={`w-5 h-5 ${s.color}`} />
                </div>
                <div>
                  <p className={`text-lg font-bold ${s.color}`}>{s.value}</p>
                  <p className="text-xs text-muted">{s.label}</p>
                </div>
              </Card>
            ))}
          </div>

          {/* Protocol breakdown */}
          <Card>
            <CardHeader><CardTitle>Protocol Breakdown</CardTitle></CardHeader>
            <div className="flex flex-wrap gap-2">
              {Object.entries(result.protocol_breakdown).sort(([,a],[,b]) => b-a).map(([proto, count]) => (
                <div key={proto} className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-surface-3 border border-surface-4">
                  <Badge variant={PROTO_COLORS[proto] ?? 'muted'}>{proto}</Badge>
                  <span className="text-xs font-bold text-white">{count.toLocaleString()}</span>
                  <span className="text-[10px] text-muted">pkts</span>
                </div>
              ))}
            </div>
          </Card>

          <Tabs defaultValue="connections">
            <TabsList>
              <TabsTrigger value="connections">Connections ({result.connections.length})</TabsTrigger>
              <TabsTrigger value="dns">DNS ({result.dns_queries.length})</TabsTrigger>
              <TabsTrigger value="http">HTTP ({result.http_requests.length})</TabsTrigger>
              <TabsTrigger value="tls">TLS/SNI ({result.tls_sni.length})</TabsTrigger>
              <TabsTrigger value="talkers">Top Talkers</TabsTrigger>
            </TabsList>

            <TabsContent value="connections" className="mt-3 space-y-3">
              <Input
                icon={<Search className="w-3.5 h-3.5" />}
                placeholder="Filter by IP or protocol…"
                value={connSearch}
                onChange={e => setConnSearch(e.target.value)}
                className="max-w-sm"
              />
              <Table
                columns={connCols}
                data={filteredConns.slice(0, 2000) as unknown as Record<string, unknown>[]}
                rowKey="src_ip"
                compact
                emptyMessage="No connections found."
              />
            </TabsContent>

            <TabsContent value="dns" className="mt-3 space-y-3">
              <Input
                placeholder="Filter by domain…"
                value={dnsSearch}
                onChange={e => setDnsSearch(e.target.value)}
                className="max-w-sm"
              />
              <Table
                columns={dnsCols}
                data={filteredDns as unknown as Record<string, unknown>[]}
                rowKey="name"
                compact
                emptyMessage="No DNS queries found."
              />
            </TabsContent>

            <TabsContent value="http" className="mt-3">
              <Table
                columns={httpCols}
                data={(result.http_requests ?? []) as unknown as Record<string, unknown>[]}
                rowKey="path"
                compact
                emptyMessage="No HTTP requests found."
              />
            </TabsContent>

            <TabsContent value="tls" className="mt-3">
              <Table
                columns={tlsCols}
                data={(result.tls_sni ?? []) as unknown as Record<string, unknown>[]}
                rowKey="sni"
                compact
                emptyMessage="No TLS handshakes with SNI found."
              />
            </TabsContent>

            <TabsContent value="talkers" className="mt-3">
              <Table
                columns={talkerCols}
                data={(result.top_talkers ?? []) as unknown as Record<string, unknown>[]}
                rowKey="ip"
                compact
                emptyMessage="No top talkers data."
              />
            </TabsContent>
          </Tabs>
        </>
      )}
    </div>
  )
}
