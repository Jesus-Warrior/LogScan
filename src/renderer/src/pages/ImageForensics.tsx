import React, { useState } from 'react'
import { Image, AlertTriangle } from 'lucide-react'
import { Card, CardHeader, CardTitle } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { Badge } from '../components/ui/Badge'
import { Tabs, TabsList, TabsTrigger, TabsContent } from '../components/ui/Tabs'
import { DropZone } from '../components/ui/DropZone'
import { KeyValueGrid } from '../components/ui/KeyValueGrid'
import { Spinner } from '../components/ui/Progress'
import { api } from '../lib/api'
import { formatBytes } from '../lib/format'
import type { ImageForensicsResult as ImageResult } from '../../../main/forensics/imageForensics'
import { useToast } from '../components/ui/Toast'

export default function ImageForensics(): React.JSX.Element {
  const { error } = useToast()
  const [result, setResult] = useState<ImageResult | null>(null)
  const [preview, setPreview] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)

  async function handleFiles(paths: string[]) {
    const path = paths[0]
    if (!path) return
    setLoading(true)
    setResult(null)
    const r = await api.image.analyze(path)
    setLoading(false)
    if (r.error) { error('Image analysis failed', r.error); return }
    if (r.data) {
      setResult(r.data as ImageResult)
      const image = await api.image.preview(path)
      if (image.error) error('Image preview unavailable', image.error)
      setPreview(image.data as string | null)
    }
  }

  const exifEntries = result?.exif ? Object.entries(result.exif).filter(([,v]) => v) : []

  return (
    <div className="p-6 space-y-4">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Image className="w-5 h-5 text-primary-400" />
          <h1 className="text-lg font-bold text-white">Image Forensics</h1>
        </div>
        {result && (
          <Button size="sm" variant="ghost" onClick={() => setResult(null)}>Analyze Another</Button>
        )}
      </div>

      {!result && !loading && (
        <Card className="border-warning/30 text-warning text-xs">ELA and LSB steganography analysis are not supported. This page reports metadata and file-level indicators only.</Card>
      )}

      {!result && !loading && (
        <DropZone
          onFiles={handleFiles}
          label="Drop an image to analyze"
          hint="JPEG, PNG, TIFF, BMP, WebP — extracts metadata, EXIF, and GPS coordinates"
          className="min-h-56"
        />
      )}

      {loading && (
        <Card className="flex flex-col items-center justify-center py-16 gap-4">
          <Spinner className="w-8 h-8" />
          <p className="text-sm text-muted">Analyzing image…</p>
        </Card>
      )}

      {result && (
        <>
          {/* Header */}
          <Card>
            <div className="flex items-start gap-4">
              <div className="w-24 h-24 rounded-xl bg-surface-3 border border-surface-4 overflow-hidden flex-shrink-0">
                <img
                  src={preview ?? undefined}
                  alt={result.name}
                  className="w-full h-full object-cover"
                  onError={e => { (e.target as HTMLImageElement).style.display = 'none' }}
                />
              </div>
              <div className="flex-1 min-w-0">
                <h2 className="font-bold text-white">{result.name}</h2>
                <p className="text-xs font-mono text-muted truncate">{result.path}</p>
                <div className="flex items-center gap-2 mt-2 flex-wrap">
                  <Badge variant="primary">{result.format}</Badge>
                  <Badge variant="muted">{formatBytes(result.size)}</Badge>
                  {result.dimensions && <Badge variant="muted">{result.dimensions.width} × {result.dimensions.height} px</Badge>}
                  {result.gps && <Badge variant="success" dot>GPS Data</Badge>}
                  {result.thumbnail_differs && <Badge variant="danger" dot>Thumbnail Mismatch</Badge>}
                </div>
              </div>
            </div>
          </Card>

          {/* Alerts */}
          {result.warnings.map((warning, index) => (
            <div key={index} className="flex items-center gap-2 p-3 rounded-lg bg-warning/10 border border-warning/30 text-warning text-sm">
              <AlertTriangle className="w-4 h-4 flex-shrink-0" />
              <span>{warning}</span>
            </div>
          ))}

          <Tabs defaultValue="exif">
            <TabsList>
              <TabsTrigger value="exif">EXIF ({exifEntries.length})</TabsTrigger>
              {result.gps && <TabsTrigger value="gps">GPS Location</TabsTrigger>}
            </TabsList>

            <TabsContent value="exif" className="mt-3">
              <Card>
                <KeyValueGrid items={[
                  { key: 'MD5', value: result.hashes.md5 }, { key: 'SHA-1', value: result.hashes.sha1 },
                  { key: 'SHA-256', value: result.hashes.sha256 }, { key: 'SHA-512', value: result.hashes.sha512 },
                  { key: 'Modified', value: result.timestamp_file_modified ?? '—' },
                  { key: 'Camera', value: result.camera ?? '—' }, { key: 'Software', value: result.software ?? '—' },
                ]} columns={2} mono />
                {exifEntries.length === 0 ? (
                  <p className="text-sm text-muted text-center py-8">No EXIF data found in this image.</p>
                ) : (
                  <KeyValueGrid
                    items={exifEntries.map(([k,v]) => ({ key: k, value: v }))}
                    columns={2}
                  />
                )}
              </Card>
            </TabsContent>

            {result.gps && (
              <TabsContent value="gps" className="mt-3">
                <Card>
                  <CardHeader>
                    <CardTitle>GPS Coordinates</CardTitle>
                  </CardHeader>
                  <KeyValueGrid items={[
                    { key: 'Latitude', value: result.gps.lat.toFixed(6) + '°' },
                    { key: 'Longitude', value: result.gps.lon.toFixed(6) + '°' },
                    { key: 'Altitude', value: result.gps.alt != null ? `${result.gps.alt.toFixed(1)} m` : '—' },
                  ]} columns={2} mono />
                  <p className="mt-4 text-xs text-text-tertiary">
                    Coordinates are shown locally. ArtifactScope does not load map content or send these coordinates to a third party.
                  </p>
                </Card>
              </TabsContent>
            )}

          </Tabs>
        </>
      )}
    </div>
  )
}
