import { analyzeDiskImage } from './diskImage'
import { parseRegistry } from './registryParser'
import { browseDB, queryDB } from './sqliteBrowser'
import { buildTimeline } from './timeline'

/** The synchronous analyzers that run in a utility process so that they never freeze the window. */
export const ANALYSIS_TASKS = {
  registry: parseRegistry,
  disk: analyzeDiskImage,
  timeline: buildTimeline,
  sqliteBrowse: browseDB,
  sqliteQuery: queryDB,
}

export type AnalysisKind = keyof typeof ANALYSIS_TASKS
export type AnalysisArgs<K extends AnalysisKind> = Parameters<(typeof ANALYSIS_TASKS)[K]>
export type AnalysisResult<K extends AnalysisKind> = Awaited<ReturnType<(typeof ANALYSIS_TASKS)[K]>>
export type AnalysisReply = { ok: true; result: unknown } | { ok: false; error: string }

export async function runTask(kind: AnalysisKind, args: unknown[]): Promise<AnalysisReply> {
  try {
    const task = ANALYSIS_TASKS[kind] as (...values: unknown[]) => unknown
    return { ok: true, result: await task(...args) }
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : String(error) }
  }
}
