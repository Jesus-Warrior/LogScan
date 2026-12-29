import { utilityProcess } from 'electron'
import path from 'path'
import type { AnalysisArgs, AnalysisKind, AnalysisReply, AnalysisResult } from './forensics/analysisTasks'

export const ANALYSIS_TIMEOUT_MS = 10 * 60 * 1000

/** Runs one analyzer in its own process, which is discarded afterwards. */
export function runAnalysis<K extends AnalysisKind>(kind: K, ...args: AnalysisArgs<K>): Promise<AnalysisResult<K>> {
  const child = utilityProcess.fork(path.join(__dirname, 'analysisWorker.js'), [], { serviceName: 'LogScan Analysis' })

  return new Promise((resolve, reject) => {
    let settled = false
    const finish = (reply: AnalysisReply) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      child.kill()
      if (reply.ok) resolve(reply.result as AnalysisResult<K>)
      else reject(new Error(reply.error))
    }
    const timer = setTimeout(() => finish({ ok: false, error: 'The analysis took too long and was stopped.' }), ANALYSIS_TIMEOUT_MS)
    // UtilityProcess hands the parent the message itself (only the child gets { data }).
    child.on('message', (reply) => finish(reply as AnalysisReply))
    child.on('exit', () => finish({ ok: false, error: 'The analysis process stopped unexpectedly (the file may be too large).' }))
    child.postMessage({ kind, args })
  })
}
