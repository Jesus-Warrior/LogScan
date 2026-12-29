import { runTask, type AnalysisKind } from './analysisTasks'

// In a utility process the port is on `process`, not exported by 'electron'.
const parentPort = process.parentPort

parentPort.on('message', async (event) => {
  const { kind, args } = event.data as { kind: AnalysisKind; args: unknown[] }
  parentPort.postMessage(await runTask(kind, args))
})
