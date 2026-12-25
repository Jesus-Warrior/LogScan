import { parsePCAP } from './pcapParser'

// In a utility process the port is on `process`, not exported by 'electron'.
const parentPort = process.parentPort

parentPort.on('message', (event) => {
  const request = event.data as { taskId: string; filePath: string }
  try {
    parentPort.postMessage({ type: 'progress', taskId: request.taskId, phase: 'reading', packets: 0, percent: 0 })
    const result = parsePCAP(request.filePath, ({ packets, byteOffset, totalBytes }) => {
      parentPort.postMessage({
        type: 'progress',
        taskId: request.taskId,
        phase: 'parsing',
        packets,
        percent: totalBytes > 0 ? Math.min(99, Math.round((byteOffset / totalBytes) * 100)) : 99,
      })
    })
    parentPort.postMessage({ type: 'result', taskId: request.taskId, result })
  } catch (error) {
    parentPort.postMessage({ type: 'error', taskId: request.taskId, error: error instanceof Error ? error.message : String(error) })
  }
})
