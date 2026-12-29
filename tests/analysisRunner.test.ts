import { beforeEach, describe, expect, it, vi } from 'vitest'
import fs from 'fs'
import os from 'os'
import path from 'path'
import { runAnalysis } from '../src/main/analysisRunner'
import { runTask } from '../src/main/forensics/analysisTasks'
import { state } from './mocks/electron'

vi.mock('electron', () => import('./mocks/electron'))
const child = () => state.utilityChildren[state.utilityChildren.length - 1]

describe('analysis process', () => {
  beforeEach(() => { state.utilityChildren.length = 0 })

  it('returns the result sent by the worker and discards the process', async () => {
    const pending = runAnalysis('disk', '/x.img')
    const kill = vi.spyOn(child(), 'kill')
    child().emit('message', { ok: true, result: { format: 'raw' } })
    await expect(pending).resolves.toEqual({ format: 'raw' })
    expect(kill).toHaveBeenCalled()
  })

  it('passes the analyzer error on', async () => {
    const pending = runAnalysis('registry', '/x.hive')
    child().emit('message', { ok: false, error: 'Not a hive' })
    await expect(pending).rejects.toThrow('Not a hive')
  })

  it('fails instead of hanging when the process dies', async () => {
    const pending = runAnalysis('timeline', '/x')
    child().emit('exit', 1)
    await expect(pending).rejects.toThrow(/stopped unexpectedly/)
  })

  it('runs a task and turns exceptions into a reply', async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ls_task_'))
    fs.writeFileSync(path.join(root, 'a.txt'), 'a')
    expect(await runTask('timeline', [root])).toMatchObject({ ok: true, result: { total: 1 } })
    expect(await runTask('registry', [path.join(root, 'missing')])).toMatchObject({ ok: false })
  })
})
