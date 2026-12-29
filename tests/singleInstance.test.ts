import { describe, expect, it, vi } from 'vitest'
import { claimSingleInstance } from '../src/main/singleInstance'

describe('single instance', () => {
  it('refuses to continue when another instance owns the profile', () => {
    const app = { requestSingleInstanceLock: () => false, on: vi.fn() }
    expect(claimSingleInstance(app as never, () => null)).toBe(false)
    expect(app.on).not.toHaveBeenCalled()
  })

  it('brings the existing window forward when a second copy starts', () => {
    let secondInstance = () => {}
    const app = { requestSingleInstanceLock: () => true, on: (_: string, listener: () => void) => { secondInstance = listener } }
    const window = { isMinimized: () => true, restore: vi.fn(), focus: vi.fn() }
    expect(claimSingleInstance(app as never, () => window as never)).toBe(true)
    secondInstance()
    expect(window.restore).toHaveBeenCalled()
    expect(window.focus).toHaveBeenCalled()
  })
})
