import { afterEach, expect, it, vi } from 'vitest'
import { listPackages, packageAction, setQuarantine, singleRefresh, validReason, type PackageRow } from './api'

const row: PackageRow = {
  namespace: 'fixture', package: 'app', namespaceUID: 'namespace-uid', packageUID: 'package-uid',
  revision: { uid: 'record', generation: 1 }, quarantine: false, reason: '', phase: 'Ready',
}

afterEach(() => vi.unstubAllGlobals())

it('submits the listed identity and the desired state', async () => {
  const request = vi.fn().mockResolvedValue(new Response(null, { status: 202 }))
  vi.stubGlobal('fetch', request)
  await setQuarantine(row, true, 'Review alert')
  expect(request).toHaveBeenCalledWith('/api/packages/fixture/app', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ namespaceUID: 'namespace-uid', packageUID: 'package-uid', revision: row.revision, quarantine: true, reason: 'Review alert' }),
    redirect: 'error',
  })
})

it('rejects a redirected package response and reports request conflicts', async () => {
  const request = vi.fn().mockResolvedValueOnce({ ok: true, redirected: true })
    .mockResolvedValueOnce(new Response('package identity changed', { status: 409 }))
  vi.stubGlobal('fetch', request)
  await expect(listPackages()).rejects.toThrow('Sign in again')
  await expect(setQuarantine(row, false, 'Reviewed')).rejects.toThrow('package identity changed')
})

it('displays a slow refresh without overlapping the four-second polls', async () => {
  vi.useFakeTimers()
  try {
    let visible = false
    const load = vi.fn(async () => {
      await new Promise(resolve => setTimeout(resolve, 5000))
      visible = true
    })
    const refresh = singleRefresh(load)
    void refresh()
    const timer = setInterval(() => void refresh(), 4000)
    await vi.advanceTimersByTimeAsync(5000)
    clearInterval(timer)
    expect(load).toHaveBeenCalledTimes(1)
    expect(visible).toBe(true)
  } finally {
    vi.useRealTimers()
  }
})

it('counts reason length in Unicode code points', () => {
  expect(validReason('🦄'.repeat(256))).toBe(true)
  expect(validReason('🦄'.repeat(257))).toBe(false)
  expect(validReason('line\nbreak')).toBe(false)
})

it('uses explicit recovery actions for contained and error states', () => {
  expect(packageAction(row)).toEqual({ quarantine: true, label: 'Quarantine' })
  expect(packageAction({ ...row, quarantine: true, phase: 'Policies applied' }))
    .toEqual({ quarantine: false, label: 'Recover' })
  expect(packageAction({ ...row, phase: 'Error' }))
    .toEqual({ quarantine: false, label: 'Recover' })
})
