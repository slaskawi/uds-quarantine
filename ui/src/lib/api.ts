export type PackageRow = {
  namespace: string
  package: string
  namespaceUID: string
  packageUID: string
  revision: { uid: string; generation: number }
  quarantine: boolean
  reason: string
  phase: 'Ready' | 'Pending' | 'Policies applied' | 'Released' | 'Error'
  message?: string
}

export function packageAction(row: PackageRow) {
  const quarantine = !row.quarantine && row.phase !== 'Error'
  return { quarantine, label: quarantine ? 'Quarantine' : 'Recover' } as const
}

export async function listPackages() {
  const response = await fetch('/api/packages')
  if (!response.ok || response.redirected) throw new Error('Package status unavailable. Sign in again if needed.')
  return (await response.json()) as PackageRow[]
}

export async function setQuarantine(row: PackageRow, quarantine: boolean, reason: string) {
  const path = '/api/packages/' + encodeURIComponent(row.namespace) + '/' + encodeURIComponent(row.package)
  const response = await fetch(path, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ namespaceUID: row.namespaceUID, packageUID: row.packageUID, revision: row.revision, quarantine, reason }),
    redirect: 'error',
  })
  if (!response.ok) throw new Error((await response.text()).trim() || 'Request failed.')
}
// A poll can join an outstanding refresh. A completed mutation can request
// a subsequent refresh so it never renders a result sampled before the write.
export function singleRefresh(load: () => Promise<void>) {
  let pending: Promise<void> | undefined
  function refresh(after = false): Promise<void> {
    if (pending) return after ? pending.then(() => refresh()) : pending
    pending = load().finally(() => { pending = undefined })
    return pending
  }
  return refresh
}

export function validReason(reason: string) {
  return /[^\p{White_Space}]/u.test(reason) && [...reason].length <= 256 && !/\p{Cc}/u.test(reason)
}
