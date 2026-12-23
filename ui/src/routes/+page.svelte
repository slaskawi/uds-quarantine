<script lang="ts">
  import { onMount } from 'svelte'
  import { listPackages, packageAction, setQuarantine, singleRefresh, validReason, type PackageRow } from '$lib/api'
  import '../style.css'

  let rows = $state<PackageRow[]>([])
  let loading = $state(true)
  let saving = $state(false)
  let loadError = $state('')
  let actionError = $state('')
  let selection = $state<{ row: PackageRow; on: boolean }>()
  let reason = $state('')
  const refresh = singleRefresh(async () => {
    try {
      rows = await listPackages()
      loadError = ''
    } catch (error) {
      loadError = error instanceof Error ? error.message : 'Package status unavailable.'
    } finally {
      loading = false
    }
  })

  onMount(() => {
    void refresh()
    const timer = setInterval(() => { if (!saving) void refresh() }, 4000)
    return () => clearInterval(timer)
  })

  async function submit(event: SubmitEvent) {
    event.preventDefault()
    if (!selection || saving || !validReason(reason)) return
    saving = true
    actionError = ''
    try {
      await setQuarantine(selection.row, selection.on, reason)
      selection = undefined
      reason = ''
      await refresh(true)
    } catch (error) {
      actionError = error instanceof Error ? error.message : 'Request failed.'
    } finally {
      saving = false
    }
  }
</script>

<svelte:head>
  <title>UDS Quarantine</title>
  <meta name="description" content="Containment and recovery for UDS application packages" />
</svelte:head>

<main class="mx-auto max-w-6xl px-5 py-10 sm:px-8">
  <h1 class="text-3xl font-semibold tracking-tight">UDS Quarantine</h1>
  <p class="mt-2 max-w-3xl text-sm text-slate-300">Quarantine suspends Package reconciliation and applies namespace-wide ingress and egress controls. Recovery requires an explicit administrator decision.</p>

  {#if loadError}
    <p role="status" class="mt-5 text-rose-300">{loadError}</p>
  {/if}

  {#if loading}
    <p role="status" class="mt-6">Loading packages…</p>
  {:else if rows.length === 0 && !loadError}
    <p class="mt-6">No eligible packages found.</p>
  {:else if rows.length}
    <div class="mt-6 overflow-x-auto rounded-lg border border-slate-700 bg-slate-900">
      <table class="w-full border-collapse text-left text-sm">
        <caption class="sr-only">Application packages</caption>
        <thead class="bg-slate-800 text-slate-200">
          <tr>
            <th scope="col" class="p-3">Namespace</th>
            <th scope="col" class="p-3">Package</th>
            <th scope="col" class="p-3">Status</th>
            <th scope="col" class="p-3">Reason</th>
            <th scope="col" class="p-3">Action</th>
          </tr>
        </thead>
        <tbody>
          {#each rows as row (row.packageUID)}
            {@const action = packageAction(row)}
            <tr class="border-t border-slate-700">
              <td class="p-3 font-mono">{row.namespace}</td>
              <th scope="row" class="p-3 font-medium">{row.package}</th>
              <td class="p-3">
                <span class:text-rose-300={row.phase === 'Error' || row.phase === 'Policies applied'}
                  class:text-amber-300={row.phase === 'Pending'}
                  class:text-emerald-300={row.phase === 'Ready' || row.phase === 'Released'}>{row.phase}</span>
                {#if row.message}<p class="mt-1 text-slate-300">{row.message}</p>{/if}
              </td>
              <td class="max-w-64 break-words p-3 text-slate-300">{row.reason || '—'}</td>
              <td class="p-3">
                <button disabled={saving || !!loadError || (row.phase === 'Pending' && !row.quarantine)}
                  onclick={() => {
                    selection = { row, on: action.quarantine }
                    reason = ''
                    actionError = ''
                  }}>
                  {action.label}
                </button>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}

  {#if selection}
    <form class="mt-5 grid max-w-xl gap-3 rounded-lg border border-slate-700 bg-slate-900 p-4" onsubmit={submit}>
      <label for="reason">
        {selection.on ? 'Quarantine' : 'Recover'} {selection.row.namespace}/{selection.row.package}
      </label>
      <input id="reason" placeholder="Reason" aria-label="Reason" bind:value={reason} required />
      {#if [...reason].length > 256}<p role="status" class="text-rose-300">Use 256 characters or fewer.</p>{/if}
      {#if actionError}<p role="alert" class="text-rose-300">{actionError}</p>{/if}
      <div class="flex gap-2">
        <button type="submit" class="border-sky-500 bg-sky-950" disabled={saving || !validReason(reason)}>Confirm</button>
        <button type="button" disabled={saving} onclick={() => (selection = undefined)}>Cancel</button>
      </div>
    </form>
  {/if}
</main>
