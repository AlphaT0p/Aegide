<script lang="ts">
  import { invoke } from '@tauri-apps/api/core'
  import { save } from '@tauri-apps/plugin-dialog'
  import { onMount } from 'svelte'
  import { asError, formatDate, rpc, type LogEntry } from './api'

  let entries = $state<LogEntry[] | null>(null)
  let notice = $state('')

  async function load() {
    try {
      entries = await rpc<LogEntry[]>('get_logs', { limit: 200 })
    } catch {
      entries = null
    }
  }

  onMount(() => {
    load()
    const t = setInterval(load, 3000)
    return () => clearInterval(t)
  })

  async function exportAs(format: 'csv' | 'json') {
    notice = ''
    const day = new Date().toISOString().slice(0, 10)
    const path = await save({
      defaultPath: `aegide-journal-${day}.${format}`,
      filters: [{ name: format.toUpperCase(), extensions: [format] }],
    })
    if (!path) return
    try {
      await invoke('export_logs', { format, path })
      notice = `Journal exporté vers ${path}`
    } catch (e) {
      notice = asError(e).message
    }
  }

  const kinds: Record<string, [string, string]> = {
    threat_detected: ['Menace', 'text-off border-off/40'],
    quarantine_failed: ['Échec', 'text-off border-off/40'],
    quarantined: ['Quarantaine', 'text-pause border-pause/40'],
    restored: ['Restauré', 'text-active border-active/40'],
    deleted: ['Supprimé', 'text-muted border-edge'],
    scan_started: ['Scan', 'text-muted border-edge'],
    scan_finished: ['Scan', 'text-safe border-safe/40'],
    state_changed: ['Protection', 'text-pause border-pause/40'],
    service_started: ['Service', 'text-muted border-edge'],
    realtime_started: ['Temps réel', 'text-safe border-safe/40'],
    process_blocked: ['Processus', 'text-off border-off/40'],
    game_mode: ['Mode Jeu', 'text-pause border-pause/40'],
    signatures_updated: ['Signatures', 'text-active border-active/40'],
    signatures_update_failed: ['Signatures', 'text-off border-off/40'],
    feed_key_changed: ['Signatures', 'text-muted border-edge'],
  }
  const badge = (k: string) => kinds[k] ?? [k, 'text-muted border-edge']
</script>

<div class="mx-auto flex max-w-3xl flex-col gap-5">
  <div class="flex items-center justify-between">
    <h2 class="text-lg font-semibold tracking-wide">Journaux</h2>
    <div class="flex gap-2">
      {#each ['csv', 'json'] as const as f (f)}
        <button
          type="button"
          onclick={() => exportAs(f)}
          class="rounded-lg border border-edge bg-surface px-3 py-1.5 text-xs transition hover:border-active hover:text-active focus-visible:outline-2 focus-visible:outline-active"
        >
          Exporter {f.toUpperCase()}
        </button>
      {/each}
    </div>
  </div>

  {#if notice}<p role="status" class="text-xs text-muted">{notice}</p>{/if}

  {#if entries === null}
    <p class="text-sm text-muted">Service injoignable.</p>
  {:else if entries.length === 0}
    <p class="text-sm text-muted">Aucun événement.</p>
  {:else}
    <ol class="flex flex-col divide-y divide-edge rounded-xl border border-edge bg-surface">
      {#each entries as e (e.id)}
        {@const [label, cls] = badge(e.kind)}
        <li class="flex items-start gap-3 px-4 py-2.5 text-xs">
          <span class="w-32 shrink-0 font-mono text-muted tabular-nums">{formatDate(e.ts)}</span>
          <span class="w-24 shrink-0 rounded border px-1.5 py-0.5 text-center text-[10px] uppercase tracking-wider {cls}">
            {label}
          </span>
          <span class="min-w-0 flex-1">
            {e.message}
            {#if e.path}<span class="block truncate font-mono text-[11px] text-muted" title={e.path}>{e.path}</span>{/if}
          </span>
        </li>
      {/each}
    </ol>
  {/if}
</div>
