<script lang="ts">
  import { invoke } from '@tauri-apps/api/core'
  import { save } from '@tauri-apps/plugin-dialog'
  import { onMount } from 'svelte'
  import { formatDate, rpc, type LogEntry } from './api'
  import { errorText, t } from './i18n.svelte'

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
      notice = t('exported_to', { p: path })
    } catch (e) {
      notice = errorText(e)
    }
  }

  // Event kind -> [badge label key, badge colours].
  const kinds = {
    threat_detected: ['ev_threat_detected', 'text-off border-off/40'],
    quarantine_failed: ['ev_quarantine_failed', 'text-off border-off/40'],
    quarantined: ['ev_quarantined', 'text-pause border-pause/40'],
    restored: ['ev_restored', 'text-active border-active/40'],
    deleted: ['ev_deleted', 'text-muted border-edge'],
    scan_started: ['ev_scan', 'text-muted border-edge'],
    scan_finished: ['ev_scan', 'text-safe border-safe/40'],
    state_changed: ['ev_state_changed', 'text-pause border-pause/40'],
    service_started: ['ev_service_started', 'text-muted border-edge'],
    realtime_started: ['ev_realtime_started', 'text-safe border-safe/40'],
    process_blocked: ['ev_process_blocked', 'text-off border-off/40'],
    game_mode: ['ev_game_mode', 'text-pause border-pause/40'],
    signatures_updated: ['ev_signatures', 'text-active border-active/40'],
    signatures_update_failed: ['ev_signatures', 'text-off border-off/40'],
    feed_key_changed: ['ev_signatures', 'text-muted border-edge'],
    allowlist_removed: ['ev_allowlist_removed', 'text-pause border-pause/40'],
    behavior_suspect: ['ev_behavior', 'text-pause border-pause/40'],
    behavior_critical: ['ev_behavior', 'text-off border-off/40'],
    yara_reloaded: ['ev_yara', 'text-active border-active/40'],
    process_frozen: ['ev_frozen', 'text-active border-active/40'],
    process_frozen_pending: ['ev_frozen', 'text-off border-off/40'],
    process_resumed: ['ev_frozen', 'text-muted border-edge'],
    freeze_skipped: ['ev_frozen', 'text-muted border-edge'],
    freeze_failed: ['ev_frozen', 'text-off border-off/40'],
    shield_started: ['ev_shield', 'text-safe border-safe/40'],
    net_malicious: ['ev_network', 'text-off border-off/40'],
    net_suspect: ['ev_network', 'text-pause border-pause/40'],
    net_blocked: ['ev_network', 'text-active border-active/40'],
    net_unblocked: ['ev_network', 'text-muted border-edge'],
    net_iocs_updated: ['ev_network', 'text-safe border-safe/40'],
    net_iocs_update_failed: ['ev_network', 'text-off border-off/40'],
    wfp_error: ['ev_network', 'text-off border-off/40'],
    yara_rule_error: ['ev_yara', 'text-off border-off/40'],
  } as const
  const badge = (k: string): [string, string] =>
    k in kinds ? [t(kinds[k as keyof typeof kinds][0]), kinds[k as keyof typeof kinds][1]] : [k, 'text-muted border-edge']
</script>

<div class="mx-auto flex max-w-3xl flex-col gap-5">
  <div class="flex items-center justify-between">
    <h2 class="text-lg font-semibold tracking-wide">{t('logs_title')}</h2>
    <div class="flex gap-2">
      {#each ['csv', 'json'] as const as f (f)}
        <button
          type="button"
          onclick={() => exportAs(f)}
          class="rounded-lg border border-edge bg-surface px-3 py-1.5 text-xs transition hover:border-active hover:text-active focus-visible:outline-2 focus-visible:outline-active"
        >
          {t('export', { f: f.toUpperCase() })}
        </button>
      {/each}
    </div>
  </div>

  {#if notice}<p role="status" class="text-xs text-muted">{notice}</p>{/if}

  {#if entries === null}
    <p class="text-sm text-muted">{t('service_unreachable')}</p>
  {:else if entries.length === 0}
    <p class="text-sm text-muted">{t('no_events')}</p>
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
