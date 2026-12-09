<script lang="ts">
  import { open } from '@tauri-apps/plugin-dialog'
  import { onMount } from 'svelte'
  import { formatNumber, rpc, scanLabel, shortPath, sleep, type ScanKind, type ScanStatus } from './api'
  import { errorText, t } from './i18n.svelte'
  import { service } from './service.svelte'

  let scan = $state<ScanStatus | null>(null)
  let notice = $state('')

  onMount(() => {
    let alive = true
    ;(async () => {
      while (alive) {
        try {
          scan = await rpc<ScanStatus>('get_scan_status')
        } catch {
          scan = null
        }
        await sleep(scan?.running ? 400 : 1500)
      }
    })()
    return () => (alive = false)
  })

  const running = $derived(!!scan?.running)
  const disabled = $derived(!service.status || service.status.state === 'disabled' || running)

  async function start(kind: ScanKind) {
    notice = ''
    try {
      scan = await rpc<ScanStatus>('start_scan', kind)
    } catch (e) {
      notice = errorText(e)
    }
  }

  async function pick(directory: boolean) {
    const path = await open({ directory, multiple: false, title: directory ? t('pick_folder_title') : t('pick_file_title') })
    if (typeof path === 'string') await start({ kind: 'custom', path })
  }

  async function cancel() {
    try {
      scan = await rpc<ScanStatus>('cancel_scan')
    } catch (e) {
      notice = errorText(e)
    }
  }

  const modes = [
    { kind: { kind: 'quick' } as ScanKind, title: 'scan_quick', desc: 'scan_quick_desc' },
    { kind: { kind: 'full' } as ScanKind, title: 'scan_full', desc: 'scan_full_desc' },
  ] as const

  const outcomeKey = { completed: 'outcome_completed', cancelled: 'outcome_cancelled', failed: 'outcome_failed' } as const
</script>

<div class="mx-auto flex max-w-3xl flex-col gap-6">
  <h2 class="text-lg font-semibold tracking-wide">{t('scan_title')}</h2>

  <section class="grid grid-cols-3 gap-3">
    {#each modes as m (m.title)}
      <button
        type="button"
        {disabled}
        onclick={() => start(m.kind)}
        class="rounded-xl border border-edge bg-surface p-4 text-left transition duration-200 enabled:hover:border-active enabled:hover:shadow-[0_0_18px_-8px_var(--color-active)] focus-visible:outline-2 focus-visible:outline-active disabled:cursor-not-allowed disabled:opacity-40"
      >
        <span class="block text-sm font-semibold text-active">{t(m.title)}</span>
        <span class="mt-1 block text-xs text-muted">{t(m.desc)}</span>
      </button>
    {/each}
    <div class="rounded-xl border border-edge bg-surface p-4" class:opacity-40={disabled}>
      <span class="block text-sm font-semibold text-active">{t('scan_custom')}</span>
      <div class="mt-2 flex gap-2">
        {#each [['pick_folder', true], ['pick_file', false]] as const as [label, dir] (label)}
          <button
            type="button"
            {disabled}
            onclick={() => pick(dir)}
            class="flex-1 rounded-lg border border-edge px-2 py-1.5 text-xs transition enabled:hover:border-active enabled:hover:text-active focus-visible:outline-2 focus-visible:outline-active disabled:cursor-not-allowed"
          >
            {t(label)}
          </button>
        {/each}
      </div>
    </div>
  </section>

  {#if service.status?.state === 'disabled'}
    <p class="text-xs text-off">{t('scan_disabled')}</p>
  {/if}
  {#if notice}<p role="alert" class="text-xs text-off">{notice}</p>{/if}

  {#if scan && (scan.running || scan.outcome)}
    <section class="flex flex-col gap-4 rounded-xl border border-edge bg-surface p-5" aria-live="polite">
      <div class="flex items-center justify-between">
        <h3 class="text-sm font-semibold">
          {scanLabel(scan.kind)}
          {scan.suspended ? t('scan_suspended') : scan.running ? t('scan_running') : t(outcomeKey[scan.outcome ?? 'completed'])}
        </h3>
        {#if running}
          <button
            type="button"
            onclick={cancel}
            class="rounded-lg border border-edge px-3 py-1 text-xs transition hover:border-off hover:text-off focus-visible:outline-2 focus-visible:outline-off"
          >
            {t('cancel')}
          </button>
        {/if}
      </div>

      <div
        class="h-2 overflow-hidden rounded-full bg-edge"
        role="progressbar"
        aria-valuemin="0"
        aria-valuemax="100"
        aria-valuenow={Math.round(scan.progress * 100)}
      >
        <div
          class="h-full rounded-full transition-[width] duration-500 ease-linear {scan.threats.length
            ? 'bg-off shadow-[0_0_12px_var(--color-off)]'
            : 'bg-active shadow-[0_0_12px_var(--color-active)]'}"
          style="width: {Math.max(2, scan.progress * 100)}%"
        ></div>
      </div>

      <dl class="grid grid-cols-4 gap-3 font-mono text-xs tabular-nums">
        <div><dt class="text-muted">{t('progress')}</dt><dd class="text-base text-text">{Math.floor(scan.progress * 100)} %</dd></div>
        <div><dt class="text-muted">{t('files')}</dt><dd class="text-base text-text">{formatNumber(scan.files_scanned)}</dd></div>
        <div><dt class="text-muted">{t('from_cache')}</dt><dd class="text-base text-text">{formatNumber(scan.files_from_cache)}</dd></div>
        <div>
          <dt class="text-muted">{t('threats')}</dt>
          <dd class="text-base {scan.threats.length ? 'text-off' : 'text-safe'}">{scan.threats.length}</dd>
        </div>
      </dl>

      {#if scan.current_file}
        <p class="truncate font-mono text-[11px] text-muted" title={scan.current_file}>{shortPath(scan.current_file, 96)}</p>
      {/if}
      {#if scan.files_skipped}
        <p class="text-[11px] text-muted">{t('files_skipped', { n: scan.files_skipped })}</p>
      {/if}
      {#if scan.error}<p class="text-xs text-off">{scan.error}</p>{/if}

      {#if scan.threats.length}
        <ul class="flex flex-col gap-2">
          {#each scan.threats as th (th.path + th.sha256)}
            <li class="rounded-lg border border-off/40 bg-off/5 px-3 py-2 text-xs">
              <span class="font-semibold text-off">{th.name}</span>
              <span class="ml-2 font-mono text-muted" title={th.path}>{shortPath(th.path)}</span>
              <span class="mt-1 block {th.quarantine_id ? 'text-safe' : 'text-pause'}">
                {th.quarantine_id ? t('quarantined_ok') : t('not_isolated', { e: th.error ?? '' })}
              </span>
            </li>
          {/each}
        </ul>
      {/if}
    </section>
  {/if}
</div>
