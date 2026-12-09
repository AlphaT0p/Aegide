<script lang="ts">
  import { open } from '@tauri-apps/plugin-dialog'
  import { onMount } from 'svelte'
  import { asError, rpc, scanLabel, shortPath, sleep, type ScanKind, type ScanStatus } from './api'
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
      notice = asError(e).message
    }
  }

  async function pick(directory: boolean) {
    const path = await open({ directory, multiple: false, title: directory ? 'Dossier à analyser' : 'Fichier à analyser' })
    if (typeof path === 'string') await start({ kind: 'custom', path })
  }

  async function cancel() {
    try {
      scan = await rpc<ScanStatus>('cancel_scan')
    } catch (e) {
      notice = asError(e).message
    }
  }

  const modes = [
    { kind: { kind: 'quick' } as ScanKind, title: 'Scan rapide', desc: 'Téléchargements, Bureau, Temp, démarrage' },
    { kind: { kind: 'full' } as ScanKind, title: 'Scan complet', desc: 'Tout le disque système' },
  ]

  const outcomeText = { completed: 'terminé', cancelled: 'annulé', failed: 'échoué' }
</script>

<div class="mx-auto flex max-w-3xl flex-col gap-6">
  <h2 class="text-lg font-semibold tracking-wide">Analyse</h2>

  <section class="grid grid-cols-3 gap-3">
    {#each modes as m (m.title)}
      <button
        type="button"
        {disabled}
        onclick={() => start(m.kind)}
        class="rounded-xl border border-edge bg-surface p-4 text-left transition duration-200 enabled:hover:border-active enabled:hover:shadow-[0_0_18px_-8px_var(--color-active)] focus-visible:outline-2 focus-visible:outline-active disabled:cursor-not-allowed disabled:opacity-40"
      >
        <span class="block text-sm font-semibold text-active">{m.title}</span>
        <span class="mt-1 block text-xs text-muted">{m.desc}</span>
      </button>
    {/each}
    <div class="rounded-xl border border-edge bg-surface p-4" class:opacity-40={disabled}>
      <span class="block text-sm font-semibold text-active">Personnalisé</span>
      <div class="mt-2 flex gap-2">
        {#each [['Dossier…', true], ['Fichier…', false]] as [label, dir] (label)}
          <button
            type="button"
            {disabled}
            onclick={() => pick(dir as boolean)}
            class="flex-1 rounded-lg border border-edge px-2 py-1.5 text-xs transition enabled:hover:border-active enabled:hover:text-active focus-visible:outline-2 focus-visible:outline-active disabled:cursor-not-allowed"
          >
            {label}
          </button>
        {/each}
      </div>
    </div>
  </section>

  {#if service.status?.state === 'disabled'}
    <p class="text-xs text-off">La protection est désactivée : réactivez-la pour lancer un scan.</p>
  {/if}
  {#if notice}<p role="alert" class="text-xs text-off">{notice}</p>{/if}

  {#if scan && (scan.running || scan.outcome)}
    <section class="flex flex-col gap-4 rounded-xl border border-edge bg-surface p-5" aria-live="polite">
      <div class="flex items-center justify-between">
        <h3 class="text-sm font-semibold">
          Scan {scanLabel(scan.kind)}
          {scan.suspended ? 'en pause (Mode Jeu)' : scan.running ? 'en cours' : outcomeText[scan.outcome ?? 'completed']}
        </h3>
        {#if running}
          <button
            type="button"
            onclick={cancel}
            class="rounded-lg border border-edge px-3 py-1 text-xs transition hover:border-off hover:text-off focus-visible:outline-2 focus-visible:outline-off"
          >
            Annuler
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
        <div><dt class="text-muted">Progression</dt><dd class="text-base text-text">{Math.floor(scan.progress * 100)} %</dd></div>
        <div><dt class="text-muted">Fichiers</dt><dd class="text-base text-text">{scan.files_scanned.toLocaleString('fr-FR')}</dd></div>
        <div><dt class="text-muted">Depuis le cache</dt><dd class="text-base text-text">{scan.files_from_cache.toLocaleString('fr-FR')}</dd></div>
        <div>
          <dt class="text-muted">Menaces</dt>
          <dd class="text-base {scan.threats.length ? 'text-off' : 'text-safe'}">{scan.threats.length}</dd>
        </div>
      </dl>

      {#if scan.current_file}
        <p class="truncate font-mono text-[11px] text-muted" title={scan.current_file}>{shortPath(scan.current_file, 96)}</p>
      {/if}
      {#if scan.files_skipped}
        <p class="text-[11px] text-muted">{scan.files_skipped} fichier(s) ignoré(s) : verrouillés, accès refusé ou plus de 128 Mo.</p>
      {/if}
      {#if scan.error}<p class="text-xs text-off">{scan.error}</p>{/if}

      {#if scan.threats.length}
        <ul class="flex flex-col gap-2">
          {#each scan.threats as t (t.path + t.sha256)}
            <li class="rounded-lg border border-off/40 bg-off/5 px-3 py-2 text-xs">
              <span class="font-semibold text-off">{t.name}</span>
              <span class="ml-2 font-mono text-muted" title={t.path}>{shortPath(t.path)}</span>
              <span class="mt-1 block {t.quarantine_id ? 'text-safe' : 'text-pause'}">
                {t.quarantine_id ? 'Mis en quarantaine' : `Non isolé : ${t.error}`}
              </span>
            </li>
          {/each}
        </ul>
      {/if}
    </section>
  {/if}
</div>
