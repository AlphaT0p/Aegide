<script lang="ts">
  import { getVersion } from '@tauri-apps/api/app'
  import { ask } from '@tauri-apps/plugin-dialog'
  import { relaunch } from '@tauri-apps/plugin-process'
  import { check } from '@tauri-apps/plugin-updater'
  import { onMount } from 'svelte'
  import Dashboard from './lib/Dashboard.svelte'
  import Logs from './lib/Logs.svelte'
  import Quarantine from './lib/Quarantine.svelte'
  import Scan from './lib/Scan.svelte'
  import { service, startPolling } from './lib/service.svelte'

  type Page = 'dashboard' | 'scan' | 'quarantine' | 'logs'
  let page = $state<Page>('dashboard')
  let appVersion = $state('')
  let update = $state({ busy: false, msg: '' })

  onMount(() => {
    getVersion().then((v) => (appVersion = v)).catch(() => {})
    return startPolling()
  })

  async function checkUpdates() {
    update = { busy: true, msg: 'Recherche…' }
    try {
      const u = await check()
      if (!u) {
        update = { busy: false, msg: `Déjà à jour (v${appVersion})` }
        return
      }
      const ok = await ask(`La version ${u.version} est disponible. La télécharger et l'installer maintenant ?`, {
        title: 'Mise à jour Aegide',
        kind: 'info',
      })
      if (!ok) {
        update = { busy: false, msg: `v${u.version} disponible` }
        return
      }
      update = { busy: true, msg: 'Téléchargement…' }
      await u.downloadAndInstall()
      await relaunch()
    } catch (e) {
      // tauri-plugin-updater: HTTP 404 on latest.json gives ReleaseNotFound
      // ("Could not fetch a valid release JSON"); other errors are network/TLS/signature.
      const text = String(e)
      update = text.includes('valid release JSON')
        ? { busy: false, msg: 'Aucune release publiée pour le moment' }
        : { busy: false, msg: `Erreur réseau : ${text}` }
    }
  }

  // Lucide-style 24px stroke icons.
  const nav: { id: Page; label: string; icon: string }[] = [
    { id: 'dashboard', label: 'Tableau de bord', icon: 'M12 3l7 3v6c0 4.5-3 7.6-7 9-4-1.4-7-4.5-7-9V6l7-3z' },
    { id: 'scan', label: 'Scan', icon: 'M11 4a7 7 0 1 0 0 14a7 7 0 0 0 0-14zM20 20l-4-4' },
    { id: 'quarantine', label: 'Quarantaine', icon: 'M4 7h16v13H4zM9 7V4h6v3M9 12h6' },
    { id: 'logs', label: 'Journaux', icon: 'M5 4h14v16H5zM9 9h6M9 13h6M9 17h3' },
  ]

  const dot = $derived(
    service.link !== 'online'
      ? 'bg-off'
      : service.status?.state === 'active'
        ? 'bg-safe'
        : service.status?.state === 'paused'
          ? 'bg-pause'
          : 'bg-off',
  )
</script>

<div class="flex h-full">
  <nav class="flex w-56 shrink-0 flex-col gap-1 border-r border-edge bg-surface/40 p-4" aria-label="Navigation principale">
    <div class="mb-6 flex items-center gap-2 px-2 pt-1">
      <span class="size-2 rounded-full {dot} shadow-[0_0_8px_currentColor]"></span>
      <span class="text-sm font-semibold tracking-[0.35em]">AEGIDE</span>
    </div>
    {#if service.status?.game_mode.active}
      <p class="-mt-4 mb-4 px-2 text-[10px] font-semibold tracking-[0.3em] text-pause">MODE JEU</p>
    {/if}

    {#each nav as item (item.id)}
      <button
        type="button"
        aria-current={page === item.id ? 'page' : undefined}
        onclick={() => (page = item.id)}
        class="group relative flex items-center gap-3 rounded-lg px-3 py-2 text-left text-sm text-muted transition duration-200
          hover:bg-surface hover:text-text focus-visible:outline-2 focus-visible:outline-active
          aria-[current=page]:bg-surface aria-[current=page]:text-text"
      >
        <span
          class="absolute inset-y-2 left-0 w-0.5 rounded-full bg-active opacity-0 shadow-[0_0_8px_var(--color-active)] transition-opacity group-aria-[current=page]:opacity-100"
        ></span>
        <svg class="size-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d={item.icon} />
        </svg>
        {item.label}
      </button>
    {/each}

    <div class="mt-auto flex flex-col gap-2 px-2 font-mono text-[11px] text-muted">
      <p>
        {#if service.link === 'online'}
          Service v{service.status?.version}
        {:else}
          Service hors ligne
        {/if}
        <span class="block">Interface v{appVersion}</span>
      </p>
      <button
        type="button"
        disabled={update.busy}
        onclick={checkUpdates}
        class="rounded-lg border border-edge px-2 py-1.5 text-left font-sans text-xs text-text transition enabled:hover:border-active enabled:hover:text-active focus-visible:outline-2 focus-visible:outline-active disabled:opacity-50"
      >
        Vérifier les mises à jour
      </button>
      {#if update.msg}<p aria-live="polite">{update.msg}</p>{/if}
    </div>
  </nav>

  <main class="min-w-0 flex-1 overflow-y-auto p-8">
    {#if page === 'dashboard'}
      <Dashboard />
    {:else if page === 'scan'}
      <Scan />
    {:else if page === 'quarantine'}
      <Quarantine />
    {:else}
      <Logs />
    {/if}
  </main>
</div>
