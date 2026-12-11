<script lang="ts">
  import { getVersion } from '@tauri-apps/api/app'
  import { invoke } from '@tauri-apps/api/core'
  import { listen } from '@tauri-apps/api/event'
  import { onMount } from 'svelte'
  import Behavior from './lib/Behavior.svelte'
  import Network from './lib/Network.svelte'
  import Dashboard from './lib/Dashboard.svelte'
  import Logs from './lib/Logs.svelte'
  import Quarantine from './lib/Quarantine.svelte'
  import Scan from './lib/Scan.svelte'
  import { errorText, i18n, setLang, t, type Lang } from './lib/i18n.svelte'
  import { sleep } from './lib/api'
  import { refresh, service, startPolling } from './lib/service.svelte'

  type UpdateState =
    | { kind: 'idle' | 'checking' | 'installing' | 'no_release' }
    | { kind: 'downloading'; percent: number }
    | { kind: 'up_to_date' | 'ready'; version: string }
    | { kind: 'error'; message: string }
  type Prefs = { auto_update: boolean; autostart: boolean }

  type Page = 'dashboard' | 'scan' | 'behavior' | 'network' | 'quarantine' | 'logs'
  let page = $state<Page>('dashboard')
  let appVersion = $state('')
  let note = $state('')
  // Driven by the tray process (src-tauri/src/update.rs), which also checks in the background.
  let upd = $state<UpdateState>({ kind: 'idle' })
  let prefs = $state<Prefs | null>(null)

  onMount(() => {
    getVersion().then((v) => (appVersion = v)).catch(() => {})
    invoke<UpdateState>('update_state').then((s) => (upd = s)).catch(() => {})
    invoke<Prefs>('get_prefs').then((p) => (prefs = p)).catch(() => {})
    const unlisten = listen<UpdateState>('update-state', (e) => (upd = e.payload))
    const stop = startPolling()
    return () => {
      stop()
      unlisten.then((f) => f())
    }
  })

  const updBusy = $derived(upd.kind === 'checking' || upd.kind === 'downloading' || upd.kind === 'installing')
  const updLabel = $derived.by(() => {
    switch (upd.kind) {
      case 'checking':
        return t('update_searching')
      case 'downloading':
        return t('update_downloading', { p: upd.percent })
      case 'installing':
        return t('update_installing')
      case 'up_to_date':
        return t('update_latest', { v: upd.version })
      case 'no_release':
        return t('update_none_published')
      case 'error':
        return t('update_error')
      case 'ready':
        return t('update_install', { v: upd.version })
      default:
        return t('check_updates')
    }
  })

  async function checkUpdates() {
    note = ''
    await invoke('check_updates').catch((e) => (note = errorText(e)))
  }

  async function setPref(cmd: 'set_auto_update' | 'set_autostart', on: boolean) {
    note = ''
    try {
      prefs = await invoke<Prefs>(cmd, { on })
    } catch (e) {
      note = String(e)
    }
  }

  let restarting = $state(false)
  async function restartService() {
    note = ''
    restarting = true
    try {
      await invoke('restart_service')
      // The pipe comes back a moment after the service reports "running".
      for (let i = 0; i < 30; i++) {
        await refresh()
        if (service.link === 'online') break
        await sleep(500)
      }
      note = t(service.link === 'online' ? 'service_restarted' : 'service_restart_late')
    } catch (e) {
      note = errorText(e)
    } finally {
      restarting = false
    }
  }

  async function testNotification() {
    try {
      await invoke('test_notification', { title: t('test_notification_title'), body: t('test_notification_body') })
      note = t('test_notification_sent')
    } catch (e) {
      note = errorText(e)
    }
  }

  const langs: { id: Lang; label: string }[] = [
    { id: 'fr', label: 'FR' },
    { id: 'en', label: 'EN' },
  ]

  // Lucide-style 24px stroke icons.
  const nav = [
    { id: 'dashboard', label: 'nav_dashboard', icon: 'M12 3l7 3v6c0 4.5-3 7.6-7 9-4-1.4-7-4.5-7-9V6l7-3z' },
    { id: 'scan', label: 'nav_scan', icon: 'M11 4a7 7 0 1 0 0 14a7 7 0 0 0 0-14zM20 20l-4-4' },
    { id: 'behavior', label: 'nav_behavior', icon: 'M3 12h4l3-8 4 16 3-8h4' },
    {
      id: 'network',
      label: 'nav_network',
      icon: 'M12 3a9 9 0 1 0 0 18a9 9 0 0 0 0-18zM3 12h18M12 3c2.5 2.7 3.8 5.7 3.8 9s-1.3 6.3-3.8 9c-2.5-2.7-3.8-5.7-3.8-9S9.5 5.7 12 3z',
    },
    { id: 'quarantine', label: 'nav_quarantine', icon: 'M4 7h16v13H4zM9 7V4h6v3M9 12h6' },
    { id: 'logs', label: 'nav_logs', icon: 'M5 4h14v16H5zM9 9h6M9 13h6M9 17h3' },
  ] as const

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
  <nav class="flex w-56 shrink-0 flex-col gap-1 border-r border-edge bg-surface/40 p-4" aria-label={t('nav_label')}>
    <div class="mb-6 flex items-center gap-2 px-2 pt-1">
      <span class="size-2 rounded-full {dot} shadow-[0_0_8px_currentColor]"></span>
      <span class="text-sm font-semibold tracking-[0.35em]">AEGIDE</span>
    </div>
    {#if service.status?.game_mode.active}
      <p class="-mt-4 mb-4 px-2 text-[10px] font-semibold tracking-[0.3em] text-pause">{t('game_mode_badge')}</p>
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
        {t(item.label)}
      </button>
    {/each}

    <div class="mt-auto flex flex-col gap-2 px-2 font-mono text-[11px] text-muted">
      <p>
        {#if service.link === 'online'}
          {t('service_version', { v: service.status?.version ?? '' })}
        {:else}
          {t('service_offline')}
        {/if}
        <span class="block">{t('ui_version', { v: appVersion })}</span>
      </p>
      <div class="flex items-center gap-2 font-sans" role="group" aria-label={t('language')}>
        <span>{t('language')}</span>
        {#each langs as l (l.id)}
          <button
            type="button"
            aria-pressed={i18n.lang === l.id}
            onclick={() => setLang(l.id)}
            class="rounded border border-edge px-1.5 py-0.5 text-[10px] transition hover:text-text focus-visible:outline-2 focus-visible:outline-active aria-pressed:border-active aria-pressed:text-active"
          >
            {l.label}
          </button>
        {/each}
      </div>
      <button
        type="button"
        disabled={updBusy}
        onclick={checkUpdates}
        aria-live="polite"
        title={upd.kind === 'error' ? upd.message : undefined}
        class="rounded-lg border border-edge px-2 py-1.5 text-left font-sans text-xs text-text tabular-nums transition enabled:hover:border-active enabled:hover:text-active focus-visible:outline-2 focus-visible:outline-active disabled:opacity-50"
      >
        {updLabel}
      </button>
      <button
        type="button"
        disabled={restarting}
        onclick={restartService}
        class="flex items-center gap-1.5 rounded-lg border border-edge px-2 py-1.5 text-left font-sans text-xs text-text transition enabled:hover:border-pause enabled:hover:text-pause focus-visible:outline-2 focus-visible:outline-pause disabled:opacity-50"
      >
        {restarting ? t('service_restarting') : t('restart_service')}
        <svg class="size-3 opacity-60" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
          <rect x="5" y="11" width="14" height="10" rx="2" /><path d="M8 11V7a4 4 0 0 1 8 0v4" />
        </svg>
        <span class="sr-only">{t('admin_hint')}</span>
      </button>
      {#if prefs}
        {#each [{ cmd: 'set_auto_update', label: 'auto_updates', on: prefs.auto_update }, { cmd: 'set_autostart', label: 'autostart', on: prefs.autostart }] as const as p (p.cmd)}
          <label class="flex cursor-pointer items-center gap-2 font-sans text-[11px] text-muted hover:text-text">
            <input
              type="checkbox"
              checked={p.on}
              onchange={(e) => setPref(p.cmd, e.currentTarget.checked)}
              class="accent-(--color-active) focus-visible:outline-2 focus-visible:outline-active"
            />
            {t(p.label)}
          </label>
        {/each}
      {/if}
      <button
        type="button"
        onclick={testNotification}
        class="text-left font-sans text-[11px] text-muted underline-offset-2 transition hover:text-text hover:underline focus-visible:outline-2 focus-visible:outline-active"
      >
        {t('test_notification')}
      </button>
      {#if note}<p aria-live="polite">{note}</p>{/if}
    </div>
  </nav>

  <main class="min-w-0 flex-1 overflow-y-auto p-8">
    {#if page === 'dashboard'}
      <Dashboard />
    {:else if page === 'scan'}
      <Scan />
    {:else if page === 'behavior'}
      <Behavior />
    {:else if page === 'network'}
      <Network />
    {:else if page === 'quarantine'}
      <Quarantine />
    {:else}
      <Logs />
    {/if}
  </main>
</div>
