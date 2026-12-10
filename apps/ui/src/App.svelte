<script lang="ts">
  import { getVersion } from '@tauri-apps/api/app'
  import { invoke } from '@tauri-apps/api/core'
  import { ask } from '@tauri-apps/plugin-dialog'
  import { relaunch } from '@tauri-apps/plugin-process'
  import { check } from '@tauri-apps/plugin-updater'
  import { onMount } from 'svelte'
  import Behavior from './lib/Behavior.svelte'
  import Network from './lib/Network.svelte'
  import Dashboard from './lib/Dashboard.svelte'
  import Logs from './lib/Logs.svelte'
  import Quarantine from './lib/Quarantine.svelte'
  import Scan from './lib/Scan.svelte'
  import { errorText, i18n, setLang, t, type Lang } from './lib/i18n.svelte'
  import { service, startPolling } from './lib/service.svelte'

  type Page = 'dashboard' | 'scan' | 'behavior' | 'network' | 'quarantine' | 'logs'
  let page = $state<Page>('dashboard')
  let appVersion = $state('')
  let update = $state({ busy: false, msg: '' })

  onMount(() => {
    getVersion().then((v) => (appVersion = v)).catch(() => {})
    return startPolling()
  })

  async function checkUpdates() {
    update = { busy: true, msg: t('update_searching') }
    try {
      const u = await check()
      if (!u) {
        update = { busy: false, msg: t('update_latest', { v: appVersion }) }
        return
      }
      const ok = await ask(t('update_ask', { v: u.version }), { title: t('update_title'), kind: 'info' })
      if (!ok) {
        update = { busy: false, msg: t('update_available', { v: u.version }) }
        return
      }
      update = { busy: true, msg: t('update_downloading') }
      await u.downloadAndInstall()
      await relaunch()
    } catch (e) {
      // tauri-plugin-updater: HTTP 404 on latest.json gives ReleaseNotFound
      // ("Could not fetch a valid release JSON"); other errors are network/TLS/signature.
      const text = String(e)
      update = text.includes('valid release JSON')
        ? { busy: false, msg: t('update_none_published') }
        : { busy: false, msg: t('update_network_error', { e: text }) }
    }
  }

  async function testNotification() {
    try {
      await invoke('test_notification', { title: t('test_notification_title'), body: t('test_notification_body') })
      update = { busy: false, msg: t('test_notification_sent') }
    } catch (e) {
      update = { busy: false, msg: errorText(e) }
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
        disabled={update.busy}
        onclick={checkUpdates}
        class="rounded-lg border border-edge px-2 py-1.5 text-left font-sans text-xs text-text transition enabled:hover:border-active enabled:hover:text-active focus-visible:outline-2 focus-visible:outline-active disabled:opacity-50"
      >
        {t('check_updates')}
      </button>
      <button
        type="button"
        onclick={testNotification}
        class="text-left font-sans text-[11px] text-muted underline-offset-2 transition hover:text-text hover:underline focus-visible:outline-2 focus-visible:outline-active"
      >
        {t('test_notification')}
      </button>
      {#if update.msg}<p aria-live="polite">{update.msg}</p>{/if}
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
