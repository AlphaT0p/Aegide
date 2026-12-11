<script lang="ts">
  import { formatDate, formatNumber, rpc, type GameModeSetting, type Target } from './api'
  import { errorText, t } from './i18n.svelte'
  import { refresh, service } from './service.svelte'

  let busy = $state(false)
  let notice = $state('')

  async function apply(target: Target) {
    busy = true
    notice = ''
    try {
      await rpc('set_state', target)
      service.pausedFor = target.state === 'paused' ? target.minutes : null
      await refresh()
    } catch (e) {
      notice = errorText(e)
    } finally {
      busy = false
    }
  }

  async function setGameMode(mode: GameModeSetting) {
    notice = ''
    try {
      await rpc('set_game_mode', { mode })
      await refresh()
    } catch (e) {
      notice = errorText(e)
    }
  }

  let updating = $state(false)
  async function updateSignatures() {
    notice = ''
    updating = true
    try {
      await rpc('update_signatures')
      await refresh()
    } catch (e) {
      notice = errorText(e)
    } finally {
      setTimeout(() => (updating = false), 2000)
    }
  }

  const gameModes = [
    { mode: 'auto', label: 'game_auto' },
    { mode: 'on', label: 'game_on' },
    { mode: 'off', label: 'game_off' },
  ] as const

  const clock = (s: number) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`

  const look = $derived.by(() => {
    const status = service.status
    if (service.link === 'connecting') return { accent: 'var(--color-muted)', title: t('connecting'), sub: '' }
    if (!status) return { accent: 'var(--color-muted)', title: t('service_stopped'), sub: t('service_stopped_sub') }
    if (status.emergency_off) return { accent: 'var(--color-off)', title: t('emergency_title'), sub: t('emergency_sub') }
    switch (status.state) {
      case 'active':
        return {
          accent: 'var(--color-active)',
          title: t('protected'),
          sub: t('signatures_loaded', { n: formatNumber(status.signatures) }),
        }
      case 'paused':
        return {
          accent: 'var(--color-pause)',
          title: t('paused'),
          sub: t('resumes_in', { t: clock(status.pause_remaining_secs ?? 0) }),
        }
      case 'disabled':
        return { accent: 'var(--color-off)', title: t('disabled'), sub: t('disabled_sub') }
    }
  })

  const actions = [
    { label: 'action_active', target: { state: 'active' }, color: 'var(--color-active)', admin: false },
    { label: 'action_pause15', target: { state: 'paused', minutes: 15 }, color: 'var(--color-pause)', admin: true },
    { label: 'action_pause60', target: { state: 'paused', minutes: 60 }, color: 'var(--color-pause)', admin: true },
    { label: 'action_disable', target: { state: 'disabled' }, color: 'var(--color-off)', admin: true },
  ] as const satisfies readonly { label: string; target: Target; color: string; admin: boolean }[]

  const pressed = (t: Target) =>
    !!service.status &&
    service.status.state === t.state &&
    (t.state !== 'paused' || t.minutes === service.pausedFor)
</script>

<div class="mx-auto flex h-full max-w-md flex-col gap-6" style="--accent: {look.accent}">
  <section aria-live="polite" class="flex flex-1 flex-col items-center justify-center gap-6">
    <div class="relative grid size-48 place-items-center">
      <div
        class="absolute inset-0 rounded-full border-2 border-(--accent) shadow-[0_0_44px_-6px_var(--accent),inset_0_0_32px_-14px_var(--accent)] transition-colors duration-500 motion-safe:animate-breathe"
      ></div>
      <div class="absolute inset-5 rounded-full border border-edge bg-surface/60"></div>
      <svg
        class="relative size-16 text-(--accent) drop-shadow-[0_0_10px_var(--accent)] transition-colors duration-500"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        stroke-width="1.6"
        stroke-linecap="round"
        stroke-linejoin="round"
        aria-hidden="true"
      >
        <path d="M12 3l7 3v6c0 4.5-3 7.6-7 9-4-1.4-7-4.5-7-9V6l7-3z" />
        {#if service.status?.state === 'active' && !service.status.emergency_off}
          <path d="M9 12l2 2 4-4" />
        {:else if service.status?.state === 'paused'}
          <path d="M10 9.5v5M14 9.5v5" />
        {:else if service.status}
          <path d="M9.5 9.5l5 5M14.5 9.5l-5 5" />
        {/if}
      </svg>
    </div>
    <div class="text-center">
      <h1 class="text-3xl font-semibold uppercase tracking-widest text-(--accent) transition-colors duration-500">
        {look.title}
      </h1>
      <p class="mt-1 font-mono text-sm text-muted tabular-nums">{look.sub}</p>
      {#if service.status?.state === 'active' && !service.status.emergency_off}
        <p class="mt-1 text-xs text-safe">{t('realtime_on')}</p>
      {/if}
      {#if service.status?.game_mode.active}
        <p
          class="mt-3 inline-flex items-center gap-2 rounded-full border border-pause/60 bg-pause/10 px-3 py-1 text-xs font-semibold tracking-[0.25em] text-pause shadow-[0_0_16px_-6px_var(--color-pause)]"
        >
          {t('game_mode_badge')}
          <span class="font-normal tracking-normal text-muted">{service.status.game_mode.reason}</span>
        </p>
      {/if}
    </div>
  </section>

  {#if service.link === 'offline'}
    <p class="rounded-xl border border-edge bg-surface px-4 py-3 text-xs leading-relaxed text-muted">
      {t('offline_help', { console: 'aegide-service --console', install: 'aegide-service --install' })}
      {#if service.linkError}<span class="mt-1 block text-off">{service.linkError}</span>{/if}
    </p>
  {/if}

  {#if service.status && !service.status.feed_configured}
    <p class="rounded-xl border border-pause/50 bg-pause/10 px-4 py-3 text-xs leading-relaxed text-pause" role="note">
      {t('key_banner', { cmd: 'aegide-service --set-feed-key <KEY>' })}
    </p>
  {/if}

  <section class="grid grid-cols-2 gap-3" aria-label={t('state_label')}>
    {#each actions as a (a.label)}
      <button
        type="button"
        style="--btn: {a.color}"
        disabled={!service.status || busy || service.status.emergency_off}
        aria-pressed={pressed(a.target)}
        onclick={() => apply(a.target)}
        class="flex items-center justify-center gap-1.5 rounded-xl border border-edge bg-surface px-4 py-3 text-sm font-medium transition duration-200
          enabled:hover:border-(--btn) enabled:hover:text-(--btn) enabled:active:scale-[0.98]
          focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-(--btn)
          aria-pressed:border-(--btn) aria-pressed:bg-(--btn)/10 aria-pressed:text-(--btn) aria-pressed:shadow-[0_0_18px_-6px_var(--btn)]
          disabled:cursor-not-allowed disabled:opacity-40"
      >
        {t(a.label)}
        {#if a.admin}
          <svg class="size-3 opacity-60" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
            <rect x="5" y="11" width="14" height="10" rx="2" /><path d="M8 11V7a4 4 0 0 1 8 0v4" />
          </svg>
          <span class="sr-only">{t('admin_hint')}</span>
        {/if}
      </button>
    {/each}
  </section>

  {#if service.status}
    {@const st = service.status}
    <section class="grid grid-cols-2 gap-3 text-xs">
      <div class="rounded-xl border border-edge bg-surface p-3">
        <p class="text-muted">{t('game_mode')}</p>
        <div class="mt-2 flex gap-1" role="group" aria-label={t('game_mode')}>
          {#each gameModes as g (g.mode)}
            <button
              type="button"
              aria-pressed={st.game_mode.setting === g.mode}
              onclick={() => setGameMode(g.mode)}
              class="flex-1 rounded-md border border-edge px-2 py-1 transition hover:border-pause hover:text-pause focus-visible:outline-2 focus-visible:outline-pause aria-pressed:border-pause aria-pressed:bg-pause/10 aria-pressed:text-pause"
            >
              {t(g.label)}
            </button>
          {/each}
        </div>
      </div>
      <div class="rounded-xl border border-edge bg-surface p-3">
        <div class="flex items-center justify-between">
          <p class="text-muted">{t('signatures')}</p>
          <button
            type="button"
            disabled={st.signatures_updating || updating}
            onclick={updateSignatures}
            class="rounded-md border border-edge px-2 py-0.5 transition enabled:hover:border-active enabled:hover:text-active focus-visible:outline-2 focus-visible:outline-active disabled:opacity-40"
          >
            {st.signatures_updating || updating ? t('updating') : st.feed_sources?.some((source) => source.error) ? t('feed_retry') : t('update_now')}
          </button>
        </div>
        <p class="mt-1 font-mono text-sm tabular-nums">{formatNumber(st.signatures)}</p>
        <p class="text-[11px] text-active">{t('yara_rules', { n: formatNumber(st.yara_rules) })}</p>
        {#if st.feed_sources?.length}
          {@const failed = st.feed_sources.some((source) => source.enabled && source.error)}
          {@const partial = failed && st.feed_sources.some((source) => source.enabled && !source.error && source.updated_at !== null)}
          {#if failed}
            <p class={partial ? 'mt-2 text-orange-400' : 'mt-2 text-off'} role="status">
              {partial ? t('feed_partial') : t('feed_failed')}
            </p>
          {/if}
          <dl class="mt-2 space-y-1 text-[11px]">
            {#each st.feed_sources as source (source.name)}
              <div class="flex flex-wrap justify-between gap-x-2">
                <dt>{source.name}</dt>
                <dd class="text-muted">
                  {#if !source.enabled}
                    {t('feed_key_required')}
                  {:else if source.updating}
                    {t('updating')}
                  {:else if source.error}
                    <span class={partial ? 'text-orange-400' : 'text-off'}>{t(`feed_error_${source.error}`)}</span>
                    {#if source.updated_at !== null}
                      <span class="block">{t('feed_last_success', { d: formatDate(source.updated_at) })}</span>
                    {/if}
                  {:else if source.updated_at !== null}
                    {t('feed_updated', { d: formatDate(source.updated_at) })}
                  {:else}
                    {t('feed_never')}
                  {/if}
                </dd>
              </div>
            {/each}
          </dl>
        {:else}
          <p class="text-[11px] text-muted">
            {#if !st.feed_configured && st.net_feed_updated_at}
              {t('feed_public_only', { d: formatDate(st.net_feed_updated_at) })}
            {:else if !st.feed_configured}
              {t('feed_missing_key')}
            {:else if st.signatures_updated_at}
              {t('feed_updated', { d: formatDate(st.signatures_updated_at) })}
            {:else}
              {t('feed_never')}
            {/if}
          </p>
          {#if st.feed_error}<p class="text-[11px] text-off">{st.feed_error}</p>{/if}
        {/if}
      </div>
      <div class="col-span-2 flex items-center justify-between rounded-xl border border-edge bg-surface p-3">
        <p class="text-muted">{t('shield')}</p>
        {#if st.ransomware_shield && st.state === 'active'}
          <p class="text-safe">{t('shield_on', { n: st.canaries })}</p>
        {:else}
          <p class="text-off">{t('shield_off')}</p>
        {/if}
      </div>
      <div class="col-span-2 flex items-center justify-between rounded-xl border border-edge bg-surface p-3">
        <p class="text-muted">{t('net_card')}</p>
        <p class="font-mono text-xs tabular-nums {st.net_rules ? 'text-off' : 'text-muted'}">
          {t('net_card_value', { r: formatNumber(st.net_rules), i: formatNumber(st.net_indicators) })}
        </p>
      </div>
    </section>
  {/if}

  <footer class="min-h-10 text-center text-xs">
    {#if notice}
      <p role="alert" class="text-off">{notice}</p>
    {:else}
      <p class="text-muted">{t('admin_footer')}</p>
    {/if}
  </footer>
</div>
