<script lang="ts">
  import { asError, formatDate, rpc, type GameModeSetting, type Target } from './api'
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
      notice = asError(e).message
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
      notice = asError(e).message
    }
  }

  let updating = $state(false)
  async function updateSignatures() {
    notice = ''
    updating = true
    try {
      await rpc('update_signatures')
    } catch (e) {
      notice = asError(e).message
    } finally {
      setTimeout(() => (updating = false), 2000)
    }
  }

  const gameModes: { mode: GameModeSetting; label: string }[] = [
    { mode: 'auto', label: 'Auto' },
    { mode: 'on', label: 'Forcé' },
    { mode: 'off', label: 'Jamais' },
  ]

  const clock = (s: number) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`

  const look = $derived.by(() => {
    const status = service.status
    if (service.link === 'connecting') return { accent: 'var(--color-muted)', title: 'Connexion…', sub: '' }
    if (!status) return { accent: 'var(--color-muted)', title: 'Service arrêté', sub: 'Le moteur Aegide ne répond pas' }
    if (status.emergency_off)
      return { accent: 'var(--color-off)', title: 'Coupure d’urgence', sub: 'Désactivé par le registre au démarrage' }
    switch (status.state) {
      case 'active':
        return { accent: 'var(--color-active)', title: 'Protégé', sub: `${status.signatures} signatures chargées` }
      case 'paused':
        return {
          accent: 'var(--color-pause)',
          title: 'En pause',
          sub: `Reprise automatique dans ${clock(status.pause_remaining_secs ?? 0)}`,
        }
      case 'disabled':
        return { accent: 'var(--color-off)', title: 'Désactivé', sub: 'Aucune surveillance en cours' }
    }
  })

  const actions: { label: string; target: Target; color: string; admin: boolean }[] = [
    { label: 'Actif', target: { state: 'active' }, color: 'var(--color-active)', admin: false },
    { label: 'Pause 15 min', target: { state: 'paused', minutes: 15 }, color: 'var(--color-pause)', admin: true },
    { label: 'Pause 1 h', target: { state: 'paused', minutes: 60 }, color: 'var(--color-pause)', admin: true },
    { label: 'Désactiver', target: { state: 'disabled' }, color: 'var(--color-off)', admin: true },
  ]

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
        <p class="mt-1 text-xs text-safe">Temps réel : fichiers et processus surveillés</p>
      {/if}
      {#if service.status?.game_mode.active}
        <p
          class="mt-3 inline-flex items-center gap-2 rounded-full border border-pause/60 bg-pause/10 px-3 py-1 text-xs font-semibold tracking-[0.25em] text-pause shadow-[0_0_16px_-6px_var(--color-pause)]"
        >
          MODE JEU
          <span class="font-normal tracking-normal text-muted">{service.status.game_mode.reason}</span>
        </p>
      {/if}
    </div>
  </section>

  {#if service.link === 'offline'}
    <p class="rounded-xl border border-edge bg-surface px-4 py-3 text-xs leading-relaxed text-muted">
      Démarrez le moteur : <code class="font-mono text-text">aegide-service --console</code>
      ou installez le service avec <code class="font-mono text-text">--install</code>. Reconnexion automatique.
      {#if service.linkError}<span class="mt-1 block text-off">{service.linkError}</span>{/if}
    </p>
  {/if}

  <section class="grid grid-cols-2 gap-3" aria-label="État de la protection">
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
        {a.label}
        {#if a.admin}
          <svg class="size-3 opacity-60" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
            <rect x="5" y="11" width="14" height="10" rx="2" /><path d="M8 11V7a4 4 0 0 1 8 0v4" />
          </svg>
          <span class="sr-only">(administrateur)</span>
        {/if}
      </button>
    {/each}
  </section>

  {#if service.status}
    {@const st = service.status}
    <section class="grid grid-cols-2 gap-3 text-xs">
      <div class="rounded-xl border border-edge bg-surface p-3">
        <p class="text-muted">Mode Jeu</p>
        <div class="mt-2 flex gap-1" role="group" aria-label="Mode Jeu">
          {#each gameModes as g (g.mode)}
            <button
              type="button"
              aria-pressed={st.game_mode.setting === g.mode}
              onclick={() => setGameMode(g.mode)}
              class="flex-1 rounded-md border border-edge px-2 py-1 transition hover:border-pause hover:text-pause focus-visible:outline-2 focus-visible:outline-pause aria-pressed:border-pause aria-pressed:bg-pause/10 aria-pressed:text-pause"
            >
              {g.label}
            </button>
          {/each}
        </div>
      </div>
      <div class="rounded-xl border border-edge bg-surface p-3">
        <div class="flex items-center justify-between">
          <p class="text-muted">Signatures</p>
          <button
            type="button"
            disabled={!st.feed_configured || st.signatures_updating || updating}
            onclick={updateSignatures}
            class="rounded-md border border-edge px-2 py-0.5 transition enabled:hover:border-active enabled:hover:text-active focus-visible:outline-2 focus-visible:outline-active disabled:opacity-40"
          >
            {st.signatures_updating || updating ? 'Mise à jour…' : 'Mettre à jour'}
          </button>
        </div>
        <p class="mt-1 font-mono text-sm tabular-nums">{st.signatures.toLocaleString('fr-FR')}</p>
        <p class="text-[11px] text-muted">
          {#if !st.feed_configured}
            Flux MalwareBazaar : clé abuse.ch à configurer
          {:else if st.signatures_updated_at}
            Mises à jour le {formatDate(st.signatures_updated_at)}
          {:else}
            Jamais mises à jour
          {/if}
        </p>
        {#if st.feed_error}<p class="text-[11px] text-off">{st.feed_error}</p>{/if}
      </div>
    </section>
  {/if}

  <footer class="min-h-10 text-center text-xs">
    {#if notice}
      <p role="alert" class="text-off">{notice}</p>
    {:else}
      <p class="text-muted">Pause et désactivation demandent une confirmation administrateur.</p>
    {/if}
  </footer>
</div>
