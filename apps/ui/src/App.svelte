<script lang="ts">
  import { invoke } from '@tauri-apps/api/core'
  import { onMount } from 'svelte'

  type ProtState = 'active' | 'paused' | 'disabled'
  type Status = {
    state: ProtState
    pause_remaining_secs: number | null
    emergency_off: boolean
    version: string
  }
  type UiError = { code: string; message: string }
  type Target = { state: 'active' } | { state: 'paused'; minutes: number } | { state: 'disabled' }

  let status = $state<Status | null>(null)
  let link = $state<'connecting' | 'online' | 'offline'>('connecting')
  let busy = $state(false)
  let notice = $state('') // result of the last button action
  let linkError = $state('') // why the service is unreachable, cleared on reconnect
  let pausedFor = $state<number | null>(null)

  const asError = (e: unknown): UiError =>
    typeof e === 'object' && e !== null && 'code' in e ? (e as UiError) : { code: 'error', message: String(e) }

  async function refresh() {
    try {
      status = await invoke<Status>('get_status')
      link = 'online'
      linkError = ''
    } catch (e) {
      status = null
      link = 'offline'
      const err = asError(e)
      linkError = err.code === 'offline' ? '' : err.message
    }
  }

  // Poll once per second while the window exists; closing it destroys the WebView and stops this.
  onMount(() => {
    let alive = true
    ;(async () => {
      while (alive) {
        await refresh()
        await new Promise((r) => setTimeout(r, 1000))
      }
    })()
    return () => (alive = false)
  })

  async function apply(target: Target) {
    busy = true
    notice = ''
    try {
      status = await invoke<Status>('set_state', { target })
      pausedFor = target.state === 'paused' ? target.minutes : null
    } catch (e) {
      notice = asError(e).message
    } finally {
      busy = false
    }
  }

  const clock = (s: number) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`

  const look = $derived.by(() => {
    if (link === 'connecting') return { accent: 'var(--color-muted)', title: 'Connexion…', sub: '' }
    if (!status) return { accent: 'var(--color-muted)', title: 'Service arrêté', sub: 'Le moteur Aegide ne répond pas' }
    if (status.emergency_off)
      return { accent: 'var(--color-off)', title: 'Coupure d’urgence', sub: 'Désactivé par le registre au démarrage' }
    switch (status.state) {
      case 'active':
        return { accent: 'var(--color-active)', title: 'Protégé', sub: 'Protection active' }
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
    !!status &&
    status.state === t.state &&
    (t.state !== 'paused' || t.minutes === pausedFor)
</script>

<main class="flex h-full flex-col gap-6 p-6" style="--accent: {look.accent}">
  <header class="flex items-center justify-between">
    <span class="text-sm font-semibold tracking-[0.35em]">AEGIDE</span>
    <span class="flex items-center gap-2 font-mono text-[11px] text-muted">
      <span class="size-1.5 rounded-full {link === 'online' ? 'bg-safe' : 'bg-off'}"></span>
      {link === 'online' ? `service v${status?.version}` : 'service hors ligne'}
    </span>
  </header>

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
        {#if status?.state === 'active' && !status.emergency_off}
          <path d="M9 12l2 2 4-4" />
        {:else if status?.state === 'paused'}
          <path d="M10 9.5v5M14 9.5v5" />
        {:else if status}
          <path d="M9.5 9.5l5 5M14.5 9.5l-5 5" />
        {/if}
      </svg>
    </div>
    <div class="text-center">
      <h1 class="text-3xl font-semibold uppercase tracking-widest text-(--accent) transition-colors duration-500">
        {look.title}
      </h1>
      <p class="mt-1 font-mono text-sm text-muted tabular-nums">{look.sub}</p>
    </div>
  </section>

  {#if link === 'offline'}
    <p class="rounded-xl border border-edge bg-surface px-4 py-3 text-xs leading-relaxed text-muted">
      Démarrez le moteur : <code class="font-mono text-text">aegide-service --console</code>
      ou installez le service avec <code class="font-mono text-text">--install</code>. Reconnexion automatique.
      {#if linkError}<span class="mt-1 block text-off">{linkError}</span>{/if}
    </p>
  {/if}

  <section class="grid grid-cols-2 gap-3" aria-label="État de la protection">
    {#each actions as a (a.label)}
      <button
        type="button"
        style="--btn: {a.color}"
        disabled={!status || busy || status.emergency_off}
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

  <footer class="min-h-10 text-center text-xs">
    {#if notice}
      <p role="alert" class="text-off">{notice}</p>
    {:else}
      <p class="text-muted">Pause et désactivation demandent une confirmation administrateur.</p>
    {/if}
  </footer>
</main>
