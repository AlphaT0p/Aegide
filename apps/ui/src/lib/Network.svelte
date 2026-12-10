<script lang="ts">
  import { onMount } from 'svelte'
  import { formatDate, rpc, shortPath, type NetConnection, type NetRule } from './api'
  import { errorText, ruleLabel, t } from './i18n.svelte'

  let conns = $state<NetConnection[] | null>(null)
  let rules = $state<NetRule[]>([])
  let filter = $state('')
  let onlyRisky = $state(false)
  let notice = $state('')
  let noticeError = $state(false)
  let busy = $state(false)
  /** Why the last refresh failed, shown in place of the list; null while it works. */
  let loadError = $state<string | null>(null)

  async function load() {
    try {
      ;[conns, rules] = await Promise.all([rpc<NetConnection[]>('list_connections'), rpc<NetRule[]>('list_net_rules')])
      loadError = null
    } catch (e) {
      // The service's own message (pipe, protocol or RPC error), not a generic text.
      const err = e as { message?: string }
      loadError = err?.message ? `${errorText(e)} (${err.message})` : errorText(e)
    }
  }

  function say(text: string, error = false) {
    notice = text
    noticeError = error
  }

  /** Admin-only: a UAC prompt appears, the promise resolves once it is done. */
  async function act(method: 'net_block' | 'net_unblock', params: object, done: string) {
    busy = true
    say('')
    try {
      await rpc(method, params)
      say(done)
    } catch (e) {
      say(errorText(e), true)
    } finally {
      busy = false
      await load()
    }
  }

  const block = (target: string) => act('net_block', { target }, t('net_blocked_msg', { n: target }))
  const unblock = (r: NetRule) => act('net_unblock', { id: r.id }, t('net_unblocked_msg', { n: r.target }))

  /** "rule +40" (service) -> translated rule label. */
  const reasonText = (c: NetConnection) => {
    if (!c.reason) return ''
    const rule = c.reason.split(' ')[0]
    return c.verdict === 'malicious' ? c.reason : ruleLabel(rule)
  }

  const shown = $derived(
    (conns ?? []).filter((c) => {
      if (onlyRisky && c.verdict === 'safe') return false
      const q = filter.trim().toLowerCase()
      return !q || [c.process, c.remote_ip, c.domain ?? '', String(c.pid), String(c.remote_port)].some((f) => f.toLowerCase().includes(q))
    }),
  )
  const risky = $derived((conns ?? []).filter((c) => c.verdict !== 'safe').length)

  const verdictKey = { safe: 'net_safe', suspect: 'net_suspect', malicious: 'net_malicious' } as const

  const tone = {
    safe: 'text-safe border-safe/40',
    suspect: 'text-pause border-pause/50',
    malicious: 'text-off border-off/60',
  } as const

  onMount(() => {
    load()
    const timer = setInterval(load, 3000)
    return () => clearInterval(timer)
  })
</script>

<div class="mx-auto flex max-w-3xl flex-col gap-5">
  <div class="flex items-baseline justify-between">
    <h2 class="text-lg font-semibold tracking-wide">{t('network_title')}</h2>
    <span class="text-xs text-muted">{t('network_sub')}</span>
  </div>

  {#if notice}
    <p role="status" class="text-xs {noticeError ? 'text-off' : 'text-muted'}">{notice}</p>
  {/if}

  <section class="flex flex-col gap-3" aria-labelledby="rules-title">
    <h3 id="rules-title" class="text-sm font-semibold tracking-wide text-active">
      {t('net_rules_title')} <span class="font-mono text-muted tabular-nums">({rules.length})</span>
    </h3>
    {#if rules.length === 0}
      <p class="rounded-xl border border-edge bg-surface px-4 py-3 text-xs text-muted">{t('net_rules_empty')}</p>
    {:else}
      <ul class="flex flex-col gap-2">
        {#each rules as r (r.id)}
          <li class="flex items-center gap-3 rounded-xl border border-edge bg-surface px-4 py-2.5">
            <span class="rounded border border-off/60 px-1.5 py-0.5 text-[10px] font-semibold tracking-widest text-off">
              {r.kind === 'app' ? t('net_kind_app') : t('net_kind_ip')}
            </span>
            <div class="flex min-w-0 flex-1 flex-col">
              <span class="truncate font-mono text-sm" title={r.target}>{shortPath(r.target, 60)}</span>
              <span class="text-[11px] text-muted">
                {formatDate(r.added_at)} ·
                <span class={r.active ? 'text-safe' : 'text-pause'}>{r.active ? t('net_rule_active') : t('net_rule_inactive')}</span>
              </span>
            </div>
            <button
              type="button"
              disabled={busy}
              onclick={() => unblock(r)}
              class="rounded-lg border border-edge px-3 py-1.5 text-xs transition enabled:hover:border-active enabled:hover:text-active focus-visible:outline-2 focus-visible:outline-active disabled:opacity-40"
            >
              {t('unblock')}
            </button>
          </li>
        {/each}
      </ul>
    {/if}
  </section>

  <section class="flex flex-col gap-3" aria-labelledby="conns-title">
    <div class="flex flex-wrap items-center gap-3">
      <h3 id="conns-title" class="text-sm font-semibold tracking-wide text-active">
        {t('net_conns_title')}
        <span class="font-mono text-muted tabular-nums">({conns?.length ?? 0})</span>
      </h3>
      {#if risky}<span class="text-xs text-off">{t('net_risky', { n: risky })}</span>{/if}
      <div class="ml-auto flex items-center gap-3">
        <label class="flex items-center gap-1.5 text-xs text-muted">
          <input type="checkbox" bind:checked={onlyRisky} class="accent-[var(--color-active)]" />
          {t('net_only_risky')}
        </label>
        <input
          type="search"
          bind:value={filter}
          placeholder={t('net_filter')}
          aria-label={t('net_filter')}
          class="w-44 rounded-lg border border-edge bg-surface px-2.5 py-1 text-xs placeholder:text-muted focus-visible:outline-2 focus-visible:outline-active"
        />
      </div>
    </div>

    {#if loadError}
      <p role="alert" class="rounded-xl border border-off/50 bg-off/10 px-4 py-3 font-mono text-xs text-off">{loadError}</p>
    {/if}
    {#if conns === null}
      <p class="text-sm text-muted">{loadError ? t('service_unreachable') : t('loading')}</p>
    {:else if shown.length === 0}
      <div class="rounded-xl border border-edge bg-surface px-5 py-10 text-center text-sm text-muted">
        {conns.length ? t('net_no_match') : t('net_conns_empty')}
      </div>
    {:else}
      <ul class="flex flex-col gap-1.5">
        {#each shown as c, i (c.pid + ':' + c.remote_ip + ':' + c.remote_port + ':' + i)}
          <li
            class="flex items-center gap-3 rounded-xl border bg-surface px-4 py-2 {c.verdict === 'malicious'
              ? 'border-off/60 shadow-[0_0_18px_-10px_var(--color-off)]'
              : c.verdict === 'suspect'
                ? 'border-pause/50'
                : 'border-edge'}"
          >
            <span class="w-20 shrink-0 rounded border px-1.5 py-0.5 text-center text-[10px] font-semibold tracking-widest {tone[c.verdict]}">
              {t(verdictKey[c.verdict])}
            </span>
            <div class="flex min-w-0 flex-1 flex-col">
              <span class="truncate text-sm" title={c.path ?? c.process}>
                {c.process} <span class="font-mono text-[11px] text-muted tabular-nums">{t('pid', { n: c.pid })}</span>
              </span>
              <span class="truncate font-mono text-[11px] text-muted tabular-nums" title={c.domain ?? c.remote_ip}>
                → {c.domain ? `${c.domain} · ` : ''}{c.remote_ip}:{c.remote_port}{c.connecting ? ` · ${t('net_connecting')}` : ''}
              </span>
              {#if c.reason}<span class="truncate text-[11px] {c.verdict === 'malicious' ? 'text-off' : 'text-pause'}">{reasonText(c)}</span>{/if}
            </div>
            <div class="flex shrink-0 gap-1.5">
              <button
                type="button"
                disabled={busy || !c.path}
                title={c.path ?? ''}
                onclick={() => c.path && block(c.path)}
                class="rounded-lg border border-off/60 bg-off/10 px-2.5 py-1 text-xs text-off transition enabled:hover:bg-off/20 focus-visible:outline-2 focus-visible:outline-off disabled:opacity-40"
              >
                {t('block')}
              </button>
              <button
                type="button"
                disabled={busy}
                onclick={() => block(c.remote_ip)}
                class="rounded-lg border border-edge px-2.5 py-1 text-xs transition enabled:hover:border-off enabled:hover:text-off focus-visible:outline-2 focus-visible:outline-off disabled:opacity-40"
              >
                {t('block_ip')}
              </button>
            </div>
          </li>
        {/each}
      </ul>
    {/if}
    <p class="text-[11px] text-muted">{t('net_footer')}</p>
  </section>
</div>
