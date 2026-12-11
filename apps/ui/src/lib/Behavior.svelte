<script lang="ts">
  import { onMount } from 'svelte'
  import { formatDate, rpc, shortPath, type BehaviorAlert, type FrozenProcess } from './api'
  import { errorText, ruleLabel, t } from './i18n.svelte'

  let alerts = $state<BehaviorAlert[] | null>(null)
  let frozen = $state<FrozenProcess[]>([])
  let notice = $state('')
  let busy = $state<number | null>(null)

  async function load() {
    try {
      ;[alerts, frozen] = await Promise.all([
        rpc<BehaviorAlert[]>('list_behavior_alerts', { limit: 100 }),
        rpc<FrozenProcess[]>('list_frozen'),
      ])
    } catch (e) {
      alerts = null
      notice = errorText(e)
    }
  }

  /** Admin-only: a UAC prompt appears, the promise resolves once it is done. */
  async function act(f: FrozenProcess, method: 'resume_process' | 'kill_quarantine') {
    busy = f.pid
    notice = ''
    try {
      await rpc(method, { pid: f.pid })
      notice = t(method === 'resume_process' ? 'resumed_msg' : 'killed_msg', { n: f.alert.name })
    } catch (e) {
      notice = errorText(e)
    } finally {
      busy = null
      await load()
    }
  }

  onMount(() => {
    load()
    const timer = setInterval(load, 3000)
    return () => clearInterval(timer)
  })

  /** 70+ red, 40-69 amber. */
  const tone = (a: BehaviorAlert) => (a.critical ? 'var(--color-off)' : 'var(--color-pause)')
</script>

<div class="mx-auto flex max-w-3xl flex-col gap-5">
  <div class="flex items-baseline justify-between">
    <h2 class="text-lg font-semibold tracking-wide">{t('behavior_title')}</h2>
    <span class="text-xs text-muted">{t('behavior_sub')}</span>
  </div>
  <p class="text-[11px] text-muted">{t('behavior_legend')}</p>

  {#if notice}<p role="status" class="text-xs text-muted">{notice}</p>{/if}

  {#if frozen.length}
    <section class="flex flex-col gap-3" aria-labelledby="frozen-title">
      <div class="flex items-baseline justify-between">
        <h3 id="frozen-title" class="text-sm font-semibold tracking-wide text-active">{t('frozen_title')}</h3>
        <span class="text-xs text-muted">{t('frozen_sub')}</span>
      </div>
      <ul class="flex flex-col gap-3">
        {#each frozen as f (f.pid)}
          <li
            class="flex flex-col gap-3 rounded-xl border border-active/60 bg-active/5 p-4 shadow-[0_0_20px_-10px_var(--color-active)]"
          >
            <div class="flex items-center gap-3">
              <span class="rounded border border-active px-2 py-0.5 text-[10px] font-semibold tracking-[0.25em] text-active">
                {t('frozen_badge')}
              </span>
              <span class="font-mono text-lg font-semibold text-off tabular-nums">{f.alert.score}</span>
              <span class="min-w-0 truncate font-mono text-sm" title={f.alert.chain.join(' → ')}>{f.alert.chain.join(' → ')}</span>
            </div>
            <p class="font-mono text-[11px] text-muted tabular-nums">
              {t('frozen_since', { d: formatDate(f.frozen_at) })} · {t('pid', { n: f.pid })}
              {#if f.alert.path}· <span title={f.alert.path}>{shortPath(f.alert.path, 70)}</span>{/if}
            </p>
            <ul class="flex flex-col gap-1 text-xs">
              {#each f.alert.reasons as r, i (r.rule + r.evidence + i)}
                <li class="flex gap-2">
                  <span class="w-10 shrink-0 text-right font-mono text-off tabular-nums">+{r.points}</span>
                  <span class="shrink-0">{ruleLabel(r.rule)}</span>
                  <code class="min-w-0 truncate font-mono text-[11px] text-muted" title={r.evidence}>{r.evidence}</code>
                </li>
              {/each}
            </ul>
            <div class="flex gap-2">
              <button
                type="button"
                disabled={busy !== null}
                onclick={() => act(f, 'resume_process')}
                class="rounded-lg border border-edge px-3 py-1.5 text-xs transition enabled:hover:border-pause enabled:hover:text-pause focus-visible:outline-2 focus-visible:outline-pause disabled:opacity-40"
              >
                {t('resume')}
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onclick={() => act(f, 'kill_quarantine')}
                class="rounded-lg border border-off/60 bg-off/10 px-3 py-1.5 text-xs text-off transition enabled:hover:bg-off/20 focus-visible:outline-2 focus-visible:outline-off disabled:opacity-40"
              >
                {t('kill_quarantine')}
              </button>
            </div>
          </li>
        {/each}
      </ul>
      <p class="text-[11px] text-muted">{t('frozen_footer')}</p>
    </section>
  {/if}

  {#if alerts === null}
    <p class="text-sm text-muted">{t('service_unreachable')}</p>
  {:else if alerts.length === 0}
    <div class="rounded-xl border border-edge bg-surface px-5 py-10 text-center text-sm text-muted">
      {t('behavior_empty')}
    </div>
  {:else}
    <ul class="flex flex-col gap-3">
      {#each alerts as a (a.id)}
        <li class="flex gap-4 rounded-xl border border-edge bg-surface p-4" style="--tone: {tone(a)}">
          <div
            class="grid size-14 shrink-0 place-items-center rounded-full border-2 border-(--tone) text-(--tone) shadow-[0_0_16px_-6px_var(--tone)]"
            role="img"
            aria-label="{t('score_label')} {a.score}/100"
          >
            <span class="font-mono text-lg font-semibold tabular-nums">{a.score}</span>
          </div>
          <div class="min-w-0 flex-1">
            <div class="flex flex-wrap items-center gap-2">
              <span
                class="rounded border border-(--tone)/60 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-(--tone)"
              >
                {a.critical ? t('level_critical') : t('level_suspect')}
              </span>
              <span class="truncate font-mono text-sm" title={a.chain.join(' → ')}>{a.chain.join(' → ')}</span>
            </div>
            <p class="mt-1 font-mono text-[11px] text-muted tabular-nums">
              {formatDate(a.ts)} · {t('pid', { n: a.pid })}
              {#if a.path}· <span title={a.path}>{shortPath(a.path, 70)}</span>{/if}
            </p>
            <ul class="mt-2 flex flex-col gap-1 text-xs">
              {#each a.reasons as r, i (r.rule + r.evidence + i)}
                <li class="flex gap-2">
                  <span class="w-10 shrink-0 text-right font-mono text-(--tone) tabular-nums">+{r.points}</span>
                  <span class="shrink-0">{ruleLabel(r.rule)}</span>
                  <code class="min-w-0 truncate font-mono text-[11px] text-muted" title={r.evidence}>{r.evidence}</code>
                </li>
              {/each}
            </ul>
            {#if a.command_line}
              <details class="mt-2 text-[11px]">
                <summary class="cursor-pointer text-muted hover:text-text">{t('command_line')}</summary>
                <code class="mt-1 block break-all rounded bg-bg/60 p-2 font-mono text-muted">{a.command_line}</code>
              </details>
            {/if}
          </div>
        </li>
      {/each}
    </ul>
  {/if}
</div>
