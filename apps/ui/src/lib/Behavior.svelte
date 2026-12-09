<script lang="ts">
  import { onMount } from 'svelte'
  import { formatDate, rpc, shortPath, type BehaviorAlert } from './api'
  import { errorText, ruleLabel, t } from './i18n.svelte'

  let alerts = $state<BehaviorAlert[] | null>(null)
  let notice = $state('')

  async function load() {
    try {
      alerts = await rpc<BehaviorAlert[]>('list_behavior_alerts', { limit: 100 })
      notice = ''
    } catch (e) {
      alerts = null
      notice = errorText(e)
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

  {#if notice}<p role="status" class="text-xs text-off">{notice}</p>{/if}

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
              {#each a.reasons as r (r.rule + r.evidence)}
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
