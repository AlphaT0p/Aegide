<script lang="ts">
  import { onMount } from 'svelte'
  import { formatDate, formatSize, rpc, shortPath, type AllowlistItem, type QuarantineItem } from './api'
  import { errorText, t } from './i18n.svelte'

  let items = $state<QuarantineItem[] | null>(null)
  let allowed = $state<AllowlistItem[]>([])
  let notice = $state('')
  let busyId = $state<string | null>(null)
  let confirmDelete = $state<string | null>(null)

  async function load() {
    try {
      ;[items, allowed] = await Promise.all([
        rpc<QuarantineItem[]>('list_quarantine'),
        rpc<AllowlistItem[]>('list_allowlist'),
      ])
    } catch (e) {
      items = null
      notice = errorText(e)
    }
  }

  onMount(() => {
    load()
    const timer = setInterval(load, 5000)
    return () => clearInterval(timer)
  })

  /** Admin-only calls: a UAC prompt appears, the promise resolves once it is done. */
  async function run(id: string, method: string, params: object, done: string) {
    busyId = id
    notice = ''
    confirmDelete = null
    try {
      await rpc(method, params)
      notice = done
    } catch (e) {
      notice = errorText(e)
    } finally {
      busyId = null
      await load()
    }
  }

  const restore = (item: QuarantineItem) =>
    run(item.id, 'restore_quarantine', { id: item.id }, t('restored_msg', { p: item.original_path }))

  function askDelete(item: QuarantineItem) {
    if (confirmDelete === item.id)
      return run(item.id, 'delete_quarantine', { id: item.id }, t('deleted_msg', { t: item.threat }))
    confirmDelete = item.id
    setTimeout(() => confirmDelete === item.id && (confirmDelete = null), 4000)
  }

  const unallow = (a: AllowlistItem) =>
    run(a.sha256, 'remove_allowlist', { sha256: a.sha256 }, t('allowlist_removed', { p: a.path ?? a.sha256 }))

  const button =
    'rounded-lg border border-edge px-3 py-1.5 text-xs transition focus-visible:outline-2 disabled:opacity-40'
</script>

<div class="mx-auto flex max-w-3xl flex-col gap-5">
  <div class="flex items-baseline justify-between">
    <h2 class="text-lg font-semibold tracking-wide">{t('quarantine_title')}</h2>
    <span class="text-xs text-muted">{t('quarantine_sub')}</span>
  </div>

  {#if notice}<p role="status" class="text-xs text-muted">{notice}</p>{/if}

  {#if items === null}
    <p class="text-sm text-muted">{t('service_unreachable')}</p>
  {:else}
    {#if items.length === 0}
      <div class="rounded-xl border border-edge bg-surface px-5 py-10 text-center text-sm text-muted">
        {t('quarantine_empty')}
      </div>
    {:else}
      <ul class="flex flex-col gap-2">
        {#each items as item (item.id)}
          <li class="flex items-center gap-4 rounded-xl border border-edge bg-surface px-4 py-3">
            <div class="min-w-0 flex-1">
              <p class="text-sm font-semibold text-off">{item.threat}</p>
              <p class="truncate font-mono text-[11px] text-muted" title={item.original_path}>{item.original_path}</p>
              <p class="mt-0.5 font-mono text-[11px] text-muted">
                {formatDate(item.quarantined_at)} · {formatSize(item.size)}
              </p>
            </div>
            <button
              type="button"
              disabled={busyId !== null}
              onclick={() => restore(item)}
              class="{button} focus-visible:outline-active enabled:hover:border-active enabled:hover:text-active"
            >
              {t('restore')}
            </button>
            <button
              type="button"
              disabled={busyId !== null}
              onclick={() => askDelete(item)}
              class="{button} w-28 focus-visible:outline-off
                {confirmDelete === item.id ? 'border-off bg-off/15 text-off' : 'enabled:hover:border-off enabled:hover:text-off'}"
            >
              {confirmDelete === item.id ? t('confirm') : t('delete')}
            </button>
          </li>
        {/each}
      </ul>
      <p class="text-[11px] text-muted">{t('quarantine_footer')}</p>
    {/if}

    <section class="mt-4 flex flex-col gap-3" aria-labelledby="allowlist-title">
      <div class="flex items-baseline justify-between">
        <h3 id="allowlist-title" class="text-sm font-semibold tracking-wide">{t('allowlist_title')}</h3>
        <span class="text-xs text-muted">{t('allowlist_sub')}</span>
      </div>
      {#if allowed.length === 0}
        <p class="rounded-xl border border-edge bg-surface px-4 py-3 text-xs text-muted">{t('allowlist_empty')}</p>
      {:else}
        <ul class="flex flex-col gap-2">
          {#each allowed as a (a.sha256)}
            <li class="flex items-center gap-4 rounded-xl border border-edge bg-surface px-4 py-3">
              <div class="min-w-0 flex-1">
                <p class="text-sm font-semibold text-safe">{a.threat ?? '—'}</p>
                <p class="truncate font-mono text-[11px] text-muted" title={a.path ?? ''}>
                  {a.path ? shortPath(a.path, 90) : ''}
                </p>
                <p class="mt-0.5 truncate font-mono text-[11px] text-muted" title={a.sha256}>
                  {t('trusted_on', { d: formatDate(a.added_at) })} · {a.sha256.slice(0, 16)}…
                </p>
              </div>
              <button
                type="button"
                disabled={busyId !== null}
                onclick={() => unallow(a)}
                class="{button} focus-visible:outline-pause enabled:hover:border-pause enabled:hover:text-pause"
              >
                {t('allowlist_remove')}
              </button>
            </li>
          {/each}
        </ul>
        <p class="text-[11px] text-muted">{t('allowlist_footer')}</p>
      {/if}
    </section>
  {/if}
</div>
