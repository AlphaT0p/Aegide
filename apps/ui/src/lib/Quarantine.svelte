<script lang="ts">
  import { onMount } from 'svelte'
  import { asError, formatDate, formatSize, rpc, type QuarantineItem } from './api'

  let items = $state<QuarantineItem[] | null>(null)
  let notice = $state('')
  let busyId = $state<string | null>(null)
  let confirmDelete = $state<string | null>(null)

  async function load() {
    try {
      items = await rpc<QuarantineItem[]>('list_quarantine')
    } catch (e) {
      items = null
      notice = asError(e).message
    }
  }

  onMount(() => {
    load()
    const t = setInterval(load, 5000)
    return () => clearInterval(t)
  })

  async function act(method: 'restore_quarantine' | 'delete_quarantine', item: QuarantineItem) {
    busyId = item.id
    notice = ''
    confirmDelete = null
    try {
      await rpc(method, { id: item.id })
      notice =
        method === 'restore_quarantine'
          ? `Restauré : ${item.original_path} (ajouté à la liste de confiance).`
          : `Supprimé définitivement : ${item.threat}.`
    } catch (e) {
      notice = asError(e).message
    } finally {
      busyId = null
      await load()
    }
  }

  function askDelete(item: QuarantineItem) {
    if (confirmDelete === item.id) return act('delete_quarantine', item)
    confirmDelete = item.id
    setTimeout(() => confirmDelete === item.id && (confirmDelete = null), 4000)
  }
</script>

<div class="mx-auto flex max-w-3xl flex-col gap-5">
  <div class="flex items-baseline justify-between">
    <h2 class="text-lg font-semibold tracking-wide">Quarantaine</h2>
    <span class="text-xs text-muted">Fichiers chiffrés (AES-256-GCM), inoffensifs tant qu'ils y restent</span>
  </div>

  {#if notice}<p role="status" class="text-xs text-muted">{notice}</p>{/if}

  {#if items === null}
    <p class="text-sm text-muted">Service injoignable.</p>
  {:else if items.length === 0}
    <div class="rounded-xl border border-edge bg-surface px-5 py-10 text-center text-sm text-muted">
      Aucun fichier en quarantaine.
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
            onclick={() => act('restore_quarantine', item)}
            class="rounded-lg border border-edge px-3 py-1.5 text-xs transition enabled:hover:border-active enabled:hover:text-active focus-visible:outline-2 focus-visible:outline-active disabled:opacity-40"
          >
            Restaurer
          </button>
          <button
            type="button"
            disabled={busyId !== null}
            onclick={() => askDelete(item)}
            class="w-28 rounded-lg border px-3 py-1.5 text-xs transition focus-visible:outline-2 focus-visible:outline-off disabled:opacity-40
              {confirmDelete === item.id ? 'border-off bg-off/15 text-off' : 'border-edge enabled:hover:border-off enabled:hover:text-off'}"
          >
            {confirmDelete === item.id ? 'Confirmer ?' : 'Supprimer'}
          </button>
        </li>
      {/each}
    </ul>
    <p class="text-[11px] text-muted">
      Restaurer et supprimer demandent une confirmation administrateur. Un fichier restauré n'est plus signalé.
    </p>
  {/if}
</div>
