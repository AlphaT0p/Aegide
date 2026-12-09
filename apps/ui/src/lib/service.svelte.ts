import { asError, rpc, sleep, type Status } from './api'

/** Service connection and protection state, shared by every page. */
export const service = $state({
  status: null as Status | null,
  link: 'connecting' as 'connecting' | 'online' | 'offline',
  linkError: '', // why the service is unreachable, cleared on reconnect
  pausedFor: null as number | null, // which pause button was used, for highlighting
})

export async function refresh() {
  try {
    service.status = await rpc<Status>('get_status')
    service.link = 'online'
    service.linkError = ''
  } catch (e) {
    const err = asError(e)
    service.status = null
    service.link = 'offline'
    service.linkError = err.code === 'offline' ? '' : err.message
  }
}

/** Polls while the window exists; closing it destroys the WebView and stops this. */
export function startPolling(ms = 1000) {
  let alive = true
  ;(async () => {
    while (alive) {
      await refresh()
      await sleep(ms)
    }
  })()
  return () => {
    alive = false
  }
}
