import { invoke } from '@tauri-apps/api/core'
import { locale, t } from './i18n.svelte'

// Mirrors crates/aegide-ipc (serde snake_case).
export type ProtState = 'active' | 'paused' | 'disabled'
export type GameModeSetting = 'auto' | 'on' | 'off'
type FeedError = 'auth' | 'dns' | 'timeout' | 'tls' | 'http' | 'too_large' | 'network' | 'format' | 'storage' | 'worker'
type FeedSourceStatus = {
  name: string
  enabled: boolean
  updating: boolean
  updated_at: number | null
  error: FeedError | null
}
export type Status = {
  state: ProtState
  pause_remaining_secs: number | null
  emergency_off: boolean
  version: string
  signatures: number
  signatures_updated_at: number | null
  signatures_updating: boolean
  feed_configured: boolean
  feed_error: string | null
  feed_sources?: FeedSourceStatus[]
  net_feed_updated_at?: number | null
  game_mode: { active: boolean; setting: GameModeSetting; reason: string | null }
  yara_rules: number
  ransomware_shield: boolean
  canaries: number
  net_rules: number
  net_indicators: number
}
export type Target = { state: 'active' } | { state: 'paused'; minutes: number } | { state: 'disabled' }
export type ScanKind = { kind: 'quick' } | { kind: 'full' } | { kind: 'custom'; path: string }
export type Threat = {
  path: string
  name: string
  sha256: string
  quarantine_id: string | null
  error: string | null
}
export type ScanStatus = {
  running: boolean
  kind: ScanKind | null
  outcome: 'completed' | 'cancelled' | 'failed' | null
  progress: number
  files_scanned: number
  files_from_cache: number
  files_skipped: number
  current_file: string | null
  suspended: boolean
  threats: Threat[]
  started_at: number | null
  finished_at: number | null
  error: string | null
}
export type QuarantineItem = {
  id: string
  original_path: string
  sha256: string
  threat: string
  size: number
  quarantined_at: number
}
export type AllowlistItem = { sha256: string; path: string | null; threat: string | null; added_at: number }
export type BehaviorReason = { rule: string; points: number; evidence: string }
export type BehaviorAlert = {
  id: number
  ts: number
  pid: number
  name: string
  path: string | null
  command_line: string | null
  chain: string[]
  score: number
  critical: boolean
  reasons: BehaviorReason[]
}
export type FrozenProcess = { pid: number; started: number; frozen_at: number; alert: BehaviorAlert }
export type NetVerdict = 'safe' | 'suspect' | 'malicious'
export type NetConnection = {
  pid: number
  process: string
  path: string | null
  remote_ip: string
  remote_port: number
  domain: string | null
  connecting: boolean
  verdict: NetVerdict
  reason: string | null
}
export type NetRule = { id: number; kind: 'app' | 'ip'; target: string; added_at: number; active: boolean }
export type LogEntry = { id: number; ts: number; kind: string; message: string; path: string | null }
export type UiError = { code: string; message: string }

export const asError = (e: unknown): UiError =>
  typeof e === 'object' && e !== null && 'code' in e ? (e as UiError) : { code: 'error', message: String(e) }

/** Any protocol call. Admin-only calls trigger UAC and then resolve to null. */
export function rpc<T>(method: string, params?: unknown): Promise<T> {
  return invoke<T>('rpc', { call: params === undefined ? { method } : { method, params } })
}

export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))

export const formatDate = (ts: number) =>
  new Date(ts * 1000).toLocaleString(locale(), { dateStyle: 'short', timeStyle: 'medium' })

export const formatNumber = (n: number) => n.toLocaleString(locale())

export function formatSize(n: number) {
  const [b, k, m] = locale() === 'fr-FR' ? ['o', 'Ko', 'Mo'] : ['B', 'KB', 'MB']
  if (n < 1024) return `${n} ${b}`
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} ${k}`
  return `${(n / 1024 ** 2).toFixed(1)} ${m}`
}

/** Keeps the start and the end of a long path visible. */
export const shortPath = (p: string, max = 72) =>
  p.length <= max ? p : `${p.slice(0, 24)}…${p.slice(p.length - (max - 25))}`

export const scanLabel = (k: ScanKind | null) =>
  k?.kind === 'quick' ? t('kind_quick') : k?.kind === 'full' ? t('kind_full') : t('kind_custom')
