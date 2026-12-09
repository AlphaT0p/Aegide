import { invoke } from '@tauri-apps/api/core'

export type Lang = 'fr' | 'en'
const KEY = 'aegide.lang'

const en = {
  // navigation
  nav_dashboard: 'Dashboard',
  nav_scan: 'Scan',
  nav_quarantine: 'Quarantine',
  nav_logs: 'Logs',
  nav_label: 'Main navigation',
  game_mode_badge: 'GAME MODE',
  service_version: 'Service v{v}',
  service_offline: 'Service offline',
  ui_version: 'Interface v{v}',
  language: 'Language',
  // updates and notifications
  check_updates: 'Check for updates',
  update_searching: 'Checking…',
  update_latest: 'Up to date (v{v})',
  update_ask: 'Version {v} is available. Download and install it now?',
  update_title: 'Aegide update',
  update_available: 'v{v} available',
  update_downloading: 'Downloading…',
  update_none_published: 'No release published yet',
  update_network_error: 'Network error: {e}',
  test_notification: 'Test notifications',
  test_notification_title: 'Aegide: test notification',
  test_notification_body: 'If you can read this, real-time alerts will show up.',
  test_notification_sent: 'Notification sent.',
  // dashboard
  connecting: 'Connecting…',
  service_stopped: 'Service stopped',
  service_stopped_sub: 'The Aegide engine is not responding',
  emergency_title: 'Emergency off',
  emergency_sub: 'Disabled by the registry at startup',
  protected: 'Protected',
  signatures_loaded: '{n} signatures loaded',
  paused: 'Paused',
  resumes_in: 'Resumes automatically in {t}',
  disabled: 'Disabled',
  disabled_sub: 'Nothing is being monitored',
  realtime_on: 'Real time: files and processes monitored',
  offline_help: 'Start the engine: {console} or install the service with {install}. Reconnects automatically.',
  state_label: 'Protection state',
  action_active: 'Active',
  action_pause15: 'Pause 15 min',
  action_pause60: 'Pause 1 h',
  action_disable: 'Disable',
  admin_hint: '(administrator)',
  admin_footer: 'Pausing and disabling ask for administrator approval.',
  game_mode: 'Game Mode',
  game_auto: 'Auto',
  game_on: 'Forced',
  game_off: 'Never',
  signatures: 'Signatures',
  update_now: 'Update',
  updating: 'Updating…',
  feed_missing_key: 'MalwareBazaar feed: abuse.ch key not configured',
  feed_updated: 'Updated {d}',
  feed_never: 'Never updated',
  // scan
  scan_title: 'Scan',
  scan_quick: 'Quick scan',
  scan_quick_desc: 'Downloads, Desktop, Temp, startup',
  scan_full: 'Full scan',
  scan_full_desc: 'The whole system drive',
  scan_custom: 'Custom',
  pick_folder: 'Folder…',
  pick_file: 'File…',
  pick_folder_title: 'Folder to scan',
  pick_file_title: 'File to scan',
  scan_disabled: 'Protection is disabled: turn it back on to start a scan.',
  kind_quick: 'Quick scan',
  kind_full: 'Full scan',
  kind_custom: 'Custom scan',
  scan_suspended: 'paused (Game Mode)',
  scan_running: 'running',
  outcome_completed: 'completed',
  outcome_cancelled: 'cancelled',
  outcome_failed: 'failed',
  cancel: 'Cancel',
  progress: 'Progress',
  files: 'Files',
  from_cache: 'From cache',
  threats: 'Threats',
  files_skipped: '{n} file(s) skipped: locked, access denied or larger than 128 MB.',
  quarantined_ok: 'Quarantined',
  not_isolated: 'Not isolated: {e}',
  // quarantine and allowlist
  quarantine_title: 'Quarantine',
  quarantine_sub: 'Encrypted files (AES-256-GCM), harmless while they stay here',
  service_unreachable: 'Service unreachable.',
  quarantine_empty: 'No file in quarantine.',
  restore: 'Restore',
  delete: 'Delete',
  confirm: 'Confirm?',
  restored_msg: 'Restored: {p} (added to the trusted list).',
  deleted_msg: 'Permanently deleted: {t}.',
  quarantine_footer: 'Restoring and deleting ask for administrator approval. A restored file is no longer reported.',
  allowlist_title: 'Trusted list',
  allowlist_sub: 'Restored files, never reported again',
  allowlist_empty: 'No trusted file.',
  allowlist_remove: 'Remove',
  allowlist_removed: 'Removed from the trusted list: {p}. It will be detected again.',
  allowlist_footer: 'Removing asks for administrator approval.',
  trusted_on: 'Trusted on {d}',
  // logs
  logs_title: 'Logs',
  export: 'Export {f}',
  exported_to: 'Log exported to {p}',
  no_events: 'No event.',
  // log badges
  ev_threat_detected: 'Threat',
  ev_quarantine_failed: 'Failure',
  ev_quarantined: 'Quarantine',
  ev_restored: 'Restored',
  ev_deleted: 'Deleted',
  ev_scan: 'Scan',
  ev_state_changed: 'Protection',
  ev_service_started: 'Service',
  ev_realtime_started: 'Real time',
  ev_process_blocked: 'Process',
  ev_game_mode: 'Game Mode',
  ev_signatures: 'Signatures',
  ev_allowlist_removed: 'Trusted list',
  // errors by code (the service's own message is used otherwise)
  err_offline: 'The Aegide service is not running.',
  err_admin_required: 'This action needs administrator rights.',
  err_elevation_cancelled: 'Administrator approval declined: nothing changed.',
  err_emergency_off: 'Emergency off is active (HKLM\\SOFTWARE\\Aegide\\EmergencyDisable).',
  err_scan_running: 'A scan is already running.',
  err_protection_disabled: 'Protection is disabled.',
}

type Key = keyof typeof en

const fr: Record<Key, string> = {
  nav_dashboard: 'Tableau de bord',
  nav_scan: 'Scan',
  nav_quarantine: 'Quarantaine',
  nav_logs: 'Journaux',
  nav_label: 'Navigation principale',
  game_mode_badge: 'MODE JEU',
  service_version: 'Service v{v}',
  service_offline: 'Service hors ligne',
  ui_version: 'Interface v{v}',
  language: 'Langue',
  check_updates: 'Vérifier les mises à jour',
  update_searching: 'Recherche…',
  update_latest: 'Déjà à jour (v{v})',
  update_ask: "La version {v} est disponible. La télécharger et l'installer maintenant ?",
  update_title: 'Mise à jour Aegide',
  update_available: 'v{v} disponible',
  update_downloading: 'Téléchargement…',
  update_none_published: 'Aucune release publiée pour le moment',
  update_network_error: 'Erreur réseau : {e}',
  test_notification: 'Tester les notifications',
  test_notification_title: 'Aegide : notification de test',
  test_notification_body: "Si vous lisez ceci, les alertes temps réel s'afficheront.",
  test_notification_sent: 'Notification envoyée.',
  connecting: 'Connexion…',
  service_stopped: 'Service arrêté',
  service_stopped_sub: 'Le moteur Aegide ne répond pas',
  emergency_title: 'Coupure d’urgence',
  emergency_sub: 'Désactivé par le registre au démarrage',
  protected: 'Protégé',
  signatures_loaded: '{n} signatures chargées',
  paused: 'En pause',
  resumes_in: 'Reprise automatique dans {t}',
  disabled: 'Désactivé',
  disabled_sub: 'Aucune surveillance en cours',
  realtime_on: 'Temps réel : fichiers et processus surveillés',
  offline_help: 'Démarrez le moteur : {console} ou installez le service avec {install}. Reconnexion automatique.',
  state_label: 'État de la protection',
  action_active: 'Actif',
  action_pause15: 'Pause 15 min',
  action_pause60: 'Pause 1 h',
  action_disable: 'Désactiver',
  admin_hint: '(administrateur)',
  admin_footer: 'Pause et désactivation demandent une confirmation administrateur.',
  game_mode: 'Mode Jeu',
  game_auto: 'Auto',
  game_on: 'Forcé',
  game_off: 'Jamais',
  signatures: 'Signatures',
  update_now: 'Mettre à jour',
  updating: 'Mise à jour…',
  feed_missing_key: 'Flux MalwareBazaar : clé abuse.ch à configurer',
  feed_updated: 'Mises à jour le {d}',
  feed_never: 'Jamais mises à jour',
  scan_title: 'Analyse',
  scan_quick: 'Scan rapide',
  scan_quick_desc: 'Téléchargements, Bureau, Temp, démarrage',
  scan_full: 'Scan complet',
  scan_full_desc: 'Tout le disque système',
  scan_custom: 'Personnalisé',
  pick_folder: 'Dossier…',
  pick_file: 'Fichier…',
  pick_folder_title: 'Dossier à analyser',
  pick_file_title: 'Fichier à analyser',
  scan_disabled: 'La protection est désactivée : réactivez-la pour lancer un scan.',
  kind_quick: 'Scan rapide',
  kind_full: 'Scan complet',
  kind_custom: 'Scan personnalisé',
  scan_suspended: 'en pause (Mode Jeu)',
  scan_running: 'en cours',
  outcome_completed: 'terminé',
  outcome_cancelled: 'annulé',
  outcome_failed: 'échoué',
  cancel: 'Annuler',
  progress: 'Progression',
  files: 'Fichiers',
  from_cache: 'Depuis le cache',
  threats: 'Menaces',
  files_skipped: '{n} fichier(s) ignoré(s) : verrouillés, accès refusé ou plus de 128 Mo.',
  quarantined_ok: 'Mis en quarantaine',
  not_isolated: 'Non isolé : {e}',
  quarantine_title: 'Quarantaine',
  quarantine_sub: "Fichiers chiffrés (AES-256-GCM), inoffensifs tant qu'ils y restent",
  service_unreachable: 'Service injoignable.',
  quarantine_empty: 'Aucun fichier en quarantaine.',
  restore: 'Restaurer',
  delete: 'Supprimer',
  confirm: 'Confirmer ?',
  restored_msg: 'Restauré : {p} (ajouté à la liste de confiance).',
  deleted_msg: 'Supprimé définitivement : {t}.',
  quarantine_footer:
    "Restaurer et supprimer demandent une confirmation administrateur. Un fichier restauré n'est plus signalé.",
  allowlist_title: 'Liste de confiance',
  allowlist_sub: 'Fichiers restaurés, plus jamais signalés',
  allowlist_empty: 'Aucun fichier de confiance.',
  allowlist_remove: 'Retirer',
  allowlist_removed: 'Retiré de la liste de confiance : {p}. Il sera de nouveau détecté.',
  allowlist_footer: 'Retirer demande une confirmation administrateur.',
  trusted_on: 'De confiance depuis le {d}',
  logs_title: 'Journaux',
  export: 'Exporter {f}',
  exported_to: 'Journal exporté vers {p}',
  no_events: 'Aucun événement.',
  ev_threat_detected: 'Menace',
  ev_quarantine_failed: 'Échec',
  ev_quarantined: 'Quarantaine',
  ev_restored: 'Restauré',
  ev_deleted: 'Supprimé',
  ev_scan: 'Scan',
  ev_state_changed: 'Protection',
  ev_service_started: 'Service',
  ev_realtime_started: 'Temps réel',
  ev_process_blocked: 'Processus',
  ev_game_mode: 'Mode Jeu',
  ev_signatures: 'Signatures',
  ev_allowlist_removed: 'Confiance',
  err_offline: "Le service Aegide n'est pas démarré.",
  err_admin_required: 'Cette action nécessite les droits administrateur.',
  err_elevation_cancelled: "Autorisation administrateur refusée : rien n'a changé.",
  err_emergency_off: "Coupure d'urgence active (HKLM\\SOFTWARE\\Aegide\\EmergencyDisable).",
  err_scan_running: 'Un scan est déjà en cours.',
  err_protection_disabled: 'La protection est désactivée.',
}

const dicts: Record<Lang, Record<Key, string>> = { en, fr }

function initial(): Lang {
  const saved = localStorage.getItem(KEY)
  if (saved === 'fr' || saved === 'en') return saved
  return navigator.language.toLowerCase().startsWith('fr') ? 'fr' : 'en'
}

/** Current language: the saved choice, else the system language (French or English). */
export const i18n = $state({ lang: initial() })

/** Tells the tray process, which sends notifications while the window is closed. */
function syncTray() {
  invoke('set_language', { lang: i18n.lang }).catch(() => {})
}
syncTray()

export function setLang(lang: Lang) {
  i18n.lang = lang
  localStorage.setItem(KEY, lang)
  syncTray()
}

/** Translated text; `{name}` placeholders are filled from `vars`. Reactive in templates. */
export function t(key: Key, vars: Record<string, string | number> = {}): string {
  return dicts[i18n.lang][key].replace(/\{(\w+)\}/g, (m, name) => (name in vars ? String(vars[name]) : m))
}

/** Locale for dates and numbers. */
export const locale = () => (i18n.lang === 'fr' ? 'fr-FR' : 'en-GB')

const errorKeys: Record<string, Key> = {
  offline: 'err_offline',
  admin_required: 'err_admin_required',
  elevation_cancelled: 'err_elevation_cancelled',
  emergency_off: 'err_emergency_off',
  scan_running: 'err_scan_running',
  protection_disabled: 'err_protection_disabled',
}

/** Error text in the UI language for known codes; the service's message otherwise. */
export function errorText(e: unknown): string {
  const err = typeof e === 'object' && e !== null && 'code' in e ? (e as { code: string; message: string }) : null
  if (!err) return String(e)
  const key = errorKeys[err.code]
  return key ? t(key) : err.message
}
