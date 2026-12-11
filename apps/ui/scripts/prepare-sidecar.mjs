// Builds aegide-service in release and copies it where Tauri expects the sidecar:
// src-tauri/binaries/aegide-service-<target-triple>.exe (installed as aegide-service.exe).
import { execFileSync } from 'node:child_process'
import { copyFileSync, mkdirSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../../..')
const triple = execFileSync('rustc', ['--print', 'host-tuple'], { cwd: root, encoding: 'utf8' }).trim()
const env = { ...process.env }
if (triple.endsWith('-windows-msvc')) {
  // The service must start on Windows without a separately installed VC++ runtime.
  const flag = '-Ctarget-feature=+crt-static'
  if (env.CARGO_ENCODED_RUSTFLAGS !== undefined) {
    env.CARGO_ENCODED_RUSTFLAGS = [env.CARGO_ENCODED_RUSTFLAGS, flag].filter(Boolean).join('\x1f')
  } else {
    env.RUSTFLAGS = [env.RUSTFLAGS, flag].filter(Boolean).join(' ')
  }
}
execFileSync('cargo', ['build', '--release', '--locked', '--target', triple, '-p', 'aegide-service'], {
  cwd: root,
  env,
  stdio: 'inherit',
})
const dest = join(root, 'apps/ui/src-tauri/binaries', `aegide-service-${triple}.exe`)
mkdirSync(dirname(dest), { recursive: true })
copyFileSync(join(root, 'target', triple, 'release', 'aegide-service.exe'), dest)
console.log(`sidecar -> ${dest}`)
