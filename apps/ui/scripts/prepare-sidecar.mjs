// Builds aegide-service in release and copies it where Tauri expects the sidecar:
// src-tauri/binaries/aegide-service-<target-triple>.exe (installed as aegide-service.exe).
import { execSync } from 'node:child_process'
import { copyFileSync, mkdirSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../../..')
execSync('cargo build --release -p aegide-service', { cwd: root, stdio: 'inherit' })
const triple = execSync('rustc --print host-tuple', { cwd: root }).toString().trim()
const dest = join(root, 'apps/ui/src-tauri/binaries', `aegide-service-${triple}.exe`)
mkdirSync(dirname(dest), { recursive: true })
copyFileSync(join(root, 'target/release/aegide-service.exe'), dest)
console.log(`sidecar -> ${dest}`)
