import { defineConfig } from 'vite'
import { svelte } from '@sveltejs/vite-plugin-svelte'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [svelte(), tailwindcss()],
  clearScreen: false,                       // garde les erreurs Rust visibles
  server: { port: 5173, strictPort: true }, // Tauri attend exactement ce port
})
