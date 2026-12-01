import { defineConfig } from 'vite';

// Настройки сборки интерфейса для Tauri.
export default defineConfig({
  clearScreen: false,
  server: { port: 1420, strictPort: true, watch: { ignored: ['**/src-tauri/**'] } },
  envPrefix: ['VITE_', 'TAURI_ENV_'],
  build: {
    target: 'chrome110',
    sourcemap: false,
    chunkSizeWarningLimit: 2000,
  },
});
