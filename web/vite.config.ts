import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    strictPort: true,
    proxy: {
      '/api': { target: 'https://127.0.0.1:7842', secure: false },
      '/healthz': { target: 'https://127.0.0.1:7842', secure: false },
      '/readyz': { target: 'https://127.0.0.1:7842', secure: false },
      '/metrics': { target: 'https://127.0.0.1:7842', secure: false },
    },
  },
  build: {
    target: 'es2022',
    sourcemap: false,
  },
});
