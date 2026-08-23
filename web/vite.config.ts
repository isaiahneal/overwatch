import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    strictPort: true,
    proxy: {
      '/api': 'http://127.0.0.1:7842',
      '/healthz': 'http://127.0.0.1:7842',
      '/readyz': 'http://127.0.0.1:7842',
      '/metrics': 'http://127.0.0.1:7842',
    },
  },
  build: {
    target: 'es2022',
    sourcemap: true,
  },
});
