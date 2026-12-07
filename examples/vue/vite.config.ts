import tailwindcss from '@tailwindcss/vite';
import vue from '@vitejs/plugin-vue';
import { defineConfig } from 'vite';

const apiTarget = process.env.VITE_API_TARGET ?? 'http://127.0.0.1:4100';

export default defineConfig({
  plugins: [vue(), tailwindcss()],
  server: {
    port: 5175,
    proxy: {
      '/api': apiTarget,
      '/healthz': apiTarget,
    },
  },
});
