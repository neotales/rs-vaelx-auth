import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';
import solid from 'vite-plugin-solid';

const apiTarget = process.env.VITE_API_TARGET ?? 'http://127.0.0.1:4100';

export default defineConfig({
  plugins: [solid(), tailwindcss()],
  server: {
    port: 5176,
    proxy: {
      '/api': apiTarget,
      '/healthz': apiTarget,
    },
  },
});
