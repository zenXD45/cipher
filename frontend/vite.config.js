import path from 'node:path';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { sentryVitePlugin } from '@sentry/bundler-plugins/vite';

// Source maps upload only when a Sentry auth token is present (CI/Cloudflare
// build). Local builds and tests skip the plugin and ship no source maps.
const sentryPlugin = process.env.SENTRY_AUTH_TOKEN
  ? sentryVitePlugin({
      org: 'hornet-vf',
      project: 'cipher-web',
      authToken: process.env.SENTRY_AUTH_TOKEN
    })
  : null;

export default defineConfig({
  plugins: [react(), tailwindcss(), sentryPlugin].filter(Boolean),
  resolve: {
    alias: {
      '@': path.resolve(import.meta.dirname, './src')
    }
  },
  server: {
    port: 5173,
    strictPort: true
  },
  build: {
    target: 'es2022'
  }
});
