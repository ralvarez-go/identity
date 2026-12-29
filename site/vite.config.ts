import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

// Multi-route static documentation & landing site built on @ralvarez-ts/ui-landing.
// Every route is prerendered by scripts/prerender.mjs into dist/<route>/index.html.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: { dedupe: ['react', 'react-dom'] },
  build: { target: 'es2022', cssCodeSplit: false, sourcemap: false },
  preview: { port: 4173 },
  server: { port: 5173 },
});
