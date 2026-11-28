import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { mediaSweep } from 'vite-plugin-mediasweep';

export default defineConfig({
  plugins: [
    react(),
    mediaSweep({
      logLevel: 'verbose',
    }),
  ],
});
