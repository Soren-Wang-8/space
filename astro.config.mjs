import { defineConfig } from 'astro/config';

export default defineConfig({
  output: 'static',
  site: process.env.ASTRO_SITE || 'https://space.sorenwang.workers.dev',
  base: process.env.ASTRO_BASE || '/',
  devToolbar: {
    enabled: false,
  },
});
