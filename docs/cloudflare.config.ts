import { defineConfig, defineWorker } from 'cf/config';

export default defineConfig({
  worker: defineWorker({
    name: 'nullsec-docs',
    compatibilityDate: '2026-01-01',
    assets: {
      htmlHandling: 'auto-trailing-slash',
      notFoundHandling: '404-page'
    }
  })
});
