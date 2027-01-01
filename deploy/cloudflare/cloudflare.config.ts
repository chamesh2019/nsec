import { bindings, defineConfig, defineWorker } from 'cf/config';

export default defineConfig({
  worker: defineWorker({
    name: 'nullsec-server',
    compatibilityDate: '2026-01-01',
    compatibilityFlags: ['nodejs_compat'],
    entrypoint: './src/worker.ts',
    env: {
      DB: bindings.d1({
        name: 'nullsec-db',
        ...(process.env.CLOUDFLARE_D1_DATABASE_ID ? { id: process.env.CLOUDFLARE_D1_DATABASE_ID } : {})
      }),
      NSEC_BOOTSTRAP_TOKEN: bindings.secret()
    }
  })
});
