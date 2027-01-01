# NullSec on Cloudflare Workers + D1

Self-hosted edge deployment template for `@nsec/server` using Cloudflare Workers, D1 SQL, and the official [`cf` CLI](https://developers.cloudflare.com/cf/).

## Setup

1. Install and sign in to `cf`:
   ```bash
   npm install --global cf
   cf auth login
   ```
   (For CI/unattended environments, set `CLOUDFLARE_API_TOKEN` instead.)

2. Create a D1 database (or let `cf deploy` auto-provision it from `cloudflare.config.ts`):
   ```bash
   cf d1 create --name nullsec-db
   ```
   If you created the database ahead of time, export its UUID so `cloudflare.config.ts` binds directly to it:
   ```bash
   export CLOUDFLARE_D1_DATABASE_ID="<YOUR_D1_DATABASE_ID>"
   ```

3. Apply the D1 schema migration from `migrations/0001_init.sql`:
   ```bash
   # Remote D1 database
   cf d1 migrations apply <YOUR_D1_DATABASE_ID>

   # Local simulation
   cf d1 migrations apply <YOUR_D1_DATABASE_ID> --local
   ```

4. Install a `cf`-compatible dev server (`cf` delegates Worker bundling/dev to Vite or Wrangler):
   ```bash
   pnpm add -D @cloudflare/vite-plugin@^2.0.0 vite
   ```

5. Develop locally:
   ```bash
   cf dev
   # or from repo root:
   pnpm --filter @nsec/deploy-cloudflare dev
   ```

6. Deploy (optionally supplying `NSEC_BOOTSTRAP_TOKEN` via a secrets file):
   ```bash
   cf deploy

   # Or with a JSON secrets file (e.g. {"NSEC_BOOTSTRAP_TOKEN": "..."})
   cf deploy --secrets-file .secrets.json
   ```
