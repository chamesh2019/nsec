# NullSec Documentation (`@nsec/docs`)

Static-exportable [Nextra](https://nextra.site) documentation site for [NullSec](https://github.com/chamesh2019/nsec).

## Local Development

```bash
pnpm install
pnpm --filter @nsec/docs dev
```

## Build Static Export

```bash
pnpm --filter @nsec/docs build
```

Outputs a fully static bundle to `docs/out/` ready for hosting on Cloudflare (`cf`), GitHub Pages, Vercel, Netlify, or Nginx.

## Deploy to Cloudflare (`cf` CLI)

```bash
pnpm --filter @nsec/docs cf:deploy
```
