# Contributing to NullSec

Thank you for contributing to NullSec!

## Prerequisites

- **Node.js** `>= 22.5.0`
- **pnpm** `9.x`
- **Helm** `3.x` or `4.x` (optional, for linting `charts/nullsec`)
- **Docker** (optional, for building container images in `deploy/docker`)

## Getting Started

```bash
pnpm install
pnpm build
pnpm test
pnpm lint
pnpm typecheck
```

## Monorepo Layout

- `packages/crypto` — Thin policy layer over `jose`, `libsodium-wrappers-sumo`, and `nanoid`
- `packages/core` — Zod JWK/JWE/JWS schemas, Kubernetes DTOs, config loader, and `NullSecApiClient`
- `packages/keyring` — OS Keyring (`@napi-rs/keyring`) and Argon2id-encrypted file credential store
- `packages/sdk` — Programmatic Node.js SDK (`NullSec`: `getSecret`, `getAllSecrets`, `injectEnv`, `watch`)
- `packages/server` — Hono REST API, RBAC, persistent sessions/nonces, K8s auth engine, and Web Dashboard
- `packages/cli` — Lightweight `nsec` CLI (no Kubernetes client dependencies)
- `packages/agent` — Lightweight Kubernetes init/sidecar daemon rendering secrets to `tmpfs`
- `packages/k8s-injector` — MutatingAdmissionWebhook + ephemeral X25519 key re-wrap broker
- `packages/k8s-operator` — CRD controller reconciling `NullSecSecret` into native Kubernetes `Secret`s
- `charts/nullsec` — Production Helm chart
- `deploy/docker` — Multi-target Dockerfiles and Compose stack
- `deploy/cloudflare` — Cloudflare Workers + D1 template
- `docs/` — Hostable Nextra documentation portal (`@nsec/docs`)

## Non-Negotiable Rules

1. **No custom cryptography**: Do not import `node:crypto` or call `crypto.subtle` directly. Put all crypto operations in `@nsec/crypto` using `jose` or `libsodium-wrappers-sumo`.
2. **Keep `@nsec/cli`, `@nsec/sdk`, and `@nsec/agent` free of `@kubernetes/client-node`**.
3. **Preserve Zero-Knowledge**: Never send plaintext secrets, unwrapped Project Master Keys, or private keys to `@nsec/server`.
4. **Update tests and docs**: Add unit/integration tests for every change and run `pnpm changeset` for releaseable package changes.

## Submitting Pull Requests

1. Create a feature branch from `main`.
2. Ensure `pnpm lint`, `pnpm typecheck`, `pnpm build`, and `pnpm test` pass.
3. Run `helm lint charts/nullsec` if you modified the Helm chart.
4. Open a pull request describing your change and verification results.
