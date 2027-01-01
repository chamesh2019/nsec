# NullSec

<div align="center">

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Node](https://img.shields.io/badge/Node-%3E%3D22.5.0-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![pnpm](https://img.shields.io/badge/pnpm-9.0.0-orange?logo=pnpm&logoColor=white)](https://pnpm.io/)
[![Kubernetes](https://img.shields.io/badge/Kubernetes-Webhook%20%2B%20Operator%20%2B%20Helm-326CE5?logo=kubernetes&logoColor=white)](charts/nullsec)
[![Hono](https://img.shields.io/badge/Server-Hono%204-E36002?logo=hono&logoColor=white)](https://hono.dev/)
[![Docker](https://img.shields.io/badge/Docker-Compose%20Ready-2496ED?logo=docker&logoColor=white)](deploy/docker)

**Apache-2.0 Zero-Knowledge Secret Vault for Developer PCs, CI/CD Pipelines & Native Kubernetes**

[Developer Quickstart](#developer-pc-quickstart) • [CI/CD & SDK](#cicd-split-tokens--sdk) • [Native Kubernetes](#native-kubernetes-support) • [Security Architecture](#zero-custom-crypto-architecture) • [Self-Hosting](#self-hosted-deployments) • [Packages](#monorepo-packages)

</div>

---

## Overview

**NullSec** (`@nsec/*`) is an open-source, strictly **Zero-Knowledge** secret management platform built with **zero custom cryptography**. Every cryptographic primitive is delegated to audited libraries: **`jose`** (IETF JWK/JWE/JWS/JWT/OIDC JWKS) and **`libsodium-wrappers-sumo`** (Argon2id, BLAKE2b, XSalsa20-Poly1305, CSPRNG, `memcmp`).

NullSec runs seamlessly everywhere:
- **Developer PCs (zero K8s required)**: Unwrap secrets in client memory using your OS Keyring and inject variables directly into any child process (`nsec run -- npm run dev`). Zero `.env` files on disk, zero `@kubernetes/client-node` bloat in `@nsec/cli` or `@nsec/sdk`.
- **Headless Dev / SSH / WSL**: Encrypt local file keyrings at rest with **Argon2id + XSalsa20-Poly1305** via `NSEC_KEYRING_PASSPHRASE`.
- **CI/CD & Docker**: Authenticate with **Zero-Knowledge split-key service tokens** (`nst_<id>_<authSecret>.<wrapKey>`) where only `blake2b(authBearer)` is stored on the server.
- **Native Kubernetes**: HashiCorp Vault-grade **MutatingAdmissionWebhook Agent Injector** (RAM-backed `tmpfs` volumes, ephemeral per-pod X25519 re-wrapping) AND **CRD Operator** (`NullSecSecret` → native Kubernetes `Secret` sync with drift healing), packaged in a production **Helm chart** (`charts/nullsec`).

---

## Developer PC Quickstart

```bash
# 1. Register identity in your OS Keyring (first user becomes server admin)
nsec register alice@example.com --server http://localhost:4000

# 2. Initialize project in your repository root
nsec init -p my-app --server http://localhost:4000

# 3. Store encrypted secrets
nsec set DATABASE_URL "postgres://localhost:5432/mydb"
nsec set STRIPE_SECRET_KEY "sk_test_..."

# 4. Run any app with secrets injected straight into process.env
nsec run -- npm run dev

# 5. Offline resilience (uses locally cached JWE ciphertext)
nsec run --offline -- npm run dev
```

Other developer commands:
- `nsec migrate .env.local` — import `.env` entries and redact values in place.
- `nsec member add bob@example.com --role developer --environments development,staging` — wrap the Project Master Key to a teammate's X25519 public JWK.
- `nsec rotate-keys` — rotate your Ed25519/X25519 JWK bundle.
- `nsec dashboard` — open the Web Admin Dashboard using a single-use `#auth=<jwt>` ticket.

---

## CI/CD Split Tokens & SDK

Generate a scoped split-key service token on an admin machine:

```bash
nsec token create -e production -n github-actions
# Returns: nst_tok_<id>_<authSecret>.<wrapKey>
```

Use it in CI/CD or non-Kubernetes servers:

```bash
NSEC_TOKEN="nst_tok_<id>_<authSecret>.<wrapKey>" nsec run -e production -- node server.js
```

Or use **`@nsec/sdk`** programmatically in Node.js:

```typescript
import { NullSec } from '@nsec/sdk';

const vault = new NullSec({
  project: 'my-app',
  env: 'production',
  serverUrl: process.env.NSEC_SERVER_URL || 'http://localhost:4000'
});

await vault.injectEnv();
const dbUrl = await vault.getSecret('DATABASE_URL');
const stopWatching = vault.watch(60_000, (secrets, version) => {
  console.log(`Secrets rotated to v${version}`);
});
```

---

## Native Kubernetes Support

Install NullSec Server, the MutatingAdmissionWebhook Agent Injector, and the CRD Operator with Helm:

```bash
helm install nullsec ./charts/nullsec \
  --namespace nullsec-system --create-namespace \
  --set injector.certManager.enabled=true
```

Enroll your cluster and grant a role access to an environment:

```bash
nsec k8s cluster register prod --mode token_review --k8s-api https://kubernetes.default.svc
nsec k8s role create payments-api \
  --cluster prod --env production \
  --namespaces payments --service-accounts api-sa \
  --public-key-file cluster.pub.jwk.json
nsec k8s grant payments-api
```

### Option A: Pod Agent Injector (In-Memory `tmpfs`, Zero etcd Secrets)

```yaml
metadata:
  annotations:
    nullsec.io/inject: "true"
    nullsec.io/project: "payments"
    nullsec.io/role: "payments-api"
    nullsec.io/env: "production"
    nullsec.io/format: "files" # files | dotenv | json | template
```

### Option B: CRD Operator (`NullSecSecret` → Native Kubernetes `Secret`)

See [`examples/k8s-operator-crd/store-and-secret.yaml`](examples/k8s-operator-crd/store-and-secret.yaml).

---

## Zero Custom Crypto Architecture

| Layer | Standard | Audited Library |
| :--- | :--- | :--- |
| Signing Keys | `EdDSA` / `Ed25519` JWK (`kid` = RFC 7638 thumbprint) | `jose` |
| Encryption Keys | `ECDH-ES+A256KW` / `X25519` JWK | `jose` |
| Secrets Envelope | Compact JWE (`alg: dir`, `enc: A256GCM`) | `jose` |
| User / K8s Key Wrap | Compact JWE (`alg: ECDH-ES+A256KW`, `enc: A256GCM`) | `jose` |
| Split Service Token Wrap | Compact JWE (`alg: A256KW`, `enc: A256GCM`) | `jose` |
| API Auth & Dashboard Tickets | `NSec-JWS` (`EdDSA`, `htm`/`htu`/`ath`/`jti`, 60s expiry) | `jose` |
| K8s OIDC JWKS Auth | Remote/local JWKS verification | `jose` |
| Hashing, KDF & Headless Keyring | BLAKE2b-256, Argon2id + XSalsa20-Poly1305, CSPRNG, `memcmp` | `libsodium-wrappers-sumo` |
| Resource IDs | Prefixed URL-safe IDs | `nanoid` |

See [`docs/pages/security/cryptography.mdx`](docs/pages/security/cryptography.mdx) for the full specification and threat model.

---

## Self-Hosted Deployments

- **Docker Compose + SQLite**: `cd deploy/docker && docker compose up -d`
- **Cloudflare Workers + D1**: see [`deploy/cloudflare/README.md`](deploy/cloudflare/README.md)
- **Kubernetes Helm Chart**: see [`charts/nullsec/`](charts/nullsec)

---

## Monorepo Packages

```text
nsec/
├── packages/
│   ├── crypto/          # @nsec/crypto — jose + libsodium-wrappers-sumo + nanoid
│   ├── core/            # @nsec/core — Zod JWK/JWE schemas, K8s DTOs, NSec-JWS client
│   ├── keyring/         # @nsec/keyring — OS Keyring + Argon2id file store
│   ├── sdk/             # @nsec/sdk — Programmatic Node.js SDK (Zero K8s deps)
│   ├── server/          # @nsec/server — Hono REST API, RBAC, K8s auth & Dashboard
│   ├── cli/             # @nsec/cli — Lightweight `nsec` CLI (Zero K8s deps)
│   ├── agent/           # @nsec/agent — tmpfs init/sidecar daemon (Zero K8s deps)
│   ├── k8s-injector/    # @nsec/k8s-injector — MutatingAdmissionWebhook + Key Broker
│   └── k8s-operator/    # @nsec/k8s-operator — NullSecSecret CRD reconciler
├── charts/nullsec/      # Production Helm chart + CRDs
├── deploy/docker/       # Multi-target Dockerfile & Docker Compose
├── deploy/cloudflare/   # Vendor-neutral Cloudflare Workers + D1 template
├── docs/                # Hostable Nextra documentation portal (@nsec/docs)
└── examples/            # Local dev, Node SDK, K8s Injector & Operator examples
```

---

## Development

```bash
pnpm install
pnpm lint
pnpm build
pnpm typecheck
pnpm test
helm lint charts/nullsec
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
