# NullSec Repository Rulebook (`AGENTS.md`)

All contributors and AI agents working in this repository MUST follow these invariants:

1. **Zero Custom Cryptography**:
   - NEVER import `node:crypto` or call `globalThis.crypto.subtle` anywhere in `packages/`, `apps/`, or `deploy/`.
   - ALL cryptographic operations MUST live in `@nsec/crypto` and delegate solely to:
     - `jose` (IETF JWK, JWE, JWS, JWT, OIDC JWKS)
     - `libsodium-wrappers-sumo` (Argon2id, BLAKE2b, XSalsa20-Poly1305, CSPRNG, `memcmp`)
     - `nanoid` (prefixed resource IDs)
2. **Strict End-to-End Zero-Knowledge**:
   - `@nsec/server` must NEVER see plaintext secrets, unwrapped Project Master Keys, or private keys for humans, CI/CD tokens, or Kubernetes workloads.
   - CI/CD service tokens MUST use split-key format (`nst_<id>_<authSecret>.<wrapKey>`). Only `blake2b(authBearer)` is stored on the server.
3. **Preserve Developer PC Workflows**:
   - `@kubernetes/client-node` MUST ONLY be a dependency of `@nsec/k8s-injector` and `@nsec/k8s-operator`.
   - NEVER add `@kubernetes/client-node` to `@nsec/cli`, `@nsec/sdk`, `@nsec/core`, `@nsec/crypto`, `@nsec/keyring`, or `@nsec/agent`.
4. **Server Security & RBAC**:
   - Every project, secret, member, token, and K8s role route must verify authentication and project-level RBAC (`admin`, `developer`, `viewer`) + environment scope.
   - Sessions and `jti` replay nonces must be persisted in `DatabaseAdapter` (no process-local replay maps).
5. **Pure ESM & Licensing**:
   - All packages use `"type": "module"`, `"license": "Apache-2.0"`, and `"engines": { "node": ">=22.5.0" }`.
   - Default server URL is `http://localhost:4000` (overridable via `NSEC_SERVER_URL` / `NULLSEC_SERVER_URL`). Do not hardcode personal URLs.
