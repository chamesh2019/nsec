# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.4.x   | Yes       |
| < 0.4.0 | No (upgrade to 0.4.x) |

## Architectural Security Invariants

NullSec enforces the following non-negotiable security invariants:

1. **Zero Custom Cryptography**: All cryptographic primitives are delegated to audited libraries (`jose` for IETF JWK/JWE/JWS/JWT and `libsodium-wrappers-sumo` for Argon2id, BLAKE2b, XSalsa20-Poly1305, CSPRNG, and constant-time equality). Direct usage of `node:crypto` or `globalThis.crypto.subtle` is forbidden in workspace packages.
2. **Strict Zero-Knowledge Server Boundary**: `@nsec/server` never receives plaintext secrets, unwrapped Project Master Keys, or private keys from developers, CI/CD pipelines, or Kubernetes workloads.
3. **Replay Protection**: Request signatures (`NSec-JWS`) and dashboard tickets (`nsec-ticket+jwt`) require short expiration windows (`60s`) and single-use `jti` nonces persisted in the database adapter.
4. **Project-Level RBAC**: Every project, secret, member, token, and Kubernetes role endpoint enforces explicit project membership and role permissions (`admin`, `developer`, `viewer`).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through GitHub **Private Vulnerability Reporting** (Security tab → "Report a vulnerability") or contact the maintainers directly. Please include:
- Affected package(s) and version
- Reproduction steps or proof of concept
- Potential security impact and suggested remediation (if available)

We aim to acknowledge reports within 48 hours and provide an initial remediation plan within 7 days.
