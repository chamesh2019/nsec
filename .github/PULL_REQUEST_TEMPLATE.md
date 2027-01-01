## Summary

Describe the change and why it is needed.

## Security & Architecture Checklist

- [ ] No direct imports of `node:crypto` or `globalThis.crypto.subtle` outside audited libraries in `@nsec/crypto`
- [ ] Preserves strict Zero-Knowledge server boundary (no plaintext secrets, unwrapped keys, or private keys sent to `@nsec/server`)
- [ ] Does not add `@kubernetes/client-node` to `@nsec/cli`, `@nsec/sdk`, `@nsec/core`, `@nsec/crypto`, `@nsec/keyring`, or `@nsec/agent`
- [ ] Added or updated tests covering the change
- [ ] Added a changeset (`pnpm changeset`) if this impacts a published package

## Verification

Paste the commands executed and their results (`pnpm lint`, `pnpm typecheck`, `pnpm build`, `pnpm test`, `helm lint charts/nullsec`).
