# Local Developer PC Runtime Injection Example

No Kubernetes required. Secrets are unwrapped in memory from your OS Keyring and injected directly into `process.env`.

```bash
nsec register dev@example.com --server http://localhost:4000
nsec init -p my-local-app --server http://localhost:4000
nsec set DATABASE_URL "postgres://localhost:5432/app"
nsec run -- node app.mjs
```
