-- NullSec v0.4.0 Relational Database Schema (SQLite & Cloudflare D1)
-- Zero-Knowledge: stores only public JWKs, compact JWE ciphertexts, BLAKE2b hashes, and policies.

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  role TEXT NOT NULL DEFAULT 'member',
  signing_key_jwk TEXT NOT NULL,
  encryption_key_jwk TEXT NOT NULL,
  signing_kid TEXT UNIQUE NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS used_nonces (
  jti TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  name TEXT UNIQUE NOT NULL,
  environments_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS project_members (
  project_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  email TEXT NOT NULL,
  role TEXT NOT NULL,
  environments_json TEXT NOT NULL,
  joined_at TEXT NOT NULL,
  PRIMARY KEY (project_id, user_id),
  FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS project_secrets (
  project_id TEXT NOT NULL,
  environment TEXT NOT NULL,
  jwe TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (project_id, environment),
  FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS project_keys (
  project_id TEXT NOT NULL,
  environment TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  jwe TEXT NOT NULL,
  alg TEXT NOT NULL,
  kid TEXT,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (project_id, environment, principal_id),
  FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS service_tokens (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  environment TEXT NOT NULL,
  name TEXT NOT NULL,
  token_hash TEXT UNIQUE NOT NULL,
  expires_at TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS invite_tokens (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  token_hash TEXT UNIQUE NOT NULL,
  role TEXT NOT NULL DEFAULT 'member',
  invited_by TEXT NOT NULL,
  expires_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS k8s_clusters (
  id TEXT PRIMARY KEY,
  name TEXT UNIQUE NOT NULL,
  mode TEXT NOT NULL,
  issuer TEXT,
  jwks_uri TEXT,
  local_jwks_json TEXT,
  k8s_api_url TEXT,
  ca_cert_pem TEXT,
  reviewer_jwt TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS k8s_roles (
  id TEXT PRIMARY KEY,
  name TEXT UNIQUE NOT NULL,
  cluster_id TEXT NOT NULL,
  project_id TEXT NOT NULL,
  environment TEXT NOT NULL,
  allowed_namespaces_json TEXT NOT NULL,
  allowed_service_accounts_json TEXT NOT NULL,
  encryption_public_jwk TEXT NOT NULL,
  audience TEXT NOT NULL DEFAULT 'nullsec',
  created_at TEXT NOT NULL,
  FOREIGN KEY (cluster_id) REFERENCES k8s_clusters(id) ON DELETE CASCADE,
  FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_users_signing_kid ON users(signing_kid);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_used_nonces_exp ON used_nonces(expires_at);
CREATE INDEX IF NOT EXISTS idx_service_tokens_hash ON service_tokens(token_hash);
CREATE INDEX IF NOT EXISTS idx_service_tokens_project ON service_tokens(project_id);
CREATE INDEX IF NOT EXISTS idx_invite_tokens_hash ON invite_tokens(token_hash);
CREATE INDEX IF NOT EXISTS idx_k8s_roles_project ON k8s_roles(project_id);
CREATE INDEX IF NOT EXISTS idx_k8s_roles_name ON k8s_roles(name);
