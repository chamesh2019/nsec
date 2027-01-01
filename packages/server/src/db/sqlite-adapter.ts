import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import type { ProjectDTO, ProjectMemberDTO, ServerUserRole, WrappedProjectKeyDTO } from '@nsec/core';
import type {
  DatabaseAdapter,
  StoredInviteTokenRecord,
  StoredK8sClusterRecord,
  StoredK8sRoleRecord,
  StoredSecretsRecord,
  StoredServiceTokenRecord,
  StoredSessionRecord,
  StoredUserRecord
} from './types.js';

export class SqliteDatabaseAdapter implements DatabaseAdapter {
  private readonly db: any;

  constructor(dbPath = ':memory:') {
    if (dbPath !== ':memory:') {
      const dir = path.dirname(dbPath);
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
    }
    const req = createRequire(import.meta.url || 'file:///app/index.js');
    const { DatabaseSync } = req('node:sqlite');
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec(`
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
    `);
  }

  async ping(): Promise<boolean> {
    this.db.prepare('SELECT 1').get();
    return true;
  }

  // --- Users ---

  async saveUser(user: StoredUserRecord): Promise<void> {
    this.db
      .prepare(`
        INSERT INTO users (id, email, role, signing_key_jwk, encryption_key_jwk, signing_kid, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          email = excluded.email,
          role = excluded.role,
          signing_key_jwk = excluded.signing_key_jwk,
          encryption_key_jwk = excluded.encryption_key_jwk,
          signing_kid = excluded.signing_kid
      `)
      .run(
        user.id,
        user.email,
        user.role || 'member',
        JSON.stringify(user.publicKeys.signingKeyJwk),
        JSON.stringify(user.publicKeys.encryptionKeyJwk),
        user.signingKid,
        user.createdAt
      );
  }

  async getUserById(id: string): Promise<StoredUserRecord | null> {
    const row = this.db.prepare('SELECT * FROM users WHERE id = ?').get(id) as any;
    return row ? this.mapUser(row) : null;
  }

  async getUserByEmail(email: string): Promise<StoredUserRecord | null> {
    const row = this.db.prepare('SELECT * FROM users WHERE email = ? COLLATE NOCASE').get(email) as any;
    return row ? this.mapUser(row) : null;
  }

  async getUserBySigningKid(signingKid: string): Promise<StoredUserRecord | null> {
    const row = this.db.prepare('SELECT * FROM users WHERE signing_kid = ?').get(signingKid) as any;
    return row ? this.mapUser(row) : null;
  }

  async listUsers(): Promise<StoredUserRecord[]> {
    const rows = this.db.prepare('SELECT * FROM users ORDER BY created_at ASC').all() as any[];
    return rows.map((r) => this.mapUser(r));
  }

  async countUsers(): Promise<number> {
    const row = this.db.prepare('SELECT COUNT(*) as count FROM users').get() as { count: number };
    return Number(row?.count || 0);
  }

  async updateUserRole(userId: string, role: ServerUserRole): Promise<void> {
    this.db.prepare('UPDATE users SET role = ? WHERE id = ?').run(role, userId);
  }

  private mapUser(row: any): StoredUserRecord {
    return {
      id: row.id,
      email: row.email,
      role: (row.role as ServerUserRole) || 'member',
      signingKid: row.signing_kid,
      publicKeys: {
        signingKeyJwk: JSON.parse(row.signing_key_jwk),
        encryptionKeyJwk: JSON.parse(row.encryption_key_jwk)
      },
      createdAt: row.created_at
    };
  }

  // --- Sessions & Replay Nonces ---

  async saveSession(session: StoredSessionRecord): Promise<void> {
    this.db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(Date.now());
    this.db
      .prepare('INSERT OR REPLACE INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)')
      .run(session.tokenHash, session.userId, session.expiresAt, session.createdAt);
  }

  async getSession(tokenHash: string): Promise<StoredSessionRecord | null> {
    const row = this.db.prepare('SELECT * FROM sessions WHERE token_hash = ?').get(tokenHash) as any;
    if (!row) return null;
    if (Number(row.expires_at) <= Date.now()) {
      this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
      return null;
    }
    return {
      tokenHash: row.token_hash,
      userId: row.user_id,
      expiresAt: Number(row.expires_at),
      createdAt: Number(row.created_at)
    };
  }

  async deleteSession(tokenHash: string): Promise<boolean> {
    const res = this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
    return Number(res.changes ?? 0) > 0;
  }

  async consumeNonce(jti: string, expiresAtMs: number): Promise<boolean> {
    const now = Date.now();
    this.db.prepare('DELETE FROM used_nonces WHERE expires_at <= ?').run(now);
    const res = this.db
      .prepare('INSERT OR IGNORE INTO used_nonces (jti, expires_at) VALUES (?, ?)')
      .run(jti, expiresAtMs);
    return Number(res.changes ?? 0) === 1;
  }

  // --- Invite Tokens ---

  async saveInviteToken(record: StoredInviteTokenRecord): Promise<void> {
    this.db
      .prepare(`
        INSERT INTO invite_tokens (id, email, token_hash, role, invited_by, expires_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `)
      .run(
        record.id,
        record.email,
        record.tokenHash,
        record.role || 'member',
        record.invitedBy,
        record.expiresAt || null,
        record.createdAt
      );
  }

  async getInviteTokenByHash(tokenHash: string): Promise<StoredInviteTokenRecord | null> {
    const row = this.db.prepare('SELECT * FROM invite_tokens WHERE token_hash = ?').get(tokenHash) as any;
    return row ? this.mapInvite(row) : null;
  }

  async listInviteTokens(): Promise<StoredInviteTokenRecord[]> {
    const rows = this.db.prepare('SELECT * FROM invite_tokens ORDER BY created_at DESC').all() as any[];
    return rows.map((r) => this.mapInvite(r));
  }

  async deleteInviteToken(tokenId: string): Promise<boolean> {
    const res = this.db.prepare('DELETE FROM invite_tokens WHERE id = ?').run(tokenId);
    return Number(res.changes ?? 0) > 0;
  }

  private mapInvite(row: any): StoredInviteTokenRecord {
    return {
      id: row.id,
      email: row.email,
      tokenHash: row.token_hash,
      role: (row.role as ServerUserRole) || 'member',
      invitedBy: row.invited_by,
      expiresAt: row.expires_at || undefined,
      createdAt: row.created_at
    };
  }

  // --- Projects ---

  async saveProject(project: ProjectDTO): Promise<void> {
    this.db
      .prepare(`
        INSERT INTO projects (id, name, environments_json, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          name = excluded.name,
          environments_json = excluded.environments_json,
          updated_at = excluded.updated_at
      `)
      .run(project.id, project.name, JSON.stringify(project.environments), project.createdAt, project.updatedAt);

    if (project.members && project.members.length > 0) {
      for (const m of project.members) {
        await this.addProjectMember(project.id, m);
      }
    }
  }

  async getProject(idOrName: string): Promise<ProjectDTO | null> {
    const row = this.db.prepare('SELECT * FROM projects WHERE id = ? OR name = ?').get(idOrName, idOrName) as any;
    if (!row) return null;

    const memberRows = this.db.prepare('SELECT * FROM project_members WHERE project_id = ?').all(row.id) as any[];
    return {
      id: row.id,
      name: row.name,
      environments: JSON.parse(row.environments_json),
      members: memberRows.map((m) => ({
        userId: m.user_id,
        email: m.email,
        role: m.role,
        environments: JSON.parse(m.environments_json),
        joinedAt: m.joined_at
      })),
      createdAt: row.created_at,
      updatedAt: row.updated_at
    };
  }

  async getProjectsForUser(userId: string): Promise<ProjectDTO[]> {
    const rows = this.db
      .prepare(`
        SELECT DISTINCT p.id FROM projects p
        JOIN project_members pm ON p.id = pm.project_id
        WHERE pm.user_id = ?
        ORDER BY p.updated_at DESC
      `)
      .all(userId) as Array<{ id: string }>;

    const results: ProjectDTO[] = [];
    for (const r of rows) {
      const proj = await this.getProject(r.id);
      if (proj) results.push(proj);
    }
    return results;
  }

  async addProjectMember(projectId: string, member: ProjectMemberDTO): Promise<void> {
    this.db
      .prepare(`
        INSERT INTO project_members (project_id, user_id, email, role, environments_json, joined_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(project_id, user_id) DO UPDATE SET
          email = excluded.email,
          role = excluded.role,
          environments_json = excluded.environments_json
      `)
      .run(projectId, member.userId, member.email, member.role, JSON.stringify(member.environments), member.joinedAt);
  }

  async removeProjectMember(projectId: string, userId: string): Promise<boolean> {
    const res = this.db
      .prepare('DELETE FROM project_members WHERE project_id = ? AND user_id = ?')
      .run(projectId, userId);
    this.db.prepare('DELETE FROM project_keys WHERE project_id = ? AND principal_id = ?').run(projectId, userId);
    return Number(res.changes ?? 0) > 0;
  }

  // --- Secrets & Keys ---

  async saveSecrets(record: StoredSecretsRecord): Promise<void> {
    this.db
      .prepare(`
        INSERT INTO project_secrets (project_id, environment, jwe, version, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(project_id, environment) DO UPDATE SET
          jwe = excluded.jwe,
          version = excluded.version,
          updated_at = excluded.updated_at
      `)
      .run(record.projectId, record.environment, record.secretsPayload.jwe, record.version, record.updatedAt);

    for (const [principalId, wrapped] of Object.entries(record.projectKeys)) {
      await this.saveProjectKey(record.projectId, record.environment, principalId, wrapped);
    }
  }

  async getSecrets(projectId: string, environment: string): Promise<StoredSecretsRecord | null> {
    const row = this.db
      .prepare('SELECT * FROM project_secrets WHERE project_id = ? AND environment = ?')
      .get(projectId, environment) as any;
    if (!row) return null;

    const keyRows = this.db
      .prepare('SELECT * FROM project_keys WHERE project_id = ? AND environment = ?')
      .all(projectId, environment) as any[];

    const projectKeys: Record<string, WrappedProjectKeyDTO> = {};
    for (const k of keyRows) {
      projectKeys[k.principal_id] = {
        jwe: k.jwe,
        alg: k.alg,
        ...(k.kid ? { kid: k.kid } : {})
      };
    }

    return {
      projectId: row.project_id,
      environment: row.environment,
      secretsPayload: {
        jwe: row.jwe,
        version: Number(row.version)
      },
      projectKeys,
      version: Number(row.version),
      updatedAt: row.updated_at
    };
  }

  async saveProjectKey(
    projectId: string,
    environment: string,
    principalId: string,
    wrappedKey: WrappedProjectKeyDTO
  ): Promise<void> {
    this.db
      .prepare(`
        INSERT INTO project_keys (project_id, environment, principal_id, jwe, alg, kid, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(project_id, environment, principal_id) DO UPDATE SET
          jwe = excluded.jwe,
          alg = excluded.alg,
          kid = excluded.kid,
          updated_at = excluded.updated_at
      `)
      .run(
        projectId,
        environment,
        principalId,
        wrappedKey.jwe,
        wrappedKey.alg,
        wrappedKey.kid || null,
        new Date().toISOString()
      );
  }

  async deleteProjectKey(projectId: string, environment: string, principalId: string): Promise<boolean> {
    const res = this.db
      .prepare('DELETE FROM project_keys WHERE project_id = ? AND environment = ? AND principal_id = ?')
      .run(projectId, environment, principalId);
    return Number(res.changes ?? 0) > 0;
  }

  // --- Service Tokens ---

  async saveServiceToken(tokenRecord: StoredServiceTokenRecord): Promise<void> {
    this.db
      .prepare(`
        INSERT INTO service_tokens (id, project_id, environment, name, token_hash, expires_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `)
      .run(
        tokenRecord.id,
        tokenRecord.projectId,
        tokenRecord.environment,
        tokenRecord.name,
        tokenRecord.tokenHash,
        tokenRecord.expiresAt || null,
        tokenRecord.createdAt
      );
  }

  async getServiceTokenByHash(tokenHash: string): Promise<StoredServiceTokenRecord | null> {
    const row = this.db.prepare('SELECT * FROM service_tokens WHERE token_hash = ?').get(tokenHash) as any;
    if (!row) return null;
    return this.mapServiceToken(row);
  }

  async listServiceTokens(projectId: string): Promise<StoredServiceTokenRecord[]> {
    const rows = this.db
      .prepare('SELECT * FROM service_tokens WHERE project_id = ? ORDER BY created_at DESC')
      .all(projectId) as any[];
    return rows.map((r) => this.mapServiceToken(r));
  }

  async deleteServiceToken(projectId: string, tokenId: string): Promise<boolean> {
    const row = this.db
      .prepare('SELECT environment FROM service_tokens WHERE project_id = ? AND id = ?')
      .get(projectId, tokenId) as any;
    const res = this.db.prepare('DELETE FROM service_tokens WHERE project_id = ? AND id = ?').run(projectId, tokenId);
    if (row) {
      await this.deleteProjectKey(projectId, row.environment, tokenId);
    }
    return Number(res.changes ?? 0) > 0;
  }

  private mapServiceToken(row: any): StoredServiceTokenRecord {
    return {
      id: row.id,
      projectId: row.project_id,
      environment: row.environment,
      name: row.name,
      tokenHash: row.token_hash,
      expiresAt: row.expires_at || undefined,
      createdAt: row.created_at
    };
  }

  // --- Kubernetes Clusters & Roles ---

  async saveK8sCluster(cluster: StoredK8sClusterRecord): Promise<void> {
    this.db
      .prepare(`
        INSERT INTO k8s_clusters (
          id, name, mode, issuer, jwks_uri, local_jwks_json, k8s_api_url, ca_cert_pem, reviewer_jwt, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          name = excluded.name,
          mode = excluded.mode,
          issuer = excluded.issuer,
          jwks_uri = excluded.jwks_uri,
          local_jwks_json = excluded.local_jwks_json,
          k8s_api_url = excluded.k8s_api_url,
          ca_cert_pem = excluded.ca_cert_pem,
          reviewer_jwt = excluded.reviewer_jwt
      `)
      .run(
        cluster.id,
        cluster.name,
        cluster.mode,
        cluster.issuer || null,
        cluster.jwksUri || null,
        cluster.localJwks ? JSON.stringify(cluster.localJwks) : null,
        cluster.kubernetesApiUrl || null,
        cluster.caCertPem || null,
        cluster.reviewerJwt || null,
        cluster.createdAt
      );
  }

  async getK8sCluster(idOrName: string): Promise<StoredK8sClusterRecord | null> {
    const row = this.db.prepare('SELECT * FROM k8s_clusters WHERE id = ? OR name = ?').get(idOrName, idOrName) as any;
    return row ? this.mapK8sCluster(row) : null;
  }

  async listK8sClusters(): Promise<StoredK8sClusterRecord[]> {
    const rows = this.db.prepare('SELECT * FROM k8s_clusters ORDER BY created_at ASC').all() as any[];
    return rows.map((r) => this.mapK8sCluster(r));
  }

  async deleteK8sCluster(id: string): Promise<boolean> {
    const res = this.db.prepare('DELETE FROM k8s_clusters WHERE id = ?').run(id);
    return Number(res.changes ?? 0) > 0;
  }

  private mapK8sCluster(row: any): StoredK8sClusterRecord {
    return {
      id: row.id,
      name: row.name,
      mode: row.mode,
      issuer: row.issuer || undefined,
      jwksUri: row.jwks_uri || undefined,
      localJwks: row.local_jwks_json ? JSON.parse(row.local_jwks_json) : undefined,
      kubernetesApiUrl: row.k8s_api_url || undefined,
      caCertPem: row.ca_cert_pem || undefined,
      reviewerJwt: row.reviewer_jwt || undefined,
      createdAt: row.created_at
    };
  }

  async saveK8sRole(role: StoredK8sRoleRecord): Promise<void> {
    this.db
      .prepare(`
        INSERT INTO k8s_roles (
          id, name, cluster_id, project_id, environment,
          allowed_namespaces_json, allowed_service_accounts_json,
          encryption_public_jwk, audience, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          name = excluded.name,
          cluster_id = excluded.cluster_id,
          environment = excluded.environment,
          allowed_namespaces_json = excluded.allowed_namespaces_json,
          allowed_service_accounts_json = excluded.allowed_service_accounts_json,
          encryption_public_jwk = excluded.encryption_public_jwk,
          audience = excluded.audience
      `)
      .run(
        role.id,
        role.name,
        role.clusterId,
        role.projectId,
        role.environment,
        JSON.stringify(role.allowedNamespaces),
        JSON.stringify(role.allowedServiceAccounts),
        JSON.stringify(role.encryptionPublicJwk),
        role.audience,
        role.createdAt
      );
  }

  async getK8sRole(idOrName: string): Promise<StoredK8sRoleRecord | null> {
    const row = this.db.prepare('SELECT * FROM k8s_roles WHERE id = ? OR name = ?').get(idOrName, idOrName) as any;
    return row ? this.mapK8sRole(row) : null;
  }

  async listK8sRoles(projectId: string): Promise<StoredK8sRoleRecord[]> {
    const rows = this.db
      .prepare('SELECT * FROM k8s_roles WHERE project_id = ? ORDER BY created_at ASC')
      .all(projectId) as any[];
    return rows.map((r) => this.mapK8sRole(r));
  }

  async deleteK8sRole(projectId: string, roleId: string): Promise<boolean> {
    const row = this.db
      .prepare('SELECT environment FROM k8s_roles WHERE project_id = ? AND id = ?')
      .get(projectId, roleId) as any;
    const res = this.db.prepare('DELETE FROM k8s_roles WHERE project_id = ? AND id = ?').run(projectId, roleId);
    if (row) {
      await this.deleteProjectKey(projectId, row.environment, roleId);
    }
    return Number(res.changes ?? 0) > 0;
  }

  private mapK8sRole(row: any): StoredK8sRoleRecord {
    return {
      id: row.id,
      name: row.name,
      clusterId: row.cluster_id,
      projectId: row.project_id,
      environment: row.environment,
      allowedNamespaces: JSON.parse(row.allowed_namespaces_json),
      allowedServiceAccounts: JSON.parse(row.allowed_service_accounts_json),
      encryptionPublicJwk: JSON.parse(row.encryption_public_jwk),
      audience: row.audience,
      createdAt: row.created_at
    };
  }
}
