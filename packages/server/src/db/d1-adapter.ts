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

export interface D1Database {
  prepare(query: string): D1PreparedStatement;
  batch<T = unknown>(statements: D1PreparedStatement[]): Promise<D1Result<T>[]>;
  exec(query: string): Promise<D1ExecResult>;
}

export interface D1PreparedStatement {
  bind(...values: unknown[]): D1PreparedStatement;
  first<T = unknown>(colName?: string): Promise<T | null>;
  run(): Promise<D1Result>;
  all<T = unknown>(): Promise<D1Result<T>>;
}

export interface D1Result<T = unknown> {
  results: T[];
  success: boolean;
  error?: string;
  meta: Record<string, unknown>;
}

export interface D1ExecResult {
  count: number;
  duration: number;
}

export class D1DatabaseAdapter implements DatabaseAdapter {
  private readonly db: D1Database;

  constructor(d1: D1Database) {
    this.db = d1;
  }

  async ping(): Promise<boolean> {
    await this.db.prepare('SELECT 1').first();
    return true;
  }

  // --- Users ---

  async saveUser(user: StoredUserRecord): Promise<void> {
    const role = user.role || 'member';
    const existing = await this.getUserByEmail(user.email);
    if (existing) {
      await this.db
        .prepare(`
          UPDATE users
          SET role = ?, signing_key_jwk = ?, encryption_key_jwk = ?, signing_kid = ?
          WHERE LOWER(email) = LOWER(?)
        `)
        .bind(
          role,
          JSON.stringify(user.publicKeys.signingKeyJwk),
          JSON.stringify(user.publicKeys.encryptionKeyJwk),
          user.signingKid,
          user.email
        )
        .run();
    } else {
      await this.db
        .prepare(`
          INSERT INTO users (id, email, role, signing_key_jwk, encryption_key_jwk, signing_kid, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?)
        `)
        .bind(
          user.id,
          user.email,
          role,
          JSON.stringify(user.publicKeys.signingKeyJwk),
          JSON.stringify(user.publicKeys.encryptionKeyJwk),
          user.signingKid,
          user.createdAt
        )
        .run();
    }
  }

  async getUserById(id: string): Promise<StoredUserRecord | null> {
    const row = await this.db.prepare('SELECT * FROM users WHERE id = ?').bind(id).first<any>();
    return row ? this.mapUser(row) : null;
  }

  async getUserByEmail(email: string): Promise<StoredUserRecord | null> {
    const row = await this.db.prepare('SELECT * FROM users WHERE LOWER(email) = LOWER(?)').bind(email).first<any>();
    return row ? this.mapUser(row) : null;
  }

  async getUserBySigningKid(signingKid: string): Promise<StoredUserRecord | null> {
    const row = await this.db.prepare('SELECT * FROM users WHERE signing_kid = ?').bind(signingKid).first<any>();
    return row ? this.mapUser(row) : null;
  }

  async countUsers(): Promise<number> {
    const row = await this.db.prepare('SELECT COUNT(*) as count FROM users').first<any>();
    if (row === null || row === undefined) return 0;
    if (typeof row === 'number') return row;
    return Number(row.count ?? row['COUNT(*)'] ?? Object.values(row)[0] ?? 0);
  }

  async listUsers(): Promise<StoredUserRecord[]> {
    const res = await this.db.prepare('SELECT * FROM users ORDER BY created_at ASC').all<any>();
    return (res.results || []).map((row) => this.mapUser(row));
  }

  async updateUserRole(userId: string, role: ServerUserRole): Promise<void> {
    await this.db.prepare('UPDATE users SET role = ? WHERE id = ?').bind(role, userId).run();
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
    await this.db.prepare('DELETE FROM sessions WHERE expires_at <= ?').bind(Date.now()).run();
    await this.db
      .prepare('INSERT OR REPLACE INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)')
      .bind(session.tokenHash, session.userId, session.expiresAt, session.createdAt)
      .run();
  }

  async getSession(tokenHash: string): Promise<StoredSessionRecord | null> {
    const row = await this.db.prepare('SELECT * FROM sessions WHERE token_hash = ?').bind(tokenHash).first<any>();
    if (!row) return null;
    if (Number(row.expires_at) <= Date.now()) {
      await this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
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
    const res = await this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
    return Number(res.meta?.changes ?? 0) > 0;
  }

  async consumeNonce(jti: string, expiresAtMs: number): Promise<boolean> {
    await this.db.prepare('DELETE FROM used_nonces WHERE expires_at <= ?').bind(Date.now()).run();
    const res = await this.db
      .prepare('INSERT OR IGNORE INTO used_nonces (jti, expires_at) VALUES (?, ?)')
      .bind(jti, expiresAtMs)
      .run();
    return Number(res.meta?.changes ?? 0) === 1;
  }

  // --- Invite Tokens ---

  async saveInviteToken(record: StoredInviteTokenRecord): Promise<void> {
    await this.db
      .prepare(`
        INSERT INTO invite_tokens (id, email, token_hash, role, invited_by, expires_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `)
      .bind(
        record.id,
        record.email,
        record.tokenHash,
        record.role,
        record.invitedBy,
        record.expiresAt || null,
        record.createdAt
      )
      .run();
  }

  async getInviteTokenByHash(tokenHash: string): Promise<StoredInviteTokenRecord | null> {
    const row = await this.db.prepare('SELECT * FROM invite_tokens WHERE token_hash = ?').bind(tokenHash).first<any>();
    return row ? this.mapInvite(row) : null;
  }

  async listInviteTokens(): Promise<StoredInviteTokenRecord[]> {
    const res = await this.db.prepare('SELECT * FROM invite_tokens ORDER BY created_at DESC').all<any>();
    return (res.results || []).map((row) => this.mapInvite(row));
  }

  async deleteInviteToken(tokenId: string): Promise<boolean> {
    const res = await this.db.prepare('DELETE FROM invite_tokens WHERE id = ?').bind(tokenId).run();
    return Number(res.meta?.changes ?? 0) > 0;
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
    await this.db
      .prepare(`
        INSERT INTO projects (id, name, environments_json, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          name = excluded.name,
          environments_json = excluded.environments_json,
          updated_at = excluded.updated_at
      `)
      .bind(project.id, project.name, JSON.stringify(project.environments), project.createdAt, project.updatedAt)
      .run();

    for (const m of project.members || []) {
      await this.addProjectMember(project.id, m);
    }
  }

  async getProject(idOrName: string): Promise<ProjectDTO | null> {
    const row = await this.db
      .prepare('SELECT * FROM projects WHERE id = ? OR name = ?')
      .bind(idOrName, idOrName)
      .first<any>();
    if (!row) return null;

    const membersResult = await this.db
      .prepare('SELECT * FROM project_members WHERE project_id = ?')
      .bind(row.id)
      .all<any>();

    const members: ProjectMemberDTO[] = (membersResult.results || []).map((m: any) => ({
      userId: m.user_id,
      email: m.email,
      role: m.role,
      environments: JSON.parse(m.environments_json || '[]'),
      joinedAt: m.joined_at
    }));

    return {
      id: row.id,
      name: row.name,
      environments: JSON.parse(row.environments_json || '[]'),
      members,
      createdAt: row.created_at,
      updatedAt: row.updated_at
    };
  }

  async getProjectsForUser(userId: string): Promise<ProjectDTO[]> {
    const memberRows = await this.db
      .prepare('SELECT DISTINCT project_id FROM project_members WHERE user_id = ?')
      .bind(userId)
      .all<{ project_id: string }>();

    const list: ProjectDTO[] = [];
    for (const r of memberRows.results || []) {
      const p = await this.getProject(r.project_id);
      if (p) list.push(p);
    }
    return list;
  }

  async addProjectMember(projectId: string, member: ProjectMemberDTO): Promise<void> {
    await this.db
      .prepare(`
        INSERT INTO project_members (project_id, user_id, email, role, environments_json, joined_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(project_id, user_id) DO UPDATE SET
          email = excluded.email,
          role = excluded.role,
          environments_json = excluded.environments_json
      `)
      .bind(projectId, member.userId, member.email, member.role, JSON.stringify(member.environments), member.joinedAt)
      .run();
  }

  async removeProjectMember(projectId: string, userId: string): Promise<boolean> {
    const res = await this.db
      .prepare('DELETE FROM project_members WHERE project_id = ? AND user_id = ?')
      .bind(projectId, userId)
      .run();
    await this.db
      .prepare('DELETE FROM project_keys WHERE project_id = ? AND principal_id = ?')
      .bind(projectId, userId)
      .run();
    return Number(res.meta?.changes ?? 0) > 0;
  }

  // --- Secrets & Keys ---

  async saveSecrets(record: StoredSecretsRecord): Promise<void> {
    await this.db
      .prepare(`
        INSERT INTO project_secrets (project_id, environment, jwe, version, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(project_id, environment) DO UPDATE SET
          jwe = excluded.jwe,
          version = excluded.version,
          updated_at = excluded.updated_at
      `)
      .bind(record.projectId, record.environment, record.secretsPayload.jwe, record.version, record.updatedAt)
      .run();

    for (const [principalId, wrapped] of Object.entries(record.projectKeys)) {
      await this.saveProjectKey(record.projectId, record.environment, principalId, wrapped);
    }
  }

  async getSecrets(projectId: string, environment: string): Promise<StoredSecretsRecord | null> {
    const secRow = await this.db
      .prepare('SELECT * FROM project_secrets WHERE project_id = ? AND environment = ?')
      .bind(projectId, environment)
      .first<any>();
    if (!secRow) return null;

    const keyRows = await this.db
      .prepare('SELECT * FROM project_keys WHERE project_id = ? AND environment = ?')
      .bind(projectId, environment)
      .all<any>();

    const projectKeys: Record<string, WrappedProjectKeyDTO> = {};
    for (const k of keyRows.results || []) {
      projectKeys[k.principal_id] = {
        jwe: k.jwe,
        alg: k.alg,
        ...(k.kid ? { kid: k.kid } : {})
      };
    }

    return {
      projectId: secRow.project_id,
      environment: secRow.environment,
      secretsPayload: {
        jwe: secRow.jwe,
        version: Number(secRow.version)
      },
      projectKeys,
      version: Number(secRow.version),
      updatedAt: secRow.updated_at
    };
  }

  async saveProjectKey(
    projectId: string,
    environment: string,
    principalId: string,
    wrappedKey: WrappedProjectKeyDTO
  ): Promise<void> {
    await this.db
      .prepare(`
        INSERT INTO project_keys (project_id, environment, principal_id, jwe, alg, kid, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(project_id, environment, principal_id) DO UPDATE SET
          jwe = excluded.jwe,
          alg = excluded.alg,
          kid = excluded.kid,
          updated_at = excluded.updated_at
      `)
      .bind(
        projectId,
        environment,
        principalId,
        wrappedKey.jwe,
        wrappedKey.alg,
        wrappedKey.kid || null,
        new Date().toISOString()
      )
      .run();
  }

  async deleteProjectKey(projectId: string, environment: string, principalId: string): Promise<boolean> {
    const res = await this.db
      .prepare('DELETE FROM project_keys WHERE project_id = ? AND environment = ? AND principal_id = ?')
      .bind(projectId, environment, principalId)
      .run();
    return Number(res.meta?.changes ?? 0) > 0;
  }

  // --- Service Tokens ---

  async saveServiceToken(tokenRecord: StoredServiceTokenRecord): Promise<void> {
    await this.db
      .prepare(`
        INSERT INTO service_tokens (id, project_id, environment, name, token_hash, expires_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `)
      .bind(
        tokenRecord.id,
        tokenRecord.projectId,
        tokenRecord.environment,
        tokenRecord.name,
        tokenRecord.tokenHash,
        tokenRecord.expiresAt || null,
        tokenRecord.createdAt
      )
      .run();
  }

  async getServiceTokenByHash(tokenHash: string): Promise<StoredServiceTokenRecord | null> {
    const row = await this.db.prepare('SELECT * FROM service_tokens WHERE token_hash = ?').bind(tokenHash).first<any>();
    return row ? this.mapServiceToken(row) : null;
  }

  async listServiceTokens(projectId: string): Promise<StoredServiceTokenRecord[]> {
    const res = await this.db
      .prepare('SELECT * FROM service_tokens WHERE project_id = ? ORDER BY created_at DESC')
      .bind(projectId)
      .all<any>();
    return (res.results || []).map((r) => this.mapServiceToken(r));
  }

  async deleteServiceToken(projectId: string, tokenId: string): Promise<boolean> {
    const row = await this.db
      .prepare('SELECT environment FROM service_tokens WHERE project_id = ? AND id = ?')
      .bind(projectId, tokenId)
      .first<any>();
    const res = await this.db
      .prepare('DELETE FROM service_tokens WHERE project_id = ? AND id = ?')
      .bind(projectId, tokenId)
      .run();
    if (row) {
      await this.deleteProjectKey(projectId, row.environment, tokenId);
    }
    return Number(res.meta?.changes ?? 0) > 0;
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
    await this.db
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
      .bind(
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
      )
      .run();
  }

  async getK8sCluster(idOrName: string): Promise<StoredK8sClusterRecord | null> {
    const row = await this.db
      .prepare('SELECT * FROM k8s_clusters WHERE id = ? OR name = ?')
      .bind(idOrName, idOrName)
      .first<any>();
    return row ? this.mapK8sCluster(row) : null;
  }

  async listK8sClusters(): Promise<StoredK8sClusterRecord[]> {
    const res = await this.db.prepare('SELECT * FROM k8s_clusters ORDER BY created_at ASC').all<any>();
    return (res.results || []).map((r) => this.mapK8sCluster(r));
  }

  async deleteK8sCluster(id: string): Promise<boolean> {
    const res = await this.db.prepare('DELETE FROM k8s_clusters WHERE id = ?').bind(id).run();
    return Number(res.meta?.changes ?? 0) > 0;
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
    await this.db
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
      .bind(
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
      )
      .run();
  }

  async getK8sRole(idOrName: string): Promise<StoredK8sRoleRecord | null> {
    const row = await this.db
      .prepare('SELECT * FROM k8s_roles WHERE id = ? OR name = ?')
      .bind(idOrName, idOrName)
      .first<any>();
    return row ? this.mapK8sRole(row) : null;
  }

  async listK8sRoles(projectId: string): Promise<StoredK8sRoleRecord[]> {
    const res = await this.db
      .prepare('SELECT * FROM k8s_roles WHERE project_id = ? ORDER BY created_at ASC')
      .bind(projectId)
      .all<any>();
    return (res.results || []).map((r) => this.mapK8sRole(r));
  }

  async deleteK8sRole(projectId: string, roleId: string): Promise<boolean> {
    const row = await this.db
      .prepare('SELECT environment FROM k8s_roles WHERE project_id = ? AND id = ?')
      .bind(projectId, roleId)
      .first<any>();
    const res = await this.db
      .prepare('DELETE FROM k8s_roles WHERE project_id = ? AND id = ?')
      .bind(projectId, roleId)
      .run();
    if (row) {
      await this.deleteProjectKey(projectId, row.environment, roleId);
    }
    return Number(res.meta?.changes ?? 0) > 0;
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
