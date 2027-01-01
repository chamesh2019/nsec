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

export class MemoryDatabaseAdapter implements DatabaseAdapter {
  private readonly users = new Map<string, StoredUserRecord>();
  private readonly sessions = new Map<string, StoredSessionRecord>();
  private readonly usedNonces = new Map<string, number>();
  private readonly projects = new Map<string, ProjectDTO>();
  private readonly secrets = new Map<string, StoredSecretsRecord>();
  private readonly serviceTokens = new Map<string, StoredServiceTokenRecord>();
  private readonly inviteTokens = new Map<string, StoredInviteTokenRecord>();
  private readonly k8sClusters = new Map<string, StoredK8sClusterRecord>();
  private readonly k8sRoles = new Map<string, StoredK8sRoleRecord>();

  async ping(): Promise<boolean> {
    return true;
  }

  // --- Users ---

  async saveUser(user: StoredUserRecord): Promise<void> {
    this.users.set(user.id, {
      ...user,
      role: user.role || 'member',
      publicKeys: { ...user.publicKeys }
    });
  }

  async getUserById(id: string): Promise<StoredUserRecord | null> {
    const user = this.users.get(id);
    return user ? { ...user, publicKeys: { ...user.publicKeys } } : null;
  }

  async getUserByEmail(email: string): Promise<StoredUserRecord | null> {
    const lower = email.toLowerCase();
    for (const u of this.users.values()) {
      if (u.email.toLowerCase() === lower) {
        return { ...u, publicKeys: { ...u.publicKeys } };
      }
    }
    return null;
  }

  async getUserBySigningKid(signingKid: string): Promise<StoredUserRecord | null> {
    for (const u of this.users.values()) {
      if (u.signingKid === signingKid) {
        return { ...u, publicKeys: { ...u.publicKeys } };
      }
    }
    return null;
  }

  async countUsers(): Promise<number> {
    return this.users.size;
  }

  async listUsers(): Promise<StoredUserRecord[]> {
    return Array.from(this.users.values()).map((u) => ({ ...u, publicKeys: { ...u.publicKeys } }));
  }

  async updateUserRole(userId: string, role: ServerUserRole): Promise<void> {
    const user = this.users.get(userId);
    if (user) {
      user.role = role;
    }
  }

  // --- Sessions & Replay Nonces ---

  private pruneExpired(): void {
    const now = Date.now();
    for (const [hash, s] of this.sessions.entries()) {
      if (s.expiresAt <= now) this.sessions.delete(hash);
    }
    for (const [jti, exp] of this.usedNonces.entries()) {
      if (exp <= now) this.usedNonces.delete(jti);
    }
  }

  async saveSession(session: StoredSessionRecord): Promise<void> {
    this.pruneExpired();
    this.sessions.set(session.tokenHash, { ...session });
  }

  async getSession(tokenHash: string): Promise<StoredSessionRecord | null> {
    this.pruneExpired();
    const session = this.sessions.get(tokenHash);
    if (!session) return null;
    if (session.expiresAt <= Date.now()) {
      this.sessions.delete(tokenHash);
      return null;
    }
    return { ...session };
  }

  async deleteSession(tokenHash: string): Promise<boolean> {
    return this.sessions.delete(tokenHash);
  }

  async consumeNonce(jti: string, expiresAtMs: number): Promise<boolean> {
    this.pruneExpired();
    const existing = this.usedNonces.get(jti);
    if (existing && existing > Date.now()) {
      return false;
    }
    this.usedNonces.set(jti, expiresAtMs);
    return true;
  }

  // --- Invite Tokens ---

  async saveInviteToken(record: StoredInviteTokenRecord): Promise<void> {
    this.inviteTokens.set(record.tokenHash, { ...record });
  }

  async getInviteTokenByHash(tokenHash: string): Promise<StoredInviteTokenRecord | null> {
    const rec = this.inviteTokens.get(tokenHash);
    return rec ? { ...rec } : null;
  }

  async listInviteTokens(): Promise<StoredInviteTokenRecord[]> {
    return Array.from(this.inviteTokens.values()).map((r) => ({ ...r }));
  }

  async deleteInviteToken(tokenId: string): Promise<boolean> {
    for (const [hash, rec] of this.inviteTokens.entries()) {
      if (rec.id === tokenId) {
        return this.inviteTokens.delete(hash);
      }
    }
    return false;
  }

  // --- Projects ---

  async saveProject(project: ProjectDTO): Promise<void> {
    this.projects.set(project.id, {
      ...project,
      environments: [...project.environments],
      members: project.members.map((m) => ({ ...m, environments: [...m.environments] }))
    });
  }

  async getProject(idOrName: string): Promise<ProjectDTO | null> {
    const direct = this.projects.get(idOrName);
    if (direct) {
      return {
        ...direct,
        environments: [...direct.environments],
        members: direct.members.map((m) => ({ ...m, environments: [...m.environments] }))
      };
    }
    for (const p of this.projects.values()) {
      if (p.name === idOrName) {
        return {
          ...p,
          environments: [...p.environments],
          members: p.members.map((m) => ({ ...m, environments: [...m.environments] }))
        };
      }
    }
    return null;
  }

  async getProjectsForUser(userId: string): Promise<ProjectDTO[]> {
    const list: ProjectDTO[] = [];
    for (const p of this.projects.values()) {
      if (p.members.some((m) => m.userId === userId)) {
        list.push({
          ...p,
          environments: [...p.environments],
          members: p.members.map((m) => ({ ...m, environments: [...m.environments] }))
        });
      }
    }
    return list;
  }

  async addProjectMember(projectId: string, member: ProjectMemberDTO): Promise<void> {
    const p = this.projects.get(projectId);
    if (p) {
      const filtered = p.members.filter((m) => m.userId !== member.userId);
      filtered.push({ ...member, environments: [...member.environments] });
      p.members = filtered;
      p.updatedAt = new Date().toISOString();
    }
  }

  async removeProjectMember(projectId: string, userId: string): Promise<boolean> {
    const p = this.projects.get(projectId);
    if (!p) return false;
    const initialLen = p.members.length;
    p.members = p.members.filter((m) => m.userId !== userId);
    p.updatedAt = new Date().toISOString();
    return p.members.length < initialLen;
  }

  // --- Secrets & Keys ---

  async saveSecrets(record: StoredSecretsRecord): Promise<void> {
    const key = `${record.projectId}:${record.environment}`;
    const existing = this.secrets.get(key);
    this.secrets.set(key, {
      ...record,
      secretsPayload: { ...record.secretsPayload },
      projectKeys: {
        ...(existing?.projectKeys ?? {}),
        ...record.projectKeys
      }
    });
  }

  async getSecrets(projectId: string, environment: string): Promise<StoredSecretsRecord | null> {
    const key = `${projectId}:${environment}`;
    const record = this.secrets.get(key);
    return record
      ? {
          ...record,
          secretsPayload: { ...record.secretsPayload },
          projectKeys: { ...record.projectKeys }
        }
      : null;
  }

  async saveProjectKey(
    projectId: string,
    environment: string,
    principalId: string,
    wrappedKey: WrappedProjectKeyDTO
  ): Promise<void> {
    const key = `${projectId}:${environment}`;
    const record = this.secrets.get(key);
    if (record) {
      record.projectKeys[principalId] = { ...wrappedKey };
    }
  }

  async deleteProjectKey(projectId: string, environment: string, principalId: string): Promise<boolean> {
    const key = `${projectId}:${environment}`;
    const record = this.secrets.get(key);
    if (!record || !(principalId in record.projectKeys)) return false;
    delete record.projectKeys[principalId];
    return true;
  }

  // --- Service Tokens ---

  async saveServiceToken(tokenRecord: StoredServiceTokenRecord): Promise<void> {
    this.serviceTokens.set(tokenRecord.tokenHash, { ...tokenRecord });
  }

  async getServiceTokenByHash(tokenHash: string): Promise<StoredServiceTokenRecord | null> {
    const rec = this.serviceTokens.get(tokenHash);
    return rec ? { ...rec } : null;
  }

  async listServiceTokens(projectId: string): Promise<StoredServiceTokenRecord[]> {
    const list: StoredServiceTokenRecord[] = [];
    for (const rec of this.serviceTokens.values()) {
      if (rec.projectId === projectId) list.push({ ...rec });
    }
    return list;
  }

  async deleteServiceToken(projectId: string, tokenId: string): Promise<boolean> {
    for (const [hash, rec] of this.serviceTokens.entries()) {
      if (rec.projectId === projectId && rec.id === tokenId) {
        await this.deleteProjectKey(projectId, rec.environment, tokenId);
        return this.serviceTokens.delete(hash);
      }
    }
    return false;
  }

  // --- Kubernetes Clusters & Roles ---

  async saveK8sCluster(cluster: StoredK8sClusterRecord): Promise<void> {
    this.k8sClusters.set(cluster.id, { ...cluster });
  }

  async getK8sCluster(idOrName: string): Promise<StoredK8sClusterRecord | null> {
    const direct = this.k8sClusters.get(idOrName);
    if (direct) return { ...direct };
    for (const c of this.k8sClusters.values()) {
      if (c.name === idOrName) return { ...c };
    }
    return null;
  }

  async listK8sClusters(): Promise<StoredK8sClusterRecord[]> {
    return Array.from(this.k8sClusters.values()).map((c) => ({ ...c }));
  }

  async deleteK8sCluster(id: string): Promise<boolean> {
    const existed = this.k8sClusters.delete(id);
    if (existed) {
      for (const [roleId, r] of this.k8sRoles.entries()) {
        if (r.clusterId === id) {
          this.k8sRoles.delete(roleId);
        }
      }
    }
    return existed;
  }

  async saveK8sRole(role: StoredK8sRoleRecord): Promise<void> {
    this.k8sRoles.set(role.id, {
      ...role,
      allowedNamespaces: [...role.allowedNamespaces],
      allowedServiceAccounts: [...role.allowedServiceAccounts]
    });
  }

  async getK8sRole(idOrName: string): Promise<StoredK8sRoleRecord | null> {
    const direct = this.k8sRoles.get(idOrName);
    if (direct) return { ...direct };
    for (const r of this.k8sRoles.values()) {
      if (r.name === idOrName) return { ...r };
    }
    return null;
  }

  async listK8sRoles(projectId: string): Promise<StoredK8sRoleRecord[]> {
    const list: StoredK8sRoleRecord[] = [];
    for (const r of this.k8sRoles.values()) {
      if (r.projectId === projectId) list.push({ ...r });
    }
    return list;
  }

  async deleteK8sRole(projectId: string, roleId: string): Promise<boolean> {
    const role = this.k8sRoles.get(roleId);
    if (!role || role.projectId !== projectId) return false;
    await this.deleteProjectKey(projectId, role.environment, roleId);
    return this.k8sRoles.delete(roleId);
  }
}
