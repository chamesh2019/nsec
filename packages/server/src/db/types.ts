import type {
  EncryptedSecretsEnvelopeDTO,
  InviteTokenDTO,
  K8sClusterAuthMode,
  K8sClusterDTO,
  K8sRoleDTO,
  ProjectDTO,
  ProjectMemberDTO,
  ServerUserRole,
  ServiceTokenDTO,
  UserDTO,
  WrappedProjectKeyDTO
} from '@nsec/core';

export interface StoredUserRecord extends UserDTO {
  signingKid: string;
}

export interface StoredSecretsRecord {
  projectId: string;
  environment: string;
  secretsPayload: EncryptedSecretsEnvelopeDTO;
  projectKeys: Record<string, WrappedProjectKeyDTO>;
  version: number;
  updatedAt: string;
}

export interface StoredServiceTokenRecord extends ServiceTokenDTO {
  tokenHash: string;
}

export interface StoredInviteTokenRecord extends InviteTokenDTO {
  tokenHash: string;
}

export interface StoredSessionRecord {
  tokenHash: string;
  userId: string;
  expiresAt: number;
  createdAt: number;
}

export interface StoredK8sClusterRecord extends Omit<K8sClusterDTO, 'tokenReviewerJwtConfigured'> {
  mode: K8sClusterAuthMode;
  localJwks?: { keys: Record<string, unknown>[] };
  reviewerJwt?: string;
}

export interface StoredK8sRoleRecord extends Omit<K8sRoleDTO, 'hasWrappedKey'> {}

export interface DatabaseAdapter {
  // Health
  ping(): Promise<boolean>;

  // Users
  saveUser(user: StoredUserRecord): Promise<void>;
  getUserById(id: string): Promise<StoredUserRecord | null>;
  getUserByEmail(email: string): Promise<StoredUserRecord | null>;
  getUserBySigningKid(signingKid: string): Promise<StoredUserRecord | null>;
  listUsers(): Promise<StoredUserRecord[]>;
  countUsers(): Promise<number>;
  updateUserRole(userId: string, role: ServerUserRole): Promise<void>;

  // Sessions & Replay Nonces
  saveSession(session: StoredSessionRecord): Promise<void>;
  getSession(tokenHash: string): Promise<StoredSessionRecord | null>;
  deleteSession(tokenHash: string): Promise<boolean>;
  consumeNonce(jti: string, expiresAtMs: number): Promise<boolean>;

  // Invites
  saveInviteToken(record: StoredInviteTokenRecord): Promise<void>;
  getInviteTokenByHash(tokenHash: string): Promise<StoredInviteTokenRecord | null>;
  listInviteTokens(): Promise<StoredInviteTokenRecord[]>;
  deleteInviteToken(tokenId: string): Promise<boolean>;

  // Projects
  saveProject(project: ProjectDTO): Promise<void>;
  getProject(idOrName: string): Promise<ProjectDTO | null>;
  getProjectsForUser(userId: string): Promise<ProjectDTO[]>;
  addProjectMember(projectId: string, member: ProjectMemberDTO): Promise<void>;
  removeProjectMember(projectId: string, userId: string): Promise<boolean>;

  // Secrets & Keys
  saveSecrets(record: StoredSecretsRecord): Promise<void>;
  getSecrets(projectId: string, environment: string): Promise<StoredSecretsRecord | null>;
  saveProjectKey(
    projectId: string,
    environment: string,
    principalId: string,
    wrappedKey: WrappedProjectKeyDTO
  ): Promise<void>;
  deleteProjectKey(projectId: string, environment: string, principalId: string): Promise<boolean>;

  // Service Tokens
  saveServiceToken(tokenRecord: StoredServiceTokenRecord): Promise<void>;
  getServiceTokenByHash(tokenHash: string): Promise<StoredServiceTokenRecord | null>;
  listServiceTokens(projectId: string): Promise<StoredServiceTokenRecord[]>;
  deleteServiceToken(projectId: string, tokenId: string): Promise<boolean>;

  // Kubernetes Clusters & Roles
  saveK8sCluster(cluster: StoredK8sClusterRecord): Promise<void>;
  getK8sCluster(idOrName: string): Promise<StoredK8sClusterRecord | null>;
  listK8sClusters(): Promise<StoredK8sClusterRecord[]>;
  deleteK8sCluster(id: string): Promise<boolean>;

  saveK8sRole(role: StoredK8sRoleRecord): Promise<void>;
  getK8sRole(idOrName: string): Promise<StoredK8sRoleRecord | null>;
  listK8sRoles(projectId: string): Promise<StoredK8sRoleRecord[]>;
  deleteK8sRole(projectId: string, roleId: string): Promise<boolean>;
}
