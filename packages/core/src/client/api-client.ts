import { type JWK, signApiRequestJwt } from '@nsec/crypto';
import { z } from 'zod';
import { ApiClientError, AuthenticationError, NotFoundError } from '../errors.js';
import {
  type AddMemberInputDTO,
  type CreateInviteInputDTO,
  type CreateK8sRoleInputDTO,
  type CreateServiceTokenInputDTO,
  type InviteTokenDTO,
  InviteTokenSchema,
  type K8sClusterDTO,
  K8sClusterSchema,
  type K8sRoleDTO,
  K8sRoleSchema,
  type K8sSecretsLoginInputDTO,
  type ProjectDTO,
  ProjectSchema,
  type RegisterK8sClusterInputDTO,
  type RegisterUserInputDTO,
  type RotateKeysInputDTO,
  type SecretsResponseDTO,
  SecretsResponseSchema,
  type ServerUserRole,
  type ServiceTokenDTO,
  ServiceTokenSchema,
  type UploadSecretsInputDTO,
  type UserDTO,
  UserSchema,
  type WrappedProjectKeyDTO
} from '../schemas/index.js';

export interface ApiClientOptions {
  serverUrl: string;
  signingKeys?: {
    privateKeyJwk: JWK;
    publicKeyJwk: JWK;
  };
  bearerToken?: string;
}

export class NullSecApiClient {
  private readonly serverUrl: string;
  private readonly signingKeys?: { privateKeyJwk: JWK; publicKeyJwk: JWK };
  private readonly bearerToken?: string;

  constructor(options: ApiClientOptions) {
    this.serverUrl = options.serverUrl.replace(/\/$/, '');
    this.signingKeys = options.signingKeys;
    this.bearerToken = options.bearerToken;
  }

  private async request<T>(
    path: string,
    options: { method?: string; body?: unknown; skipAuth?: boolean } = {}
  ): Promise<T> {
    const method = (options.method || 'GET').toUpperCase();
    const url = `${this.serverUrl}${path}`;
    const headers: Record<string, string> = {};
    const bodyText = options.body !== undefined ? JSON.stringify(options.body) : undefined;

    if (bodyText !== undefined) {
      headers['Content-Type'] = 'application/json';
    }

    if (!options.skipAuth) {
      if (this.bearerToken) {
        headers['Authorization'] = `Bearer ${this.bearerToken}`;
      } else if (this.signingKeys) {
        const jwt = await signApiRequestJwt({
          method,
          path,
          bodyText,
          privateKeyJwk: this.signingKeys.privateKeyJwk,
          publicKeyJwk: this.signingKeys.publicKeyJwk
        });
        headers['Authorization'] = `NSec-JWS ${jwt}`;
      }
    }

    const response = await fetch(url, {
      method,
      headers,
      body: bodyText
    });

    if (!response.ok) {
      const text = await response.text();
      let errorMsg = text;
      try {
        const json = JSON.parse(text) as { message?: string };
        errorMsg = json.message || text;
      } catch {
        // use raw text
      }

      if (response.status === 401 || response.status === 403) {
        throw new AuthenticationError(errorMsg);
      }
      if (response.status === 404) {
        throw new NotFoundError(errorMsg);
      }
      throw new ApiClientError(errorMsg, response.status);
    }

    return (await response.json()) as T;
  }

  async registerUser(input: RegisterUserInputDTO): Promise<UserDTO> {
    const data = await this.request<UserDTO>('/api/v1/auth/register', {
      method: 'POST',
      body: input,
      skipAuth: true
    });
    return UserSchema.parse(data);
  }

  async rotateKeys(input: RotateKeysInputDTO): Promise<UserDTO> {
    const data = await this.request<UserDTO>('/api/v1/auth/rotate-keys', { method: 'POST', body: input });
    return UserSchema.parse(data);
  }

  async getUser(userIdOrEmail: string): Promise<UserDTO> {
    const data = await this.request<UserDTO>(`/api/v1/users/${encodeURIComponent(userIdOrEmail)}`);
    return UserSchema.parse(data);
  }

  async listUsers(): Promise<UserDTO[]> {
    const data = await this.request<UserDTO[]>('/api/v1/users');
    return z.array(UserSchema).parse(data);
  }

  async updateUserRole(userId: string, role: ServerUserRole): Promise<UserDTO> {
    const data = await this.request<UserDTO>(`/api/v1/users/${encodeURIComponent(userId)}/role`, {
      method: 'PATCH',
      body: { role }
    });
    return UserSchema.parse(data);
  }

  async createInvite(input: CreateInviteInputDTO): Promise<InviteTokenDTO> {
    const data = await this.request<InviteTokenDTO>('/api/v1/invites', {
      method: 'POST',
      body: input
    });
    return InviteTokenSchema.parse(data);
  }

  async listInvites(): Promise<InviteTokenDTO[]> {
    const data = await this.request<InviteTokenDTO[]>('/api/v1/invites');
    return z.array(InviteTokenSchema).parse(data);
  }

  async revokeInvite(inviteId: string): Promise<{ success: boolean }> {
    return this.request<{ success: boolean }>(`/api/v1/invites/${encodeURIComponent(inviteId)}`, {
      method: 'DELETE'
    });
  }

  async createProject(name: string, environments = ['development', 'staging', 'production']): Promise<ProjectDTO> {
    const data = await this.request<ProjectDTO>('/api/v1/projects', {
      method: 'POST',
      body: { name, environments }
    });
    return ProjectSchema.parse(data);
  }

  async getProject(projectIdOrName: string): Promise<ProjectDTO> {
    const data = await this.request<ProjectDTO>(`/api/v1/projects/${encodeURIComponent(projectIdOrName)}`);
    return ProjectSchema.parse(data);
  }

  async uploadSecrets(input: UploadSecretsInputDTO): Promise<{ success: boolean; version: number }> {
    return this.request<{ success: boolean; version: number }>(
      `/api/v1/projects/${encodeURIComponent(input.projectId)}/environments/${encodeURIComponent(input.environment)}/secrets`,
      { method: 'PUT', body: input }
    );
  }

  async fetchSecrets(projectIdOrName: string, environment: string): Promise<SecretsResponseDTO> {
    const data = await this.request<SecretsResponseDTO>(
      `/api/v1/projects/${encodeURIComponent(projectIdOrName)}/environments/${encodeURIComponent(environment)}/secrets`
    );
    return SecretsResponseSchema.parse(data);
  }

  async addMember(input: AddMemberInputDTO): Promise<ProjectDTO> {
    const data = await this.request<ProjectDTO>(`/api/v1/projects/${encodeURIComponent(input.projectId)}/members`, {
      method: 'POST',
      body: input
    });
    return ProjectSchema.parse(data);
  }

  async removeMember(projectIdOrName: string, userId: string): Promise<{ success: boolean }> {
    return this.request<{ success: boolean }>(
      `/api/v1/projects/${encodeURIComponent(projectIdOrName)}/members/${encodeURIComponent(userId)}`,
      { method: 'DELETE' }
    );
  }

  async createServiceToken(projectIdOrName: string, input: CreateServiceTokenInputDTO): Promise<ServiceTokenDTO> {
    const data = await this.request<ServiceTokenDTO>(`/api/v1/projects/${encodeURIComponent(projectIdOrName)}/tokens`, {
      method: 'POST',
      body: input
    });
    return ServiceTokenSchema.parse(data);
  }

  async listServiceTokens(projectIdOrName: string): Promise<ServiceTokenDTO[]> {
    const data = await this.request<ServiceTokenDTO[]>(
      `/api/v1/projects/${encodeURIComponent(projectIdOrName)}/tokens`
    );
    return z.array(ServiceTokenSchema).parse(data);
  }

  async deleteServiceToken(projectIdOrName: string, tokenId: string): Promise<{ success: boolean }> {
    return this.request<{ success: boolean }>(
      `/api/v1/projects/${encodeURIComponent(projectIdOrName)}/tokens/${encodeURIComponent(tokenId)}`,
      { method: 'DELETE' }
    );
  }

  // --- Kubernetes Auth & Roles ---

  async registerK8sCluster(input: RegisterK8sClusterInputDTO): Promise<K8sClusterDTO> {
    const data = await this.request<K8sClusterDTO>('/api/v1/k8s/clusters', {
      method: 'POST',
      body: input
    });
    return K8sClusterSchema.parse(data);
  }

  async listK8sClusters(): Promise<K8sClusterDTO[]> {
    const data = await this.request<K8sClusterDTO[]>('/api/v1/k8s/clusters');
    return z.array(K8sClusterSchema).parse(data);
  }

  async deleteK8sCluster(clusterId: string): Promise<{ success: boolean }> {
    return this.request<{ success: boolean }>(`/api/v1/k8s/clusters/${encodeURIComponent(clusterId)}`, {
      method: 'DELETE'
    });
  }

  async createK8sRole(projectIdOrName: string, input: CreateK8sRoleInputDTO): Promise<K8sRoleDTO> {
    const data = await this.request<K8sRoleDTO>(`/api/v1/projects/${encodeURIComponent(projectIdOrName)}/k8s-roles`, {
      method: 'POST',
      body: input
    });
    return K8sRoleSchema.parse(data);
  }

  async listK8sRoles(projectIdOrName: string): Promise<K8sRoleDTO[]> {
    const data = await this.request<K8sRoleDTO[]>(`/api/v1/projects/${encodeURIComponent(projectIdOrName)}/k8s-roles`);
    return z.array(K8sRoleSchema).parse(data);
  }

  async grantK8sRoleKey(
    projectIdOrName: string,
    roleId: string,
    wrappedProjectKey: WrappedProjectKeyDTO
  ): Promise<{ success: boolean }> {
    return this.request<{ success: boolean }>(
      `/api/v1/projects/${encodeURIComponent(projectIdOrName)}/k8s-roles/${encodeURIComponent(roleId)}/key`,
      { method: 'PUT', body: { wrappedProjectKey } }
    );
  }

  async deleteK8sRole(projectIdOrName: string, roleId: string): Promise<{ success: boolean }> {
    return this.request<{ success: boolean }>(
      `/api/v1/projects/${encodeURIComponent(projectIdOrName)}/k8s-roles/${encodeURIComponent(roleId)}`,
      { method: 'DELETE' }
    );
  }

  async fetchSecretsWithK8sJwt(input: K8sSecretsLoginInputDTO): Promise<SecretsResponseDTO> {
    const data = await this.request<SecretsResponseDTO>('/api/v1/auth/k8s/secrets', {
      method: 'POST',
      body: input,
      skipAuth: true
    });
    return SecretsResponseSchema.parse(data);
  }
}
