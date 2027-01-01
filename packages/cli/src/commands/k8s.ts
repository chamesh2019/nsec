import fs from 'node:fs/promises';
import {
  type K8sClusterAuthMode,
  type K8sClusterDTO,
  type K8sRoleDTO,
  loadConfig,
  NullSecApiClient,
  type NullSecConfig
} from '@nsec/core';
import {
  generateEncryptionKeyPair,
  type JWK,
  unwrapProjectKeyWithPrivateKey,
  wrapProjectKeyForRecipient
} from '@nsec/crypto';
import { createCredentialStore, type KeyringStorage, type StorageMode } from '@nsec/keyring';
import { DEFAULT_SERVER_URL, getRequiredCredentials } from './auth-helper.js';
import { normalizeServerUrl } from './url-helpers.js';

export interface K8sCommandOptions {
  serverUrl?: string;
  storage?: StorageMode;
  credentialStore?: KeyringStorage;
  configOverride?: Partial<NullSecConfig>;
  cwd?: string;
}

async function getClientForServer(options: K8sCommandOptions = {}) {
  const cwd = options.cwd || process.cwd();
  let serverUrl = options.serverUrl;
  let storageMode: StorageMode = options.storage || 'keyring';
  let project: string | undefined;

  try {
    const config = await loadConfig(cwd, options.configOverride);
    serverUrl = serverUrl || config.serverUrl;
    storageMode = options.storage || config.storage || 'keyring';
    project = config.project;
  } catch {
    serverUrl = serverUrl || DEFAULT_SERVER_URL;
  }

  const normServerUrl = normalizeServerUrl(serverUrl);
  const store = options.credentialStore || (await createCredentialStore({ mode: storageMode }));
  const creds = await getRequiredCredentials(project || 'global', store, normServerUrl);

  const client = new NullSecApiClient({
    serverUrl: normServerUrl,
    signingKeys: {
      privateKeyJwk: creds.signingPrivateKeyJwk,
      publicKeyJwk: creds.signingPublicKeyJwk
    }
  });

  return { client, creds, project, serverUrl: normServerUrl };
}

export async function executeK8sRegisterCluster(
  name: string,
  opts: K8sCommandOptions & {
    mode: K8sClusterAuthMode;
    issuer?: string;
    jwksUri?: string;
    kubernetesApiUrl?: string;
    caCertFile?: string;
    reviewerJwt?: string;
  }
): Promise<K8sClusterDTO> {
  const { client } = await getClientForServer(opts);
  const caCertPem = opts.caCertFile ? await fs.readFile(opts.caCertFile, 'utf-8') : undefined;
  return client.registerK8sCluster({
    name,
    mode: opts.mode,
    issuer: opts.issuer,
    jwksUri: opts.jwksUri,
    kubernetesApiUrl: opts.kubernetesApiUrl,
    caCertPem,
    reviewerJwt: opts.reviewerJwt
  });
}

export async function executeK8sListClusters(opts: K8sCommandOptions = {}): Promise<K8sClusterDTO[]> {
  const { client } = await getClientForServer(opts);
  return client.listK8sClusters();
}

export async function executeK8sCreateRole(
  roleName: string,
  opts: K8sCommandOptions & {
    cluster: string;
    env: string;
    namespaces: string[];
    serviceAccounts: string[];
    publicKeyFile?: string;
    generateKeyOut?: string;
    audience?: string;
  }
): Promise<K8sRoleDTO> {
  const { client, project } = await getClientForServer(opts);
  if (!project) {
    throw new Error('Must be inside a NullSec project directory (or provide project config) to create a K8s role.');
  }

  let encryptionPublicJwk: JWK;
  if (opts.publicKeyFile) {
    encryptionPublicJwk = JSON.parse(await fs.readFile(opts.publicKeyFile, 'utf-8')) as JWK;
  } else if (opts.generateKeyOut) {
    const pair = await generateEncryptionKeyPair();
    await fs.writeFile(opts.generateKeyOut, JSON.stringify(pair.privateKeyJwk, null, 2), { mode: 0o600 });
    encryptionPublicJwk = pair.publicKeyJwk;
  } else {
    throw new Error('Provide either --public-key-file <pubJwkPath> or --generate-key-out <privJwkPath>.');
  }

  return client.createK8sRole(project, {
    name: roleName,
    clusterId: opts.cluster,
    environment: opts.env,
    allowedNamespaces: opts.namespaces,
    allowedServiceAccounts: opts.serviceAccounts,
    encryptionPublicJwk,
    audience: opts.audience || 'nullsec'
  });
}

export async function executeK8sListRoles(opts: K8sCommandOptions = {}): Promise<K8sRoleDTO[]> {
  const { client, project } = await getClientForServer(opts);
  if (!project) {
    throw new Error('Must be inside a NullSec project directory to list K8s roles.');
  }
  return client.listK8sRoles(project);
}

export async function executeK8sGrantRole(
  roleName: string,
  opts: K8sCommandOptions = {}
): Promise<{ role: string; environment: string }> {
  const { client, creds, project } = await getClientForServer(opts);
  if (!project) {
    throw new Error('Must be inside a NullSec project directory to grant a K8s role access.');
  }

  const roles = await client.listK8sRoles(project);
  const role = roles.find((r) => r.name === roleName || r.id === roleName);
  if (!role) {
    throw new Error(`Kubernetes role "${roleName}" not found in project "${project}".`);
  }

  const secretsRes = await client.fetchSecrets(project, role.environment);
  const projectKey = await unwrapProjectKeyWithPrivateKey(
    secretsRes.encryptedProjectKey,
    creds.encryptionPrivateKeyJwk
  );
  const wrappedForRole = await wrapProjectKeyForRecipient(projectKey, role.encryptionPublicJwk);
  await client.grantK8sRoleKey(project, role.id, wrappedForRole);

  return { role: role.name, environment: role.environment };
}

export async function executeK8sRevokeRole(
  roleName: string,
  opts: K8sCommandOptions = {}
): Promise<{ success: boolean; role: string }> {
  const { client, project } = await getClientForServer(opts);
  if (!project) {
    throw new Error('Must be inside a NullSec project directory to revoke a K8s role.');
  }

  const roles = await client.listK8sRoles(project);
  const role = roles.find((r) => r.name === roleName || r.id === roleName);
  if (!role) {
    throw new Error(`Kubernetes role "${roleName}" not found in project "${project}".`);
  }

  const res = await client.deleteK8sRole(project, role.id);
  return { success: res.success, role: role.name };
}
