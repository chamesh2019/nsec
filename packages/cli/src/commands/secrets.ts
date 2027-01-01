import { loadConfig, NullSecApiClient, type NullSecConfig, type WrappedProjectKeyDTO } from '@nsec/core';
import {
  decryptSecretsPayload,
  encryptSecretsPayload,
  generateProjectMasterKey,
  type JWK,
  unwrapProjectKeyWithPrivateKey,
  wrapProjectKeyForRecipient
} from '@nsec/crypto';
import { createCredentialStore, type KeyringStorage } from '@nsec/keyring';
import { getRequiredCredentials } from './auth-helper.js';

export interface SecretCommandOptions {
  env?: string;
  configOverride?: Partial<NullSecConfig>;
  credentialStore?: KeyringStorage;
  cwd?: string;
}

export async function executeSet(
  key: string,
  value: string,
  options: SecretCommandOptions = {}
): Promise<{ key: string; version: number }> {
  const cwd = options.cwd || process.cwd();
  const config = await loadConfig(cwd, options.configOverride);
  const environment = options.env || config.defaultEnvironment || 'development';

  const store = options.credentialStore || (await createCredentialStore({ mode: config.storage }));
  const creds = await getRequiredCredentials(config.project, store, config.serverUrl);

  const client = new NullSecApiClient({
    serverUrl: config.serverUrl,
    signingKeys: {
      privateKeyJwk: creds.signingPrivateKeyJwk,
      publicKeyJwk: creds.signingPublicKeyJwk
    }
  });

  let currentSecrets: Record<string, string> = {};
  let projectKey: JWK;
  let version = 1;
  let isNewEnvironment = false;

  try {
    const existing = await client.fetchSecrets(config.project, environment);
    projectKey = await unwrapProjectKeyWithPrivateKey(existing.encryptedProjectKey, creds.encryptionPrivateKeyJwk);
    currentSecrets = await decryptSecretsPayload(existing.secretsPayload, projectKey);
    version = existing.version + 1;
  } catch {
    projectKey = await generateProjectMasterKey();
    isNewEnvironment = true;
  }

  currentSecrets[key] = value;
  const secretsPayload = await encryptSecretsPayload(currentSecrets, projectKey, version);

  const user = await client.getUser(creds.email);
  const projectKeys: Record<string, WrappedProjectKeyDTO> = {
    [user.id]: await wrapProjectKeyForRecipient(projectKey, user.publicKeys.encryptionKeyJwk)
  };

  if (isNewEnvironment) {
    // Wrap the new project master key for all authorized project members and K8s roles in this env
    try {
      const project = await client.getProject(config.project);
      for (const member of project.members) {
        if (member.userId === user.id) continue;
        if (member.environments.includes('*') || member.environments.includes(environment)) {
          const memberUser = await client.getUser(member.userId);
          projectKeys[memberUser.id] = await wrapProjectKeyForRecipient(
            projectKey,
            memberUser.publicKeys.encryptionKeyJwk
          );
        }
      }
      const roles = await client.listK8sRoles(config.project);
      for (const role of roles) {
        if (role.environment === environment) {
          projectKeys[role.id] = await wrapProjectKeyForRecipient(projectKey, role.encryptionPublicJwk);
        }
      }
    } catch {
      // Fall back to wrapping only for current user
    }
  }

  const res = await client.uploadSecrets({
    projectId: config.project,
    environment,
    secretsPayload,
    projectKeys
  });

  return { key, version: res.version };
}

export async function executeGet(
  key?: string,
  options: SecretCommandOptions = {}
): Promise<Record<string, string> | string> {
  const cwd = options.cwd || process.cwd();
  const config = await loadConfig(cwd, options.configOverride);
  const environment = options.env || config.defaultEnvironment || 'development';

  const store = options.credentialStore || (await createCredentialStore({ mode: config.storage }));
  const creds = await getRequiredCredentials(config.project, store, config.serverUrl);

  const client = new NullSecApiClient({
    serverUrl: config.serverUrl,
    signingKeys: {
      privateKeyJwk: creds.signingPrivateKeyJwk,
      publicKeyJwk: creds.signingPublicKeyJwk
    }
  });

  const existing = await client.fetchSecrets(config.project, environment);
  const projectKey = await unwrapProjectKeyWithPrivateKey(existing.encryptedProjectKey, creds.encryptionPrivateKeyJwk);
  const secrets = await decryptSecretsPayload(existing.secretsPayload, projectKey);

  if (key) {
    if (!(key in secrets)) {
      throw new Error(`Secret "${key}" not found in environment "${environment}".`);
    }
    return secrets[key];
  }

  return secrets;
}
