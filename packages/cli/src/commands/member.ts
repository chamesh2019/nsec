import { loadConfig, NullSecApiClient, type NullSecConfig, type WrappedProjectKeyDTO } from '@nsec/core';
import { unwrapProjectKeyWithPrivateKey, wrapProjectKeyForRecipient } from '@nsec/crypto';
import { createCredentialStore, type KeyringStorage } from '@nsec/keyring';
import { getRequiredCredentials } from './auth-helper.js';

export interface MemberCommandOptions {
  role?: 'admin' | 'developer' | 'viewer';
  environments?: string[];
  configOverride?: Partial<NullSecConfig>;
  credentialStore?: KeyringStorage;
  cwd?: string;
}

export async function executeAddMember(
  email: string,
  options: MemberCommandOptions = {}
): Promise<{ email: string; role: string }> {
  const cwd = options.cwd || process.cwd();
  const config = await loadConfig(cwd, options.configOverride);
  const environments = options.environments || config.environments || ['development'];
  const role = options.role || 'developer';

  const store = options.credentialStore || (await createCredentialStore({ mode: config.storage }));
  const creds = await getRequiredCredentials(config.project, store, config.serverUrl);

  const client = new NullSecApiClient({
    serverUrl: config.serverUrl,
    signingKeys: {
      privateKeyJwk: creds.signingPrivateKeyJwk,
      publicKeyJwk: creds.signingPublicKeyJwk
    }
  });

  const targetUser = await client.getUser(email);
  const environmentKeys: Record<string, WrappedProjectKeyDTO> = {};

  for (const env of environments) {
    try {
      const secretsRes = await client.fetchSecrets(config.project, env);
      const projectKey = await unwrapProjectKeyWithPrivateKey(
        secretsRes.encryptedProjectKey,
        creds.encryptionPrivateKeyJwk
      );
      environmentKeys[env] = await wrapProjectKeyForRecipient(projectKey, targetUser.publicKeys.encryptionKeyJwk);
    } catch {
      // Environment has no secrets yet
    }
  }

  await client.addMember({
    projectId: config.project,
    email,
    role,
    environments,
    environmentKeys
  });

  return { email, role };
}
