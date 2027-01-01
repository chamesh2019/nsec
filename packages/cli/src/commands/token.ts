import { loadConfig, NullSecApiClient, type NullSecConfig } from '@nsec/core';
import { createSplitServiceToken, unwrapProjectKeyWithPrivateKey } from '@nsec/crypto';
import { createCredentialStore, type KeyringStorage } from '@nsec/keyring';
import { getRequiredCredentials } from './auth-helper.js';

export interface TokenCommandOptions {
  env?: string;
  name?: string;
  expiresAt?: string;
  configOverride?: Partial<NullSecConfig>;
  credentialStore?: KeyringStorage;
  cwd?: string;
}

export async function executeCreateToken(
  options: TokenCommandOptions = {}
): Promise<{ id: string; token: string; name: string; environment: string }> {
  const cwd = options.cwd || process.cwd();
  const config = await loadConfig(cwd, options.configOverride);
  const environment = options.env || config.defaultEnvironment || 'production';
  const name = options.name || `CI-Token-${Date.now()}`;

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

  // Zero-knowledge split token: server receives ONLY authHash + wrappedProjectKey.
  // The wrapKey segment (after ".") is returned solely to the CLI caller.
  const split = await createSplitServiceToken(projectKey);
  await client.createServiceToken(config.project, {
    id: split.tokenId,
    environment,
    name,
    authHash: split.authHash,
    wrappedProjectKey: split.wrappedProjectKey,
    expiresAt: options.expiresAt
  });

  return {
    id: split.tokenId,
    token: split.fullToken,
    name,
    environment
  };
}
