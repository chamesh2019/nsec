import { loadConfig, NullSecApiClient } from '@nsec/core';
import { generatePrincipalKeyBundle } from '@nsec/crypto';
import { createCredentialStore, type KeyringStorage, type StorageMode } from '@nsec/keyring';
import { createCredentialsFromBundle, DEFAULT_SERVER_URL } from './auth-helper.js';
import { normalizeServerUrl, serverAccountKey } from './url-helpers.js';

export interface RegisterCommandOptions {
  serverUrl?: string;
  storage?: StorageMode;
  credentialStore?: KeyringStorage;
  project?: string;
  token?: string;
  skipServerSync?: boolean;
}

export async function executeRegister(
  email: string,
  options: RegisterCommandOptions = {}
): Promise<{ email: string; serverUrl: string; role?: string }> {
  let serverUrl = options.serverUrl;
  let storageMode = options.storage || 'keyring';

  try {
    const config = await loadConfig();
    serverUrl = serverUrl || config.serverUrl;
    storageMode = options.storage || config.storage || 'keyring';
  } catch {
    serverUrl = serverUrl || DEFAULT_SERVER_URL;
  }

  const normServerUrl = normalizeServerUrl(serverUrl);
  const bundle = await generatePrincipalKeyBundle();

  let registeredRole: string | undefined;

  if (!options.skipServerSync) {
    const client = new NullSecApiClient({ serverUrl: normServerUrl });
    const user = await client.registerUser({
      email,
      token: options.token,
      publicKeys: {
        signingKeyJwk: bundle.signing.publicKeyJwk,
        encryptionKeyJwk: bundle.encryption.publicKeyJwk
      }
    });
    registeredRole = user.role;
  }

  const store = options.credentialStore || (await createCredentialStore({ mode: storageMode }));
  const serverKey = serverAccountKey(normServerUrl);
  const credentialsPayload = await createCredentialsFromBundle(email, normServerUrl, bundle);

  await store.saveCredentials(serverKey, credentialsPayload);
  await store.saveCredentials('default', credentialsPayload);

  return { email, serverUrl: normServerUrl, role: registeredRole };
}
