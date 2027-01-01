import { loadConfig, NullSecApiClient } from '@nsec/core';
import { generatePrincipalKeyBundle } from '@nsec/crypto';
import { createCredentialStore, type KeyringStorage, type StorageMode } from '@nsec/keyring';
import { createCredentialsFromBundle, DEFAULT_SERVER_URL, getRequiredCredentials } from './auth-helper.js';
import { normalizeServerUrl, serverAccountKey } from './url-helpers.js';

export interface RotateKeysCommandOptions {
  serverUrl?: string;
  storage?: StorageMode;
  credentialStore?: KeyringStorage;
  cwd?: string;
}

export async function executeRotateKeys(
  options: RotateKeysCommandOptions = {}
): Promise<{ email: string; serverUrl: string }> {
  const cwd = options.cwd || process.cwd();
  let serverUrl = options.serverUrl;
  let storageMode = options.storage || 'keyring';

  try {
    const config = await loadConfig(cwd);
    serverUrl = serverUrl || config.serverUrl;
    storageMode = options.storage || config.storage || 'keyring';
  } catch {
    serverUrl = serverUrl || DEFAULT_SERVER_URL;
  }

  const normServerUrl = normalizeServerUrl(serverUrl);
  const store = options.credentialStore || (await createCredentialStore({ mode: storageMode }));
  const existingCreds = await getRequiredCredentials('global', store, normServerUrl);

  const newBundle = await generatePrincipalKeyBundle();
  const client = new NullSecApiClient({
    serverUrl: normServerUrl,
    signingKeys: {
      privateKeyJwk: existingCreds.signingPrivateKeyJwk,
      publicKeyJwk: existingCreds.signingPublicKeyJwk
    }
  });

  await client.rotateKeys({
    publicKeys: {
      signingKeyJwk: newBundle.signing.publicKeyJwk,
      encryptionKeyJwk: newBundle.encryption.publicKeyJwk
    }
  });

  const serverKey = serverAccountKey(normServerUrl);
  const updatedPayload = await createCredentialsFromBundle(existingCreds.email, normServerUrl, newBundle);
  await store.saveCredentials(serverKey, updatedPayload);

  const defaultCreds = await store.getCredentials('default');
  if (defaultCreds?.email === existingCreds.email) {
    await store.saveCredentials('default', updatedPayload);
  }

  return { email: existingCreds.email, serverUrl: normServerUrl };
}
