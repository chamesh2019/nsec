import type { generatePrincipalKeyBundle } from '@nsec/crypto';
import type { KeyringCredentials, KeyringStorage } from '@nsec/keyring';
import { serverAccountKey } from './url-helpers.js';

export const DEFAULT_SERVER_URL =
  process.env.NSEC_SERVER_URL || process.env.NULLSEC_SERVER_URL || 'http://localhost:4000';

export async function createCredentialsFromBundle(
  email: string,
  serverUrl: string,
  bundle: Awaited<ReturnType<typeof generatePrincipalKeyBundle>>
): Promise<KeyringCredentials> {
  return {
    keyId: `key_${Date.now()}`,
    email,
    serverUrl,
    signingPublicKeyJwk: bundle.signing.publicKeyJwk,
    signingPrivateKeyJwk: bundle.signing.privateKeyJwk,
    encryptionPublicKeyJwk: bundle.encryption.publicKeyJwk,
    encryptionPrivateKeyJwk: bundle.encryption.privateKeyJwk,
    createdAt: new Date().toISOString()
  };
}

export async function getRequiredCredentials(
  project: string,
  store: KeyringStorage,
  serverUrl?: string
): Promise<KeyringCredentials> {
  let creds: KeyringCredentials | null = null;

  if (serverUrl) {
    creds = await store.getCredentials(serverAccountKey(serverUrl));
  }
  if (!creds && project) {
    creds = await store.getCredentials(project);
  }
  if (!creds) {
    creds = await store.getCredentials('default');
  }
  if (!creds) {
    const serverHint = serverUrl ? ` --server ${serverUrl}` : '';
    throw new Error(
      `No cryptographic keys found for server "${serverUrl || 'default'}" (project "${project}").\n\n` +
        `Generate your keys first by running:\n` +
        `  nsec register <your-email>${serverHint}\n` +
        `or initialize this project:\n` +
        `  nsec init --email <your-email>${serverHint}\n`
    );
  }

  return creds;
}
