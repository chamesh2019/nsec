import { findConfigFile, loadConfig } from '@nsec/core';
import { formatKeyFingerprint } from '@nsec/crypto';
import { createCredentialStore, type KeyringStorage, type StorageMode } from '@nsec/keyring';
import { DEFAULT_SERVER_URL } from './auth-helper.js';
import { isServerAccountKey, normalizeServerUrl, serverAccountKey, serverUrlFromAccountKey } from './url-helpers.js';

export interface KeysCommandOptions {
  storage?: StorageMode;
  credentialStore?: KeyringStorage;
  serverUrl?: string;
  cwd?: string;
}

export interface ServerIdentityInfo {
  serverUrl: string;
  userEmail?: string;
  storage: string;
  signingKeyFingerprint?: string;
  encryptionKeyFingerprint?: string;
}

export interface WhoamiResult {
  project: string;
  serverUrl: string;
  storage: string;
  signingKeyFingerprint?: string;
  encryptionKeyFingerprint?: string;
  userEmail?: string;
  isMultiServer?: boolean;
  identities: ServerIdentityInfo[];
}

export async function executeWhoami(options: KeysCommandOptions = {}): Promise<WhoamiResult> {
  const cwd = options.cwd || process.cwd();
  let project = '(none - outside project directory)';
  let serverUrl: string | undefined = options.serverUrl ? normalizeServerUrl(options.serverUrl) : undefined;
  let storage: StorageMode = options.storage || 'keyring';
  let inProject = false;

  const configFile = await findConfigFile(cwd);
  if (configFile) {
    try {
      const config = await loadConfig(cwd);
      project = config.project;
      serverUrl = options.serverUrl ? normalizeServerUrl(options.serverUrl) : normalizeServerUrl(config.serverUrl);
      storage = options.storage || config.storage || 'keyring';
      inProject = true;
    } catch {
      // ignore invalid config when inspecting global identity
    }
  }

  const store = options.credentialStore || (await createCredentialStore({ mode: storage }));

  if (inProject || serverUrl) {
    const activeServer = serverUrl || DEFAULT_SERVER_URL;
    const creds =
      (await store.getCredentials(serverAccountKey(activeServer))) ||
      (await store.getCredentials(project)) ||
      (await store.getCredentials('default'));

    if (!creds) {
      throw new Error(
        `No cryptographic keys found for server "${activeServer}".\n` +
          `Run "nsec register <your-email> --server ${activeServer}" to generate keys.`
      );
    }

    const signingFp = creds.signingPublicKeyJwk ? await formatKeyFingerprint(creds.signingPublicKeyJwk) : undefined;
    const encFp = creds.encryptionPublicKeyJwk ? await formatKeyFingerprint(creds.encryptionPublicKeyJwk) : undefined;
    const identity: ServerIdentityInfo = {
      serverUrl: creds.serverUrl || activeServer,
      userEmail: creds.email || '(unregistered or offline)',
      storage,
      signingKeyFingerprint: signingFp,
      encryptionKeyFingerprint: encFp
    };

    return {
      project,
      serverUrl: identity.serverUrl,
      storage,
      signingKeyFingerprint: signingFp,
      encryptionKeyFingerprint: encFp,
      userEmail: identity.userEmail,
      isMultiServer: false,
      identities: [identity]
    };
  }

  const accounts = await store.listAccounts();
  const serverAccounts = accounts.filter((a) => isServerAccountKey(a));
  const candidateAccounts =
    serverAccounts.length > 0 ? serverAccounts : accounts.includes('default') ? ['default'] : accounts;

  const identities: ServerIdentityInfo[] = [];
  for (const acc of candidateAccounts) {
    const creds = await store.getCredentials(acc);
    if (!creds) continue;

    const accServer = creds.serverUrl || (isServerAccountKey(acc) ? serverUrlFromAccountKey(acc) : 'default');
    const signingFp = creds.signingPublicKeyJwk ? await formatKeyFingerprint(creds.signingPublicKeyJwk) : undefined;
    const encFp = creds.encryptionPublicKeyJwk ? await formatKeyFingerprint(creds.encryptionPublicKeyJwk) : undefined;

    identities.push({
      serverUrl: accServer,
      userEmail: creds.email || '(unregistered or offline)',
      storage,
      signingKeyFingerprint: signingFp,
      encryptionKeyFingerprint: encFp
    });
  }

  if (identities.length === 0) {
    throw new Error(
      `No cryptographic keys found on this machine.\n` +
        `Run "nsec register <your-email> --server ${DEFAULT_SERVER_URL}" to generate keys.`
    );
  }

  const primary = identities[0];
  return {
    project,
    serverUrl: primary.serverUrl,
    storage,
    signingKeyFingerprint: primary.signingKeyFingerprint,
    encryptionKeyFingerprint: primary.encryptionKeyFingerprint,
    userEmail: primary.userEmail,
    isMultiServer: true,
    identities
  };
}

export async function executeListKeys(options: KeysCommandOptions = {}): Promise<string[]> {
  let storage: StorageMode = options.storage || 'keyring';
  try {
    const config = await loadConfig(options.cwd || process.cwd());
    storage = options.storage || config.storage || 'keyring';
  } catch {
    // ignore outside project directory
  }

  const store = options.credentialStore || (await createCredentialStore({ mode: storage }));
  const accounts = await store.listAccounts();
  const results: string[] = [];

  for (const acc of accounts) {
    if (isServerAccountKey(acc)) {
      const creds = await store.getCredentials(acc);
      const url = serverUrlFromAccountKey(acc);
      results.push(creds?.email ? `${url} (${creds.email})` : url);
    } else {
      results.push(acc);
    }
  }

  return results.length > 0 ? results : accounts;
}
