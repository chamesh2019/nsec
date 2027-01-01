import fs from 'node:fs/promises';
import path from 'node:path';
import { NullSecApiClient, type NullSecConfig } from '@nsec/core';
import { generatePrincipalKeyBundle } from '@nsec/crypto';
import { createCredentialStore, type KeyringStorage, type StorageMode } from '@nsec/keyring';
import { createCredentialsFromBundle, DEFAULT_SERVER_URL } from './auth-helper.js';
import { normalizeServerUrl, serverAccountKey } from './url-helpers.js';

export interface ExecuteInitOptions {
  project?: string;
  serverUrl?: string;
  email?: string;
  storage?: StorageMode;
  credentialStore?: KeyringStorage;
  cwd?: string;
}

export async function executeInit(options: ExecuteInitOptions = {}): Promise<{ project: string; email: string }> {
  const cwd = options.cwd || process.cwd();
  const projectName =
    options.project ||
    path
      .basename(cwd)
      .toLowerCase()
      .replace(/[^a-z0-9-_]/g, '-');
  const storageMode = options.storage || 'keyring';
  const store = options.credentialStore || (await createCredentialStore({ mode: storageMode }));

  const defaultCreds = await store.getCredentials('default');
  const serverUrl = normalizeServerUrl(options.serverUrl || defaultCreds?.serverUrl || DEFAULT_SERVER_URL);
  const serverKey = serverAccountKey(serverUrl);
  const existingCreds = (await store.getCredentials(serverKey)) || defaultCreds;
  const email = options.email || existingCreds?.email;

  if (!email) {
    throw new Error(
      `No registered identity found for server "${serverUrl}".\n\n` +
        `Register your identity first:\n` +
        `  nsec register <your-email> --server ${serverUrl}\n`
    );
  }

  let credsPayload = existingCreds;
  if (!existingCreds || (options.email && options.email !== existingCreds.email)) {
    const bundle = await generatePrincipalKeyBundle();
    const unauthClient = new NullSecApiClient({ serverUrl });
    await unauthClient.registerUser({
      email,
      publicKeys: {
        signingKeyJwk: bundle.signing.publicKeyJwk,
        encryptionKeyJwk: bundle.encryption.publicKeyJwk
      }
    });
    credsPayload = await createCredentialsFromBundle(email, serverUrl, bundle);
  }

  const client = new NullSecApiClient({
    serverUrl,
    signingKeys: {
      privateKeyJwk: credsPayload!.signingPrivateKeyJwk,
      publicKeyJwk: credsPayload!.signingPublicKeyJwk
    }
  });

  try {
    await client.createProject(projectName, ['development', 'staging', 'production']);
  } catch (err: unknown) {
    const msg = (err as Error)?.message || String(err);
    if (!msg.toLowerCase().includes('already exists') && !msg.toLowerCase().includes('conflict')) {
      console.warn(`Note: Server sync pending with ${serverUrl} (${msg})`);
    }
  }

  await store.saveCredentials(serverKey, credsPayload!);
  if (!defaultCreds) {
    await store.saveCredentials('default', credsPayload!);
  }

  const configContent: NullSecConfig = {
    project: projectName,
    defaultEnvironment: 'development',
    serverUrl,
    environments: ['development', 'staging', 'production'],
    storage: storageMode
  };

  await fs.writeFile(path.join(cwd, 'nullsec.config.json'), JSON.stringify(configContent, null, 2), 'utf-8');
  return { project: projectName, email };
}
