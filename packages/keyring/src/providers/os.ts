import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { AsyncEntry } from '@napi-rs/keyring';
import { InvalidCredentialsError } from '../errors.js';
import type { KeyringCredentials, KeyringStorage, StorageMode } from '../types.js';

type PublicKeyringMetadata = Omit<KeyringCredentials, 'signingPrivateKeyJwk' | 'encryptionPrivateKeyJwk'>;
type SecretKeyringPayload = Pick<KeyringCredentials, 'signingPrivateKeyJwk' | 'encryptionPrivateKeyJwk'>;

export class OSKeyringProvider implements KeyringStorage {
  public readonly name: StorageMode = 'keyring';
  private readonly service: string;
  private readonly metadataPath: string;

  constructor(service = 'nullsec', metadataPath?: string) {
    this.service = service;
    this.metadataPath = metadataPath || path.join(os.homedir(), '.nullsec', 'keyring-metadata.json');
  }

  async isAvailable(): Promise<boolean> {
    try {
      const probeEntry = new AsyncEntry(this.service, '__nullsec_probe__');
      await probeEntry.getPassword();
      return true;
    } catch {
      return false;
    }
  }

  private async readMetadataStore(): Promise<Record<string, PublicKeyringMetadata>> {
    try {
      const raw = await fs.readFile(this.metadataPath, 'utf-8');
      return JSON.parse(raw) as Record<string, PublicKeyringMetadata>;
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return {};
      }
      throw err;
    }
  }

  private async writeMetadataStore(store: Record<string, PublicKeyringMetadata>): Promise<void> {
    const dir = path.dirname(this.metadataPath);
    await fs.mkdir(dir, { recursive: true, mode: 0o700 });

    const tempFile = `${this.metadataPath}.${Date.now()}.${Math.random().toString(36).slice(2)}.tmp`;
    await fs.writeFile(tempFile, JSON.stringify(store, null, 2), { mode: 0o600, encoding: 'utf-8' });
    if (process.platform !== 'win32') {
      await fs.chmod(tempFile, 0o600);
    }
    await fs.rename(tempFile, this.metadataPath);
  }

  async saveCredentials(account: string, credentials: KeyringCredentials): Promise<void> {
    if (
      !credentials ||
      !credentials.keyId ||
      !credentials.encryptionPrivateKeyJwk ||
      !credentials.signingPrivateKeyJwk
    ) {
      throw new InvalidCredentialsError('keyId, signingPrivateKeyJwk, and encryptionPrivateKeyJwk are required.');
    }

    // Store ONLY private secret key material in the OS Keyring.
    const secretPayload: SecretKeyringPayload = {
      signingPrivateKeyJwk: credentials.signingPrivateKeyJwk,
      encryptionPrivateKeyJwk: credentials.encryptionPrivateKeyJwk
    };
    const entry = new AsyncEntry(this.service, account);
    await entry.setPassword(JSON.stringify(secretPayload));

    // Store non-secret identity metadata separately so listing/displaying accounts never reads secrets.
    const metadata: PublicKeyringMetadata = {
      keyId: credentials.keyId,
      email: credentials.email,
      serverUrl: credentials.serverUrl,
      signingPublicKeyJwk: credentials.signingPublicKeyJwk,
      encryptionPublicKeyJwk: credentials.encryptionPublicKeyJwk,
      createdAt: credentials.createdAt
    };
    const store = await this.readMetadataStore();
    store[account] = metadata;
    await this.writeMetadataStore(store);
  }

  async getCredentials(account: string): Promise<KeyringCredentials | null> {
    const store = await this.readMetadataStore();
    const meta = store[account];
    if (!meta) return null;

    try {
      const entry = new AsyncEntry(this.service, account);
      const rawSecret = await entry.getPassword();
      if (!rawSecret) return null;
      const secret = JSON.parse(rawSecret) as SecretKeyringPayload;
      if (!secret.signingPrivateKeyJwk || !secret.encryptionPrivateKeyJwk) {
        return null;
      }

      return {
        keyId: meta.keyId,
        email: meta.email,
        serverUrl: meta.serverUrl,
        signingPublicKeyJwk: meta.signingPublicKeyJwk,
        encryptionPublicKeyJwk: meta.encryptionPublicKeyJwk,
        createdAt: meta.createdAt,
        signingPrivateKeyJwk: secret.signingPrivateKeyJwk,
        encryptionPrivateKeyJwk: secret.encryptionPrivateKeyJwk
      };
    } catch {
      return null;
    }
  }

  async deleteCredentials(account: string): Promise<boolean> {
    let deleted = false;
    try {
      const entry = new AsyncEntry(this.service, account);
      await entry.deletePassword();
      deleted = true;
    } catch {
      // entry may not exist in OS keyring
    }

    const store = await this.readMetadataStore();
    if (account in store) {
      delete store[account];
      await this.writeMetadataStore(store);
      deleted = true;
    }
    return deleted;
  }

  async listAccounts(): Promise<string[]> {
    const store = await this.readMetadataStore();
    return Object.keys(store);
  }
}
