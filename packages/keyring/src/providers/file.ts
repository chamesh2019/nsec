import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { decryptWithPassphrase, encryptWithPassphrase, isPassphraseEncryptedBundle } from '@nsec/crypto';
import type { KeyringCredentials, KeyringStorage, StorageMode } from '../types.js';

export interface FileStorageOptions {
  storagePath?: string;
  passphrase?: string;
}

export class FileStorageProvider implements KeyringStorage {
  public readonly name: StorageMode = 'file';
  private readonly filePath: string;
  private readonly passphrase?: string;

  constructor(options?: string | FileStorageOptions) {
    if (typeof options === 'string') {
      this.filePath = options;
      this.passphrase = process.env.NSEC_KEYRING_PASSPHRASE || process.env.NULLSEC_KEYRING_PASSPHRASE;
    } else {
      this.filePath = options?.storagePath || path.join(os.homedir(), '.nullsec', 'credentials.json');
      this.passphrase =
        options?.passphrase ?? (process.env.NSEC_KEYRING_PASSPHRASE || process.env.NULLSEC_KEYRING_PASSPHRASE);
    }
  }

  async isAvailable(): Promise<boolean> {
    return true;
  }

  private async readStore(): Promise<Record<string, KeyringCredentials>> {
    try {
      const raw = await fs.readFile(this.filePath, 'utf-8');
      if (isPassphraseEncryptedBundle(raw)) {
        if (!this.passphrase) {
          throw new Error(
            'Credential store is encrypted. Set NSEC_KEYRING_PASSPHRASE (or pass passphrase option) to unlock.'
          );
        }
        const decrypted = await decryptWithPassphrase(raw, this.passphrase);
        return JSON.parse(decrypted) as Record<string, KeyringCredentials>;
      }
      return JSON.parse(raw) as Record<string, KeyringCredentials>;
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return {};
      }
      throw err;
    }
  }

  private async writeStore(store: Record<string, KeyringCredentials>): Promise<void> {
    const dir = path.dirname(this.filePath);
    await fs.mkdir(dir, { recursive: true, mode: 0o700 });

    const tempFile = `${this.filePath}.${Date.now()}.${Math.random().toString(36).slice(2)}.tmp`;
    const serialized = JSON.stringify(store, null, 2);
    const data = this.passphrase ? await encryptWithPassphrase(serialized, this.passphrase) : serialized;

    await fs.writeFile(tempFile, data, { mode: 0o600, encoding: 'utf-8' });
    if (process.platform !== 'win32') {
      await fs.chmod(tempFile, 0o600);
    }
    await fs.rename(tempFile, this.filePath);
  }

  async saveCredentials(account: string, credentials: KeyringCredentials): Promise<void> {
    const store = await this.readStore();
    store[account] = { ...credentials };
    await this.writeStore(store);
  }

  async getCredentials(account: string): Promise<KeyringCredentials | null> {
    const store = await this.readStore();
    return store[account] ? { ...store[account] } : null;
  }

  async deleteCredentials(account: string): Promise<boolean> {
    const store = await this.readStore();
    if (!(account in store)) {
      return false;
    }
    delete store[account];
    await this.writeStore(store);
    return true;
  }

  async listAccounts(): Promise<string[]> {
    const store = await this.readStore();
    return Object.keys(store);
  }
}
