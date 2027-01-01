export type StorageMode = 'keyring' | 'file' | 'memory';

export interface KeyringCredentials {
  keyId: string;
  email: string;
  serverUrl: string;
  signingPublicKeyJwk: Record<string, unknown>;
  signingPrivateKeyJwk: Record<string, unknown>;
  encryptionPublicKeyJwk: Record<string, unknown>;
  encryptionPrivateKeyJwk: Record<string, unknown>;
  createdAt: string;
}

export interface KeyringStorage {
  readonly name: StorageMode;
  saveCredentials(account: string, credentials: KeyringCredentials): Promise<void>;
  getCredentials(account: string): Promise<KeyringCredentials | null>;
  deleteCredentials(account: string): Promise<boolean>;
  listAccounts(): Promise<string[]>;
  isAvailable(): Promise<boolean>;
}

export interface KeyringManagerOptions {
  mode?: StorageMode;
  serviceName?: string;
  storagePath?: string;
  passphrase?: string;
}
