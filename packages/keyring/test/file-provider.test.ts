import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import { isPassphraseEncryptedBundle } from '@nsec/crypto';
import { FileStorageProvider } from '../src/providers/file.js';
import type { KeyringCredentials } from '../src/types.js';

describe('FileStorageProvider', () => {
  let tempDir: string;
  let filePath: string;
  let provider: FileStorageProvider;

  const sampleCreds: KeyringCredentials = {
    keyId: 'key_file_test',
    email: 'alice@example.com',
    serverUrl: 'http://localhost:4000',
    signingPublicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: 'pub_sig' },
    signingPrivateKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: 'pub_sig', d: 'priv_sig' },
    encryptionPublicKeyJwk: { kty: 'OKP', crv: 'X25519', x: 'pub_enc' },
    encryptionPrivateKeyJwk: { kty: 'OKP', crv: 'X25519', x: 'pub_enc', d: 'priv_enc' },
    createdAt: '2026-12-31T00:00:00.000Z'
  };

  beforeEach(async () => {
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'nullsec-file-test-'));
    filePath = path.join(tempDir, 'credentials.json');
    provider = new FileStorageProvider({ storagePath: filePath });
  });

  afterEach(async () => {
    await fs.rm(tempDir, { recursive: true, force: true });
    delete process.env.NSEC_KEYRING_PASSPHRASE;
  });

  it('saves credentials with 0o600 permissions on POSIX', async () => {
    await provider.saveCredentials('srv_1', sampleCreds);
    const retrieved = await provider.getCredentials('srv_1');
    assert.deepEqual(retrieved, sampleCreds);

    if (process.platform !== 'win32') {
      const stats = await fs.stat(filePath);
      assert.equal(stats.mode & 0o777, 0o600);
    }
  });

  it('encrypts credentials at rest with Argon2id when passphrase is provided', async () => {
    const encryptedProvider = new FileStorageProvider({ storagePath: filePath, passphrase: 'my-strong-passphrase' });
    await encryptedProvider.saveCredentials('srv_enc', sampleCreds);

    const raw = await fs.readFile(filePath, 'utf-8');
    assert.equal(isPassphraseEncryptedBundle(raw), true);
    assert.ok(!raw.includes('priv_sig'));
    assert.ok(!raw.includes('alice@example.com'));

    const unlocked = await encryptedProvider.getCredentials('srv_enc');
    assert.deepEqual(unlocked, sampleCreds);

    const wrongPass = new FileStorageProvider({ storagePath: filePath, passphrase: 'wrong' });
    await assert.rejects(() => wrongPass.getCredentials('srv_enc'), /Decryption failed/);

    const noPass = new FileStorageProvider({ storagePath: filePath });
    await assert.rejects(() => noPass.getCredentials('srv_enc'), /NSEC_KEYRING_PASSPHRASE/);
  });

  it('saves and deletes multiple accounts cleanly', async () => {
    const creds2: KeyringCredentials = { ...sampleCreds, keyId: 'key_2', email: 'bob@example.com' };
    await provider.saveCredentials('acc_1', sampleCreds);
    await provider.saveCredentials('acc_2', creds2);

    assert.equal(await provider.deleteCredentials('acc_1'), true);
    assert.equal(await provider.getCredentials('acc_1'), null);
    assert.deepEqual(await provider.getCredentials('acc_2'), creds2);
  });

  it('returns null when file does not exist yet', async () => {
    assert.equal(await provider.getCredentials('missing'), null);
  });
});
