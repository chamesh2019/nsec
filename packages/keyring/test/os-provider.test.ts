import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import { OSKeyringProvider } from '../src/providers/os.js';
import type { KeyringCredentials } from '../src/types.js';

describe('OSKeyringProvider', () => {
  const testService = 'nullsec_test_service';
  let tempDir: string;
  let metadataPath: string;

  const sampleCreds: KeyringCredentials = {
    keyId: 'key_os_test_1',
    email: 'alice@example.com',
    serverUrl: 'http://localhost:4000',
    signingPublicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: 'pub_sig' },
    signingPrivateKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: 'pub_sig', d: 'priv_sig' },
    encryptionPublicKeyJwk: { kty: 'OKP', crv: 'X25519', x: 'pub_enc' },
    encryptionPrivateKeyJwk: { kty: 'OKP', crv: 'X25519', x: 'pub_enc', d: 'priv_enc' },
    createdAt: '2026-12-31T00:00:00.000Z'
  };

  beforeEach(async () => {
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'nullsec-os-keyring-test-'));
    metadataPath = path.join(tempDir, 'keyring-metadata.json');
  });

  afterEach(async () => {
    await fs.rm(tempDir, { recursive: true, force: true });
  });

  it('instantiates with custom service name', () => {
    const provider = new OSKeyringProvider(testService, metadataPath);
    assert.equal(provider.name, 'keyring');
  });

  it('validates credentials before saving', async () => {
    const provider = new OSKeyringProvider(testService, metadataPath);
    const invalidCreds = { keyId: '' } as unknown as KeyringCredentials;
    await assert.rejects(async () => provider.saveCredentials('test', invalidCreds), /Invalid credentials/);
  });

  it('checks availability without throwing unhandled exceptions', async () => {
    const provider = new OSKeyringProvider(testService, metadataPath);
    assert.equal(typeof (await provider.isAvailable()), 'boolean');
  });

  it('saves, lists, retrieves and deletes credentials without storing secrets in metadata', async () => {
    const provider = new OSKeyringProvider(testService, metadataPath);
    if (!(await provider.isAvailable())) return;

    const testAccount = `acc_${Date.now()}`;
    await provider.saveCredentials(testAccount, sampleCreds);

    const rawMeta = await fs.readFile(metadataPath, 'utf-8');
    assert.ok(rawMeta.includes('alice@example.com'));
    assert.ok(!rawMeta.includes('priv_sig'));
    assert.ok(!rawMeta.includes('priv_enc'));
    if (process.platform !== 'win32') {
      const stats = await fs.stat(metadataPath);
      assert.equal(stats.mode & 0o777, 0o600);
    }

    assert.deepEqual(await provider.listAccounts(), [testAccount]);
    assert.deepEqual(await provider.getCredentials(testAccount), sampleCreds);
    assert.equal(await provider.deleteCredentials(testAccount), true);
    assert.equal(await provider.getCredentials(testAccount), null);
    assert.deepEqual(await provider.listAccounts(), []);
  });
});
