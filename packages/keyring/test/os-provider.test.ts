import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { OSKeyringProvider } from '../src/providers/os.js';
import type { KeyringCredentials } from '../src/types.js';

describe('OSKeyringProvider', () => {
  const testService = 'nullsec_test_service';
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

  it('instantiates with custom service name', () => {
    const provider = new OSKeyringProvider(testService);
    assert.equal(provider.name, 'keyring');
  });

  it('validates credentials before saving', async () => {
    const provider = new OSKeyringProvider(testService);
    const invalidCreds = { keyId: '' } as unknown as KeyringCredentials;
    await assert.rejects(async () => provider.saveCredentials('test', invalidCreds), /Invalid credentials/);
  });

  it('checks availability without throwing unhandled exceptions', async () => {
    const provider = new OSKeyringProvider(testService);
    assert.equal(typeof (await provider.isAvailable()), 'boolean');
  });

  it('saves, retrieves and deletes credentials when OS keyring is available', async () => {
    const provider = new OSKeyringProvider(testService);
    if (!(await provider.isAvailable())) return;

    const testAccount = `acc_${Date.now()}`;
    await provider.saveCredentials(testAccount, sampleCreds);
    assert.deepEqual(await provider.getCredentials(testAccount), sampleCreds);
    assert.equal(await provider.deleteCredentials(testAccount), true);
    assert.equal(await provider.getCredentials(testAccount), null);
  });
});
