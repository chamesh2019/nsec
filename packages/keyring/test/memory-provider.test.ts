import assert from 'node:assert/strict';
import { beforeEach, describe, it } from 'node:test';
import { MemoryStorageProvider } from '../src/providers/memory.js';
import type { KeyringCredentials } from '../src/types.js';

describe('MemoryStorageProvider', () => {
  let provider: MemoryStorageProvider;
  const sampleCreds: KeyringCredentials = {
    keyId: 'key_123',
    email: 'alice@example.com',
    serverUrl: 'http://localhost:4000',
    signingPublicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: 'pub_sig' },
    signingPrivateKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: 'pub_sig', d: 'priv_sig' },
    encryptionPublicKeyJwk: { kty: 'OKP', crv: 'X25519', x: 'pub_enc' },
    encryptionPrivateKeyJwk: { kty: 'OKP', crv: 'X25519', x: 'pub_enc', d: 'priv_enc' },
    createdAt: '2026-12-31T00:00:00.000Z'
  };

  beforeEach(() => {
    provider = new MemoryStorageProvider();
  });

  it('saves, retrieves, lists, and deletes credentials', async () => {
    assert.equal(await provider.isAvailable(), true);
    assert.equal(provider.name, 'memory');
    await provider.saveCredentials('srv_alpha', sampleCreds);
    assert.deepEqual(await provider.getCredentials('srv_alpha'), sampleCreds);
    assert.deepEqual(await provider.listAccounts(), ['srv_alpha']);
    assert.equal(await provider.deleteCredentials('srv_alpha'), true);
    assert.equal(await provider.getCredentials('srv_alpha'), null);
    assert.equal(await provider.deleteCredentials('missing'), false);
  });
});
