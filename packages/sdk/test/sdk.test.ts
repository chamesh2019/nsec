import assert from 'node:assert/strict';
import type { Server } from 'node:http';
import { after, before, describe, it } from 'node:test';
import { NullSecApiClient } from '@nsec/core';
import {
  createSplitServiceToken,
  encryptSecretsPayload,
  generatePrincipalKeyBundle,
  generateProjectMasterKey,
  wrapProjectKeyForRecipient
} from '@nsec/crypto';
import { MemoryStorageProvider } from '@nsec/keyring';
import { createHonoServer, MemoryDatabaseAdapter, serveServer } from '@nsec/server';
import { NullSec } from '../src/index.js';

describe('@nsec/sdk', () => {
  let server: Server;
  let serverUrl: string;
  let splitToken: string;
  let devStore: MemoryStorageProvider;

  before(async () => {
    const db = new MemoryDatabaseAdapter();
    const app = createHonoServer({ db });
    const started = await serveServer(app);
    server = started.server;
    serverUrl = started.url;

    const adminKeys = await generatePrincipalKeyBundle();
    const unauthClient = new NullSecApiClient({ serverUrl });
    const admin = await unauthClient.registerUser({
      email: 'sdk-admin@example.com',
      publicKeys: {
        signingKeyJwk: adminKeys.signing.publicKeyJwk,
        encryptionKeyJwk: adminKeys.encryption.publicKeyJwk
      }
    });

    const client = new NullSecApiClient({
      serverUrl,
      signingKeys: {
        privateKeyJwk: adminKeys.signing.privateKeyJwk,
        publicKeyJwk: adminKeys.signing.publicKeyJwk
      }
    });

    const project = await client.createProject('sdk-demo', ['development', 'production']);
    const pk = await generateProjectMasterKey();
    const payload = await encryptSecretsPayload({ SDK_SECRET: 'hello-zk', PORT: '8080' }, pk, 1);
    await client.uploadSecrets({
      projectId: project.id,
      environment: 'production',
      secretsPayload: payload,
      projectKeys: {
        [admin.id]: await wrapProjectKeyForRecipient(pk, adminKeys.encryption.publicKeyJwk)
      }
    });

    const split = await createSplitServiceToken(pk);
    await client.createServiceToken(project.id, {
      id: split.tokenId,
      environment: 'production',
      name: 'sdk-test',
      authHash: split.authHash,
      wrappedProjectKey: split.wrappedProjectKey
    });
    splitToken = split.fullToken;

    devStore = new MemoryStorageProvider();
    await devStore.saveCredentials(`server:${serverUrl}`, {
      keyId: 'key_sdk',
      email: 'sdk-admin@example.com',
      serverUrl,
      signingPublicKeyJwk: adminKeys.signing.publicKeyJwk,
      signingPrivateKeyJwk: adminKeys.signing.privateKeyJwk,
      encryptionPublicKeyJwk: adminKeys.encryption.publicKeyJwk,
      encryptionPrivateKeyJwk: adminKeys.encryption.privateKeyJwk,
      createdAt: new Date().toISOString()
    });
  });

  after(() => {
    server.close();
  });

  it('decrypts secrets via developer PC keyring credentials and injects process.env', async () => {
    delete process.env.SDK_SECRET;
    const vault = new NullSec({
      project: 'sdk-demo',
      env: 'production',
      serverUrl,
      credentialStore: devStore
    });

    const secret = await vault.getSecret('SDK_SECRET');
    assert.equal(secret, 'hello-zk');

    await vault.injectEnv();
    assert.equal(process.env.SDK_SECRET, 'hello-zk');
    delete process.env.SDK_SECRET;
  });

  it('decrypts secrets via zero-knowledge split service token', async () => {
    const vault = new NullSec({
      project: 'sdk-demo',
      env: 'production',
      serverUrl,
      serviceToken: splitToken
    });
    const all = await vault.getAllSecrets();
    assert.deepEqual(all, { SDK_SECRET: 'hello-zk', PORT: '8080' });
  });
});
