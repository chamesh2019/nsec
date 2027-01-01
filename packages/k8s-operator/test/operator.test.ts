import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { NullSecApiClient } from '@nsec/core';
import {
  encryptSecretsPayload,
  generateEncryptionKeyPair,
  generatePrincipalKeyBundle,
  generateProjectMasterKey,
  generateSigningKeyPair,
  wrapProjectKeyForRecipient
} from '@nsec/crypto';
import { createHonoServer, MemoryDatabaseAdapter, serveServer } from '@nsec/server';
import { importJWK, SignJWT } from 'jose';
import { NullSecSecretReconciler } from '../src/reconciler.js';
import type {
  K8sOperatorBackend,
  K8sSecretObject,
  NullSecSecretObject,
  NullSecSecretStatus,
  NullSecStoreObject
} from '../src/types.js';

class InMemoryK8sBackend implements K8sOperatorBackend {
  public readonly stores = new Map<string, NullSecStoreObject>();
  public readonly secrets = new Map<string, K8sSecretObject>();
  public readonly nullSecSecrets: NullSecSecretObject[] = [];
  public readonly statuses = new Map<string, NullSecSecretStatus>();
  public saToken = '';
  public upsertCount = 0;

  async listNullSecSecrets() {
    return this.nullSecSecrets;
  }
  async getStore(kind: 'NullSecClusterStore' | 'NullSecStore', name: string, namespace: string) {
    return this.stores.get(`${kind}:${kind === 'NullSecClusterStore' ? '' : namespace}:${name}`) || null;
  }
  async readSecret(namespace: string, name: string) {
    const s = this.secrets.get(`${namespace}/${name}`);
    return s ? structuredClone(s) : null;
  }
  async upsertSecret(secret: K8sSecretObject) {
    this.upsertCount += 1;
    this.secrets.set(`${secret.metadata.namespace}/${secret.metadata.name}`, structuredClone(secret));
  }
  async updateNullSecSecretStatus(namespace: string, name: string, status: NullSecSecretStatus) {
    this.statuses.set(`${namespace}/${name}`, status);
  }
  async getServiceAccountToken() {
    return this.saToken;
  }
}

describe('@nsec/k8s-operator', () => {
  it('syncs NullSecSecret -> native K8s Secret, skips unchanged, heals drift, handles rotation & errors', async () => {
    const db = new MemoryDatabaseAdapter();
    const app = createHonoServer({ db });
    const started = await serveServer(app);

    try {
      const adminKeys = await generatePrincipalKeyBundle();
      const oidcKey = await generateSigningKeyPair();
      const oidcPriv = await importJWK(oidcKey.privateKeyJwk, 'EdDSA');
      const roleKey = await generateEncryptionKeyPair();

      const admin = await new NullSecApiClient({ serverUrl: started.url }).registerUser({
        email: 'admin@example.com',
        publicKeys: {
          signingKeyJwk: adminKeys.signing.publicKeyJwk,
          encryptionKeyJwk: adminKeys.encryption.publicKeyJwk
        }
      });
      const client = new NullSecApiClient({
        serverUrl: started.url,
        signingKeys: {
          privateKeyJwk: adminKeys.signing.privateKeyJwk,
          publicKeyJwk: adminKeys.signing.publicKeyJwk
        }
      });

      const proj = await client.createProject('checkout', ['production']);
      const pk = await generateProjectMasterKey();
      await client.uploadSecrets({
        projectId: proj.id,
        environment: 'production',
        secretsPayload: await encryptSecretsPayload({ DATABASE_URL: 'postgres://v1', IGNORED_KEY: 'skip-me' }, pk, 1),
        projectKeys: {
          [admin.id]: await wrapProjectKeyForRecipient(pk, adminKeys.encryption.publicKeyJwk)
        }
      });

      const cluster = await client.registerK8sCluster({
        name: 'prod-cluster',
        mode: 'oidc',
        issuer: 'https://kubernetes.default.svc.cluster.local',
        localJwks: { keys: [oidcKey.publicKeyJwk] }
      });
      const role = await client.createK8sRole(proj.id, {
        name: 'checkout-operator',
        clusterId: cluster.id,
        environment: 'production',
        allowedNamespaces: ['nullsec-system'],
        allowedServiceAccounts: ['nullsec-operator'],
        encryptionPublicJwk: roleKey.publicKeyJwk,
        audience: 'nullsec'
      });
      await client.grantK8sRoleKey(proj.id, role.id, await wrapProjectKeyForRecipient(pk, roleKey.publicKeyJwk));

      const saJwt = await new SignJWT({
        'kubernetes.io': { namespace: 'nullsec-system', serviceaccount: { name: 'nullsec-operator' } }
      })
        .setProtectedHeader({ alg: 'EdDSA', kid: oidcKey.kid })
        .setIssuer('https://kubernetes.default.svc.cluster.local')
        .setAudience('nullsec')
        .setSubject('system:serviceaccount:nullsec-system:nullsec-operator')
        .setIssuedAt()
        .setExpirationTime('10m')
        .sign(oidcPriv);

      const backend = new InMemoryK8sBackend();
      backend.saToken = saJwt;
      backend.secrets.set('nullsec-system/operator-key', {
        apiVersion: 'v1',
        kind: 'Secret',
        type: 'Opaque',
        metadata: { name: 'operator-key', namespace: 'nullsec-system' },
        data: { 'role.jwk.json': Buffer.from(JSON.stringify(roleKey.privateKeyJwk), 'utf-8').toString('base64') }
      });
      backend.stores.set('NullSecClusterStore::default-store', {
        apiVersion: 'secrets.nullsec.io/v1alpha1',
        kind: 'NullSecClusterStore',
        metadata: { name: 'default-store' },
        spec: {
          serverUrl: started.url,
          auth: {
            roleName: 'checkout-operator',
            privateKeySecretRef: { name: 'operator-key', namespace: 'nullsec-system', key: 'role.jwk.json' }
          }
        }
      });

      const nsecSecret: NullSecSecretObject = {
        apiVersion: 'secrets.nullsec.io/v1alpha1',
        kind: 'NullSecSecret',
        metadata: { name: 'checkout-env', namespace: 'apps', uid: 'uid-abc-123' },
        spec: {
          storeRef: { name: 'default-store', kind: 'NullSecClusterStore' },
          project: 'checkout',
          environment: 'production',
          includeKeys: ['DATABASE_URL'],
          keyMappings: { DATABASE_URL: 'DB_DSN' },
          target: { name: 'checkout-runtime-secret', type: 'Opaque' }
        }
      };
      backend.nullSecSecrets.push(nsecSecret);

      const reconciler = new NullSecSecretReconciler(backend, { operatorNamespace: 'nullsec-system' });

      // 1. Initial sync creates Secret with mapping, filtering & ownerReferences
      const r1 = await reconciler.reconcileOne(nsecSecret);
      assert.equal(r1.synced, true);
      assert.equal(r1.skippedUnchanged, false);
      assert.equal(r1.version, 1);

      const created = backend.secrets.get('apps/checkout-runtime-secret');
      assert.ok(created);
      assert.equal(Buffer.from(created.data.DB_DSN, 'base64').toString('utf-8'), 'postgres://v1');
      assert.equal(created.data.IGNORED_KEY, undefined);
      assert.equal(created.metadata.ownerReferences?.[0].uid, 'uid-abc-123');
      assert.equal(backend.statuses.get('apps/checkout-env')?.conditions[0].status, 'True');

      // 2. Unchanged reconcile is a no-op
      const r2 = await reconciler.reconcileOne(nsecSecret);
      assert.equal(r2.skippedUnchanged, true);
      assert.equal(backend.upsertCount, 1);

      // 3. Drift healing overwrites tampered target Secret
      created.data.DB_DSN = Buffer.from('tampered', 'utf-8').toString('base64');
      created.metadata.annotations!['secrets.nullsec.io/content-hash'] = 'stale-hash';
      const r3 = await reconciler.reconcileOne(nsecSecret);
      assert.equal(r3.skippedUnchanged, false);
      assert.equal(backend.upsertCount, 2);
      assert.equal(
        Buffer.from(backend.secrets.get('apps/checkout-runtime-secret')!.data.DB_DSN, 'base64').toString('utf-8'),
        'postgres://v1'
      );

      // 4. Secret rotation syncs version 2
      await client.uploadSecrets({
        projectId: proj.id,
        environment: 'production',
        secretsPayload: await encryptSecretsPayload({ DATABASE_URL: 'postgres://v2-rotated' }, pk, 2),
        projectKeys: {
          [admin.id]: await wrapProjectKeyForRecipient(pk, adminKeys.encryption.publicKeyJwk),
          [role.id]: await wrapProjectKeyForRecipient(pk, roleKey.publicKeyJwk)
        }
      });
      const r4 = await reconciler.reconcileOne(nsecSecret);
      assert.equal(r4.version, 2);
      assert.equal(
        Buffer.from(backend.secrets.get('apps/checkout-runtime-secret')!.data.DB_DSN, 'base64').toString('utf-8'),
        'postgres://v2-rotated'
      );

      // 5. Invalid SA JWT records Ready=False condition without throwing
      backend.saToken = 'invalid.jwt';
      const r5 = await reconciler.reconcileOne(nsecSecret);
      assert.equal(r5.synced, false);
      assert.equal(backend.statuses.get('apps/checkout-env')?.conditions[0].status, 'False');
    } finally {
      started.server.close();
    }
  });
});
