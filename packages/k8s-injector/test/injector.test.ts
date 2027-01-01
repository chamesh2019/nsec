import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { NullSecAgent } from '@nsec/agent';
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
import type { TokenReviewVerifier } from '../src/broker.js';
import { type JsonPatchOp, mutatePodAdmissionReview } from '../src/mutator.js';
import { createInjectorServer } from '../src/server.js';

describe('@nsec/k8s-injector', () => {
  it('mutates annotated Pods with tmpfs volume, projected SA token, hardened init+sidecar, and ~1 annotation escape', () => {
    const review = mutatePodAdmissionReview({
      apiVersion: 'admission.k8s.io/v1',
      kind: 'AdmissionReview',
      request: {
        uid: 'req-123',
        namespace: 'payments',
        object: {
          metadata: {
            name: 'api-pod',
            annotations: {
              'nullsec.io/inject': 'true',
              'nullsec.io/project': 'payments',
              'nullsec.io/role': 'payments-api',
              'nullsec.io/env': 'production',
              'nullsec.io/format': 'dotenv'
            }
          },
          spec: {
            containers: [{ name: 'app', image: 'my-app:latest' }]
          }
        }
      }
    });

    assert.equal(review.response?.allowed, true);
    assert.equal(review.response?.patchType, 'JSONPatch');
    assert.ok(review.response?.patch);

    const ops = JSON.parse(Buffer.from(review.response.patch, 'base64').toString('utf-8')) as JsonPatchOp[];
    const volOp = ops.find((o) => o.path === '/spec/volumes');
    assert.ok(volOp);
    const volumes = volOp.value as Array<any>;
    assert.equal(volumes[0].emptyDir.medium, 'Memory');
    assert.equal(volumes[1].projected.sources[0].serviceAccountToken.audience, 'nullsec');

    const initOp = ops.find((o) => o.path === '/spec/initContainers');
    assert.ok(initOp);
    const initContainer = (initOp.value as any[])[0];
    assert.equal(initContainer.securityContext.readOnlyRootFilesystem, true);
    assert.deepEqual(initContainer.securityContext.capabilities.drop, ['ALL']);

    const sidecarOp = ops.find((o) => o.path === '/spec/containers/-');
    assert.ok(sidecarOp);

    const injectedOp = ops.find((o) => o.path === '/metadata/annotations/nullsec.io~1injected');
    assert.equal(injectedOp?.value, 'true');

    // Already-injected pods are skipped idempotently
    const second = mutatePodAdmissionReview({
      apiVersion: 'admission.k8s.io/v1',
      kind: 'AdmissionReview',
      request: {
        uid: 'req-124',
        object: {
          metadata: { annotations: { 'nullsec.io/inject': 'true', 'nullsec.io/injected': 'true' } },
          spec: { containers: [{ name: 'app' }] }
        }
      }
    });
    assert.equal(second.response?.allowed, true);
    assert.equal(second.response?.patch, undefined);

    // Missing required annotations fails closed
    const bad = mutatePodAdmissionReview({
      apiVersion: 'admission.k8s.io/v1',
      kind: 'AdmissionReview',
      request: {
        uid: 'req-125',
        object: {
          metadata: { annotations: { 'nullsec.io/inject': 'true' } },
          spec: { containers: [{ name: 'app' }] }
        }
      }
    });
    assert.equal(bad.response?.allowed, false);
  });

  it('re-wraps project keys end-to-end across server -> injector broker -> nsec-agent tmpfs', async () => {
    const db = new MemoryDatabaseAdapter();
    const serverApp = createHonoServer({ db });
    const startedServer = await serveServer(serverApp);

    const brokerKey = await generateEncryptionKeyPair();
    const oidcKey = await generateSigningKeyPair();
    const oidcPriv = await importJWK(oidcKey.privateKeyJwk, 'EdDSA');

    // Seed NullSec server
    const adminKeys = await generatePrincipalKeyBundle();
    const unauth = new NullSecApiClient({ serverUrl: startedServer.url });
    const admin = await unauth.registerUser({
      email: 'admin@example.com',
      publicKeys: {
        signingKeyJwk: adminKeys.signing.publicKeyJwk,
        encryptionKeyJwk: adminKeys.encryption.publicKeyJwk
      }
    });
    const adminClient = new NullSecApiClient({
      serverUrl: startedServer.url,
      signingKeys: {
        privateKeyJwk: adminKeys.signing.privateKeyJwk,
        publicKeyJwk: adminKeys.signing.publicKeyJwk
      }
    });
    const proj = await adminClient.createProject('payments', ['production']);
    const pk = await generateProjectMasterKey();
    const envPayload = await encryptSecretsPayload({ STRIPE_KEY: 'sk_live_broker' }, pk, 1);
    await adminClient.uploadSecrets({
      projectId: proj.id,
      environment: 'production',
      secretsPayload: envPayload,
      projectKeys: {
        [admin.id]: await wrapProjectKeyForRecipient(pk, adminKeys.encryption.publicKeyJwk)
      }
    });

    const cluster = await adminClient.registerK8sCluster({
      name: 'eks-prod',
      mode: 'oidc',
      issuer: 'https://kubernetes.default.svc.cluster.local',
      localJwks: { keys: [oidcKey.publicKeyJwk] }
    });
    const role = await adminClient.createK8sRole(proj.id, {
      name: 'payments-api',
      clusterId: cluster.id,
      environment: 'production',
      allowedNamespaces: ['payments'],
      allowedServiceAccounts: ['api-sa'],
      encryptionPublicJwk: brokerKey.publicKeyJwk,
      audience: 'nullsec'
    });
    await adminClient.grantK8sRoleKey(proj.id, role.id, await wrapProjectKeyForRecipient(pk, brokerKey.publicKeyJwk));

    const goodJwt = await new SignJWT({
      'kubernetes.io': { namespace: 'payments', serviceaccount: { name: 'api-sa' } }
    })
      .setProtectedHeader({ alg: 'EdDSA', kid: oidcKey.kid })
      .setIssuer('https://kubernetes.default.svc.cluster.local')
      .setAudience('nullsec')
      .setSubject('system:serviceaccount:payments:api-sa')
      .setIssuedAt()
      .setExpirationTime('10m')
      .sign(oidcPriv);

    const fakeVerifier: TokenReviewVerifier = {
      async verifyServiceAccountToken(token) {
        if (token === goodJwt) {
          return { authenticated: true, namespace: 'payments', serviceAccount: 'api-sa' };
        }
        return { authenticated: false, error: 'forged token' };
      }
    };

    const injectorApp = createInjectorServer({
      serverUrl: startedServer.url,
      clusterPrivateKeyJwk: brokerKey.privateKeyJwk,
      tokenVerifier: fakeVerifier
    });
    const startedInjector = await serveServer(injectorApp);

    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'nullsec-e2e-inject-'));
    try {
      const saFile = path.join(tmpDir, 'token');
      await fs.writeFile(saFile, goodJwt, 'utf-8');
      const outDir = path.join(tmpDir, 'secrets');

      const agent = new NullSecAgent({
        mode: 'init',
        project: 'payments',
        environment: 'production',
        role: 'payments-api',
        brokerUrl: startedInjector.url,
        saTokenPath: saFile,
        outputDir: outDir,
        format: 'files'
      });

      const res = await agent.runOnce();
      assert.equal(res.version, 1);
      assert.equal(await fs.readFile(path.join(outDir, 'STRIPE_KEY'), 'utf-8'), 'sk_live_broker');

      // Forged token must be rejected with 401
      const badRes = await fetch(`${startedInjector.url}/v1/k8s/rewrap`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          serviceAccountJwt: 'forged',
          ephemeralPublicJwk: (await generateEncryptionKeyPair()).publicKeyJwk,
          project: 'payments',
          environment: 'production',
          role: 'payments-api'
        })
      });
      assert.equal(badRes.status, 401);
    } finally {
      startedInjector.server.close();
      startedServer.server.close();
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
