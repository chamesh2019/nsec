import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  createSplitServiceToken,
  decryptSecretsPayload,
  encryptSecretsPayload,
  generateEncryptionKeyPair,
  generatePrincipalKeyBundle,
  generateProjectMasterKey,
  generateSigningKeyPair,
  parseSplitServiceToken,
  signApiRequestJwt,
  signDashboardTicketJwt,
  unwrapProjectKeyWithPrivateKey,
  unwrapProjectKeyWithServiceToken,
  wrapProjectKeyForRecipient
} from '@nsec/crypto';
import { importJWK, SignJWT } from 'jose';
import { type DatabaseAdapter, MemoryDatabaseAdapter, SqliteDatabaseAdapter } from '../src/db/index.js';
import { createHonoServer } from '../src/server.js';

async function signedFetch(
  app: ReturnType<typeof createHonoServer>,
  method: string,
  path: string,
  signingKeys: { privateKeyJwk: any; publicKeyJwk: any },
  body?: unknown
): Promise<Response> {
  const bodyText = body !== undefined ? JSON.stringify(body) : undefined;
  const jwt = await signApiRequestJwt({
    method,
    path,
    bodyText,
    privateKeyJwk: signingKeys.privateKeyJwk,
    publicKeyJwk: signingKeys.publicKeyJwk
  });
  const headers: Record<string, string> = { Authorization: `NSec-JWS ${jwt}` };
  if (bodyText !== undefined) headers['Content-Type'] = 'application/json';
  return app.request(path, { method, headers, body: bodyText });
}

for (const [label, createDb] of [
  ['MemoryDatabaseAdapter', (): DatabaseAdapter => new MemoryDatabaseAdapter()],
  ['SqliteDatabaseAdapter', (): DatabaseAdapter => new SqliteDatabaseAdapter(':memory:')]
] as const) {
  describe(`@nsec/server (${label})`, () => {
    it('supports health, readyz, registration, invite onboarding, RBAC, and replay protection', async () => {
      const db = createDb();
      const app = createHonoServer({ db });

      const health = await app.request('/health');
      assert.equal(health.status, 200);
      assert.equal(((await health.json()) as any).version, '0.4.0');

      const ready = await app.request('/readyz');
      assert.equal(ready.status, 200);

      // Register admin (first user)
      const adminKeys = await generatePrincipalKeyBundle();
      const regAdmin = await app.request('/api/v1/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'admin@example.com',
          publicKeys: {
            signingKeyJwk: adminKeys.signing.publicKeyJwk,
            encryptionKeyJwk: adminKeys.encryption.publicKeyJwk
          }
        })
      });
      assert.equal(regAdmin.status, 201);
      const admin = (await regAdmin.json()) as any;
      assert.equal(admin.role, 'admin');

      // Duplicate registration -> 409
      const dup = await app.request('/api/v1/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'admin@example.com',
          publicKeys: {
            signingKeyJwk: adminKeys.signing.publicKeyJwk,
            encryptionKeyJwk: adminKeys.encryption.publicKeyJwk
          }
        })
      });
      assert.equal(dup.status, 409);

      // Unauthenticated user lookup -> 401 (no user enumeration)
      const unauthLookup = await app.request('/api/v1/users/admin@example.com');
      assert.equal(unauthLookup.status, 401);

      // Invite & register Bob (member) and Outsider (member not in project)
      const invBobRes = await signedFetch(app, 'POST', '/api/v1/invites', adminKeys.signing, {
        email: 'bob@example.com',
        role: 'member'
      });
      assert.equal(invBobRes.status, 201);
      const invBob = (await invBobRes.json()) as any;

      const bobKeys = await generatePrincipalKeyBundle();
      const regBob = await app.request('/api/v1/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'bob@example.com',
          token: invBob.token,
          publicKeys: {
            signingKeyJwk: bobKeys.signing.publicKeyJwk,
            encryptionKeyJwk: bobKeys.encryption.publicKeyJwk
          }
        })
      });
      assert.equal(regBob.status, 201);

      const invOutRes = await signedFetch(app, 'POST', '/api/v1/invites', adminKeys.signing, {
        email: 'outsider@example.com',
        role: 'member'
      });
      const invOut = (await invOutRes.json()) as any;
      const outKeys = await generatePrincipalKeyBundle();
      await app.request('/api/v1/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'outsider@example.com',
          token: invOut.token,
          publicKeys: {
            signingKeyJwk: outKeys.signing.publicKeyJwk,
            encryptionKeyJwk: outKeys.encryption.publicKeyJwk
          }
        })
      });

      // Replay detection on NSec-JWS
      const replayJwt = await signApiRequestJwt({
        method: 'GET',
        path: '/api/v1/users',
        privateKeyJwk: adminKeys.signing.privateKeyJwk,
        publicKeyJwk: adminKeys.signing.publicKeyJwk
      });
      const firstReq = await app.request('/api/v1/users', { headers: { Authorization: `NSec-JWS ${replayJwt}` } });
      assert.equal(firstReq.status, 200);
      const replayReq = await app.request('/api/v1/users', { headers: { Authorization: `NSec-JWS ${replayJwt}` } });
      assert.equal(replayReq.status, 401);

      // Create project and upload secrets using project slug
      const projRes = await signedFetch(app, 'POST', '/api/v1/projects', adminKeys.signing, {
        name: 'billing-api',
        environments: ['development', 'production']
      });
      assert.equal(projRes.status, 201);
      const project = (await projRes.json()) as any;

      const pk = await generateProjectMasterKey();
      const secretsEnv = await encryptSecretsPayload({ DB_URL: 'postgres://prod' }, pk, 1);
      const adminWrapped = await wrapProjectKeyForRecipient(pk, adminKeys.encryption.publicKeyJwk);

      const putRes = await signedFetch(
        app,
        'PUT',
        '/api/v1/projects/billing-api/environments/production/secrets',
        adminKeys.signing,
        {
          projectId: 'billing-api',
          environment: 'production',
          secretsPayload: secretsEnv,
          projectKeys: { [admin.id]: adminWrapped }
        }
      );
      assert.equal(putRes.status, 200);

      // Outsider CANNOT read or overwrite project
      const outGetProj = await signedFetch(app, 'GET', `/api/v1/projects/${project.id}`, outKeys.signing);
      assert.equal(outGetProj.status, 403);
      const outGetSec = await signedFetch(
        app,
        'GET',
        '/api/v1/projects/billing-api/environments/production/secrets',
        outKeys.signing
      );
      assert.equal(outGetSec.status, 403);

      // Add Bob as viewer on production; Bob can read & decrypt, CANNOT write
      const bobWrapped = await wrapProjectKeyForRecipient(pk, bobKeys.encryption.publicKeyJwk);
      const addBob = await signedFetch(app, 'POST', `/api/v1/projects/billing-api/members`, adminKeys.signing, {
        projectId: project.id,
        email: 'bob@example.com',
        role: 'viewer',
        environments: ['production'],
        environmentKeys: { production: bobWrapped }
      });
      assert.equal(addBob.status, 200);

      const bobGet = await signedFetch(
        app,
        'GET',
        '/api/v1/projects/billing-api/environments/production/secrets',
        bobKeys.signing
      );
      assert.equal(bobGet.status, 200);
      const bobSecBody = (await bobGet.json()) as any;
      const bobPk = await unwrapProjectKeyWithPrivateKey(
        bobSecBody.encryptedProjectKey,
        bobKeys.encryption.privateKeyJwk
      );
      const bobPlain = await decryptSecretsPayload(bobSecBody.secretsPayload, bobPk);
      assert.deepEqual(bobPlain, { DB_URL: 'postgres://prod' });

      // Ensure admin's wrapped key was NOT wiped when Bob was added (MemoryAdapter bug fix check!)
      const adminGet = await signedFetch(
        app,
        'GET',
        '/api/v1/projects/billing-api/environments/production/secrets',
        adminKeys.signing
      );
      assert.equal(adminGet.status, 200);

      // Viewer cannot PUT secrets
      const bobPut = await signedFetch(
        app,
        'PUT',
        '/api/v1/projects/billing-api/environments/production/secrets',
        bobKeys.signing,
        {
          projectId: 'billing-api',
          environment: 'production',
          secretsPayload: secretsEnv,
          projectKeys: { [admin.id]: adminWrapped }
        }
      );
      assert.equal(bobPut.status, 403);

      // Split-key CI/CD service token flow
      const split = await createSplitServiceToken(pk);
      const createTok = await signedFetch(app, 'POST', '/api/v1/projects/billing-api/tokens', adminKeys.signing, {
        id: split.tokenId,
        environment: 'production',
        name: 'ci-deploy',
        authHash: split.authHash,
        wrappedProjectKey: split.wrappedProjectKey
      });
      assert.equal(createTok.status, 201);

      // Sending full split token with "." MUST be rejected
      const leakedTok = await app.request('/api/v1/projects/billing-api/environments/production/secrets', {
        headers: { Authorization: `Bearer ${split.fullToken}` }
      });
      assert.equal(leakedTok.status, 401);

      // Sending only authBearer works and decrypts client-side with wrapKeyJwk
      const parsedSplit = parseSplitServiceToken(split.fullToken);
      const tokFetch = await app.request('/api/v1/projects/billing-api/environments/production/secrets', {
        headers: { Authorization: `Bearer ${parsedSplit.authBearer}` }
      });
      assert.equal(tokFetch.status, 200);
      const tokBody = (await tokFetch.json()) as any;
      const tokPk = await unwrapProjectKeyWithServiceToken(tokBody.encryptedProjectKey, parsedSplit.wrapKeyJwk);
      assert.deepEqual(await decryptSecretsPayload(tokBody.secretsPayload, tokPk), { DB_URL: 'postgres://prod' });

      // Dashboard session ticket exchange + replay rejection + persistence
      const ticket = await signDashboardTicketJwt(
        { email: 'admin@example.com', serverUrl: 'http://localhost:4000' },
        adminKeys.signing.privateKeyJwk,
        adminKeys.signing.publicKeyJwk
      );
      const sessRes = await app.request('/api/v1/auth/session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ticket })
      });
      assert.equal(sessRes.status, 200);
      const sess = (await sessRes.json()) as any;

      const sessReplay = await app.request('/api/v1/auth/session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ticket })
      });
      assert.equal(sessReplay.status, 401);

      const meRes = await app.request('/api/v1/auth/session/me', {
        headers: { Authorization: `Bearer ${sess.token}` }
      });
      assert.equal(meRes.status, 200);
      assert.equal(((await meRes.json()) as any).version, '0.4.0');
    });

    it('authenticates Kubernetes ServiceAccounts via OIDC JWKS and TokenReview while staying zero-knowledge', async () => {
      const db = createDb();
      const mockFetch: typeof fetch = async (input, init) => {
        assert.ok(String(input).endsWith('/apis/authentication.k8s.io/v1/tokenreviews'));
        const reqBody = JSON.parse(String(init?.body || '{}'));
        const tok = reqBody?.spec?.token;
        if (tok === 'valid-tr-token') {
          return new Response(
            JSON.stringify({
              status: {
                authenticated: true,
                user: { username: 'system:serviceaccount:payments:worker-sa' }
              }
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        return new Response(JSON.stringify({ status: { authenticated: false, error: 'invalid token' } }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' }
        });
      };

      const app = createHonoServer({ db, fetchImpl: mockFetch });

      const adminKeys = await generatePrincipalKeyBundle();
      await app.request('/api/v1/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'admin@example.com',
          publicKeys: {
            signingKeyJwk: adminKeys.signing.publicKeyJwk,
            encryptionKeyJwk: adminKeys.encryption.publicKeyJwk
          }
        })
      });

      const projRes = await signedFetch(app, 'POST', '/api/v1/projects', adminKeys.signing, {
        name: 'payments',
        environments: ['production']
      });
      const project = (await projRes.json()) as any;
      const adminUser = (await (
        await signedFetch(app, 'GET', '/api/v1/users/admin@example.com', adminKeys.signing)
      ).json()) as any;

      const pk = await generateProjectMasterKey();
      const secretsEnv = await encryptSecretsPayload({ STRIPE_KEY: 'sk_live_k8s' }, pk, 1);
      await signedFetch(app, 'PUT', '/api/v1/projects/payments/environments/production/secrets', adminKeys.signing, {
        projectId: project.id,
        environment: 'production',
        secretsPayload: secretsEnv,
        projectKeys: { [adminUser.id]: await wrapProjectKeyForRecipient(pk, adminKeys.encryption.publicKeyJwk) }
      });

      // 1. OIDC cluster mode
      const oidcIssuerKey = await generateSigningKeyPair();
      const oidcPriv = await importJWK(oidcIssuerKey.privateKeyJwk, 'EdDSA');
      const roleEncKey = await generateEncryptionKeyPair();

      const oidcClusterRes = await signedFetch(app, 'POST', '/api/v1/k8s/clusters', adminKeys.signing, {
        name: 'prod-oidc',
        mode: 'oidc',
        issuer: 'https://kubernetes.default.svc.cluster.local',
        localJwks: { keys: [oidcIssuerKey.publicKeyJwk] }
      });
      assert.equal(oidcClusterRes.status, 201);
      const oidcCluster = (await oidcClusterRes.json()) as any;

      const oidcRoleRes = await signedFetch(app, 'POST', '/api/v1/projects/payments/k8s-roles', adminKeys.signing, {
        name: 'payments-oidc-role',
        clusterId: oidcCluster.id,
        environment: 'production',
        allowedNamespaces: ['payments'],
        allowedServiceAccounts: ['api-sa'],
        encryptionPublicJwk: roleEncKey.publicKeyJwk,
        audience: 'nullsec'
      });
      assert.equal(oidcRoleRes.status, 201);
      const oidcRole = (await oidcRoleRes.json()) as any;

      const grantRes = await signedFetch(
        app,
        'PUT',
        `/api/v1/projects/payments/k8s-roles/${oidcRole.id}/key`,
        adminKeys.signing,
        { wrappedProjectKey: await wrapProjectKeyForRecipient(pk, roleEncKey.publicKeyJwk) }
      );
      assert.equal(grantRes.status, 200);

      const goodSaJwt = await new SignJWT({
        'kubernetes.io': { namespace: 'payments', serviceaccount: { name: 'api-sa' } }
      })
        .setProtectedHeader({ alg: 'EdDSA', kid: oidcIssuerKey.kid })
        .setIssuer('https://kubernetes.default.svc.cluster.local')
        .setAudience('nullsec')
        .setSubject('system:serviceaccount:payments:api-sa')
        .setIssuedAt()
        .setExpirationTime('10m')
        .sign(oidcPriv);

      const k8sSecretsOk = await app.request('/api/v1/auth/k8s/secrets', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ roleName: 'payments-oidc-role', serviceAccountJwt: goodSaJwt })
      });
      assert.equal(k8sSecretsOk.status, 200);
      const bodyOk = (await k8sSecretsOk.json()) as any;
      const unwrappedPk = await unwrapProjectKeyWithPrivateKey(bodyOk.encryptedProjectKey, roleEncKey.privateKeyJwk);
      assert.deepEqual(await decryptSecretsPayload(bodyOk.secretsPayload, unwrappedPk), { STRIPE_KEY: 'sk_live_k8s' });

      const wrongNsJwt = await new SignJWT({
        'kubernetes.io': { namespace: 'default', serviceaccount: { name: 'api-sa' } }
      })
        .setProtectedHeader({ alg: 'EdDSA', kid: oidcIssuerKey.kid })
        .setIssuer('https://kubernetes.default.svc.cluster.local')
        .setAudience('nullsec')
        .setSubject('system:serviceaccount:default:api-sa')
        .setIssuedAt()
        .setExpirationTime('10m')
        .sign(oidcPriv);

      const k8sSecretsDenied = await app.request('/api/v1/auth/k8s/secrets', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ roleName: 'payments-oidc-role', serviceAccountJwt: wrongNsJwt })
      });
      assert.equal(k8sSecretsDenied.status, 403);

      // 2. TokenReview cluster mode
      const trClusterRes = await signedFetch(app, 'POST', '/api/v1/k8s/clusters', adminKeys.signing, {
        name: 'prod-tr',
        mode: 'token_review',
        kubernetesApiUrl: 'https://k8s.internal.example',
        reviewerJwt: 'reviewer-sa-jwt'
      });
      assert.equal(trClusterRes.status, 201);
      const trCluster = (await trClusterRes.json()) as any;

      const trRoleRes = await signedFetch(app, 'POST', '/api/v1/projects/payments/k8s-roles', adminKeys.signing, {
        name: 'payments-tr-role',
        clusterId: trCluster.id,
        environment: 'production',
        allowedNamespaces: ['payments'],
        allowedServiceAccounts: ['worker-sa'],
        encryptionPublicJwk: roleEncKey.publicKeyJwk,
        audience: 'nullsec'
      });
      const trRole = (await trRoleRes.json()) as any;
      await signedFetch(app, 'PUT', `/api/v1/projects/payments/k8s-roles/${trRole.id}/key`, adminKeys.signing, {
        wrappedProjectKey: await wrapProjectKeyForRecipient(pk, roleEncKey.publicKeyJwk)
      });

      const trOk = await app.request('/api/v1/auth/k8s/secrets', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ roleName: 'payments-tr-role', serviceAccountJwt: 'valid-tr-token' })
      });
      assert.equal(trOk.status, 200);

      const trBad = await app.request('/api/v1/auth/k8s/secrets', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ roleName: 'payments-tr-role', serviceAccountJwt: 'bad-token' })
      });
      assert.equal(trBad.status, 401);
    });
  });
}
