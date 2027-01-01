import assert from 'node:assert/strict';
import test from 'node:test';
import { importJWK, SignJWT } from 'jose';
import {
  blake2bHashHex,
  computeJwkThumbprint,
  constantTimeEqual,
  createSplitServiceToken,
  decryptSecretsPayload,
  decryptWithPassphrase,
  encryptSecretsPayload,
  encryptWithPassphrase,
  formatKeyFingerprint,
  generateEncryptionKeyPair,
  generateId,
  generatePrincipalKeyBundle,
  generateProjectMasterKey,
  generateSigningKeyPair,
  isPassphraseEncryptedBundle,
  parseSplitServiceToken,
  randomUrlSafeToken,
  signApiRequestJwt,
  signDashboardTicketJwt,
  unwrapProjectKeyWithPrivateKey,
  unwrapProjectKeyWithServiceToken,
  verifyApiRequestJwt,
  verifyDashboardTicketJwt,
  verifyOidcJwtWithJwks,
  wrapProjectKeyForRecipient
} from '../src/index.js';

test('keys: generates Ed25519 signing & X25519 encryption JWK bundles with thumbprints', async () => {
  const bundle = await generatePrincipalKeyBundle();
  assert.equal(bundle.signing.publicKeyJwk.kty, 'OKP');
  assert.equal(bundle.signing.publicKeyJwk.crv, 'Ed25519');
  assert.equal(bundle.signing.publicKeyJwk.d, undefined);
  assert.ok(bundle.signing.privateKeyJwk.d);
  assert.equal(bundle.signing.kid, await computeJwkThumbprint(bundle.signing.publicKeyJwk));

  assert.equal(bundle.encryption.publicKeyJwk.kty, 'OKP');
  assert.equal(bundle.encryption.publicKeyJwk.crv, 'X25519');
  assert.equal(bundle.encryption.publicKeyJwk.d, undefined);
  assert.ok(bundle.encryption.privateKeyJwk.d);
  assert.equal(bundle.encryption.kid, await computeJwkThumbprint(bundle.encryption.publicKeyJwk));

  const fp = await formatKeyFingerprint(bundle.signing.publicKeyJwk);
  assert.match(fp, /^[A-Za-z0-9_-]{4}:[A-Za-z0-9_-]{4}:[A-Za-z0-9_-]{4}:[A-Za-z0-9_-]{4}$/);
});

test('envelope: encrypts/decrypts secrets payload and rejects tampering or wrong key', async () => {
  const pk = await generateProjectMasterKey();
  const wrongPk = await generateProjectMasterKey();
  const secrets = { DATABASE_URL: 'postgres://localhost/app', API_KEY: 'sk_test_12345' };

  const envelope = await encryptSecretsPayload(secrets, pk, 3);
  assert.equal(envelope.version, 3);
  assert.equal(envelope.jwe.split('.').length, 5);
  assert.ok(!envelope.jwe.includes('sk_test_12345'));

  const decrypted = await decryptSecretsPayload(envelope, pk);
  assert.deepEqual(decrypted, secrets);

  await assert.rejects(() => decryptSecretsPayload(envelope, wrongPk), /Decryption failed/);

  const parts = envelope.jwe.split('.');
  const tag = parts[4];
  parts[4] = (tag[0] === 'A' ? 'B' : 'A') + tag.slice(1);
  const tampered = parts.join('.');
  await assert.rejects(() => decryptSecretsPayload({ jwe: tampered, version: 3 }, pk), /Decryption failed/);
});

test('envelope: wraps/unwraps project key for X25519 recipient only', async () => {
  const pk = await generateProjectMasterKey();
  const alice = await generateEncryptionKeyPair();
  const mallory = await generateEncryptionKeyPair();

  const wrapped = await wrapProjectKeyForRecipient(pk, alice.publicKeyJwk);
  assert.equal(wrapped.alg, 'ECDH-ES+A256KW');
  assert.equal(wrapped.kid, alice.kid);

  const unwrapped = await unwrapProjectKeyWithPrivateKey(wrapped, alice.privateKeyJwk);
  assert.equal(unwrapped.k, pk.k);

  await assert.rejects(() => unwrapProjectKeyWithPrivateKey(wrapped, mallory.privateKeyJwk), /Decryption failed/);
  await assert.rejects(() => wrapProjectKeyForRecipient(pk, alice.privateKeyJwk), /Private JWK parameter "d"/);
});

test('envelope: split-key CI/CD service token keeps wrapKey strictly client-side', async () => {
  const pk = await generateProjectMasterKey();
  const created = await createSplitServiceToken(pk);

  assert.ok(created.fullToken.startsWith('nst_tok_'));
  assert.ok(created.fullToken.includes('.'));
  assert.ok(!created.authBearer.includes('.'));
  assert.notEqual(created.authHash, created.authBearer);
  assert.equal(created.authHash, await blake2bHashHex(created.authBearer));

  // Verify 200 consecutive generated IDs/tokens never contain delimiter-breaking underscores
  for (let i = 0; i < 200; i += 1) {
    const id = generateId('tok', 16);
    assert.match(id, /^tok_[A-Za-z0-9-]{16}$/);
  }

  const parsed = parseSplitServiceToken(created.fullToken);
  assert.equal(parsed.tokenId, created.tokenId);
  assert.equal(parsed.authBearer, created.authBearer);

  const unwrapped = await unwrapProjectKeyWithServiceToken(created.wrappedProjectKey, parsed.wrapKeyJwk);
  assert.equal(unwrapped.k, pk.k);

  const wrong = await createSplitServiceToken(pk);
  const wrongParsed = parseSplitServiceToken(wrong.fullToken);
  await assert.rejects(
    () => unwrapProjectKeyWithServiceToken(created.wrappedProjectKey, wrongParsed.wrapKeyJwk),
    /Decryption failed/
  );
});

test('tokens: NSec-JWS API request auth binds method, path, body hash and jti', async () => {
  const signing = await generateSigningKeyPair();
  const body = JSON.stringify({ name: 'demo' });

  const jwt = await signApiRequestJwt({
    method: 'POST',
    path: '/api/v1/projects',
    bodyText: body,
    privateKeyJwk: signing.privateKeyJwk,
    publicKeyJwk: signing.publicKeyJwk
  });

  const ok = await verifyApiRequestJwt(jwt, { method: 'POST', path: '/api/v1/projects', bodyText: body });
  assert.equal(ok.valid, true);
  assert.equal(ok.kid, signing.kid);
  assert.ok(ok.jti);

  const wrongMethod = await verifyApiRequestJwt(jwt, { method: 'PUT', path: '/api/v1/projects', bodyText: body });
  assert.equal(wrongMethod.valid, false);

  const wrongPath = await verifyApiRequestJwt(jwt, { method: 'POST', path: '/api/v1/other', bodyText: body });
  assert.equal(wrongPath.valid, false);

  const wrongBody = await verifyApiRequestJwt(jwt, {
    method: 'POST',
    path: '/api/v1/projects',
    bodyText: JSON.stringify({ name: 'tampered' })
  });
  assert.equal(wrongBody.valid, false);
});

test('tokens: dashboard login ticket and OIDC JWKS verification', async () => {
  const signing = await generateSigningKeyPair();
  const ticket = await signDashboardTicketJwt(
    { email: 'admin@example.com', serverUrl: 'http://localhost:4000' },
    signing.privateKeyJwk,
    signing.publicKeyJwk
  );

  const verified = await verifyDashboardTicketJwt(ticket, { expectedAudience: 'http://localhost:4000' });
  assert.equal(verified.valid, true);
  assert.equal(verified.email, 'admin@example.com');
  assert.equal(verified.kid, signing.kid);

  const wrongAud = await verifyDashboardTicketJwt(ticket, { expectedAudience: 'http://evil.example.com' });
  assert.equal(wrongAud.valid, false);

  // OIDC JWKS verification (simulates Kubernetes Projected ServiceAccount token)
  const oidcKey = await generateSigningKeyPair();
  const oidcPriv = await importJWK(oidcKey.privateKeyJwk, 'EdDSA');
  const saJwt = await new SignJWT({
    'kubernetes.io': {
      namespace: 'payments',
      serviceaccount: { name: 'api-sa' }
    }
  })
    .setProtectedHeader({ alg: 'EdDSA', kid: oidcKey.kid })
    .setIssuer('https://kubernetes.default.svc.cluster.local')
    .setAudience('nullsec')
    .setSubject('system:serviceaccount:payments:api-sa')
    .setIssuedAt()
    .setExpirationTime('10m')
    .sign(oidcPriv);

  const oidcOk = await verifyOidcJwtWithJwks(saJwt, {
    localJwks: { keys: [oidcKey.publicKeyJwk] },
    issuer: 'https://kubernetes.default.svc.cluster.local',
    audience: 'nullsec'
  });
  assert.equal(oidcOk.valid, true);
  assert.equal(oidcOk.payload?.sub, 'system:serviceaccount:payments:api-sa');

  const oidcWrongAud = await verifyOidcJwtWithJwks(saJwt, {
    localJwks: { keys: [oidcKey.publicKeyJwk] },
    issuer: 'https://kubernetes.default.svc.cluster.local',
    audience: 'other-audience'
  });
  assert.equal(oidcWrongAud.valid, false);
});

test('sodium: Argon2id passphrase encryption, BLAKE2b hashing, IDs and constant-time equality', async () => {
  const id = generateId('usr');
  assert.match(id, /^usr_[A-Za-z0-9_-]{16}$/);

  const token = await randomUrlSafeToken(32);
  assert.ok(token.length >= 42);

  const h1 = await blake2bHashHex('secret');
  const h2 = await blake2bHashHex('secret');
  assert.equal(h1, h2);
  assert.equal(h1.length, 64);

  assert.equal(await constantTimeEqual('abc123', 'abc123'), true);
  assert.equal(await constantTimeEqual('abc123', 'abc124'), false);
  assert.equal(await constantTimeEqual('abc', 'abcd'), false);

  const plaintext = JSON.stringify({ default: { email: 'alice@example.com' } });
  const encrypted = await encryptWithPassphrase(plaintext, 'correct-horse-battery-staple');
  assert.equal(isPassphraseEncryptedBundle(encrypted), true);
  assert.ok(!encrypted.includes('alice@example.com'));

  const decrypted = await decryptWithPassphrase(encrypted, 'correct-horse-battery-staple');
  assert.equal(decrypted, plaintext);

  await assert.rejects(() => decryptWithPassphrase(encrypted, 'wrong-passphrase'), /Decryption failed/);
});
