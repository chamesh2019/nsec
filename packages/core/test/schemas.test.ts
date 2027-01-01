import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  CreateK8sRoleInputSchema,
  EncryptedSecretsEnvelopeSchema,
  NullSecConfigSchema,
  RegisterK8sClusterInputSchema,
  ServiceTokenSchema,
  UserPublicKeysSchema,
  WrappedProjectKeySchema
} from '../src/schemas/index.js';

describe('Core Zod Schemas', () => {
  it('validates a correct NullSec configuration', () => {
    const parsed = NullSecConfigSchema.parse({
      project: 'my-web-app',
      defaultEnvironment: 'development',
      serverUrl: 'http://localhost:4000',
      environments: ['development', 'staging', 'production', 'ci']
    });
    assert.equal(parsed.project, 'my-web-app');
    assert.equal(parsed.defaultEnvironment, 'development');
    assert.deepEqual(parsed.environments, ['development', 'staging', 'production', 'ci']);
  });

  it('rejects invalid project names', () => {
    assert.throws(() => NullSecConfigSchema.parse({ project: 'INVALID PROJECT NAME' }), /Project name must/);
  });

  it('validates JWE envelope & wrapped project key schemas', () => {
    const env = EncryptedSecretsEnvelopeSchema.parse({ jwe: 'a.b.c.d.e', version: 2 });
    assert.equal(env.version, 2);

    const wrapped = WrappedProjectKeySchema.parse({ jwe: 'a.b.c.d.e', alg: 'ECDH-ES+A256KW', kid: 'kid_1' });
    assert.equal(wrapped.alg, 'ECDH-ES+A256KW');

    const tokenWrapped = WrappedProjectKeySchema.parse({ jwe: 'a.b.c.d.e', alg: 'A256KW' });
    assert.equal(tokenWrapped.alg, 'A256KW');
  });

  it('rejects private JWKs in UserPublicKeysSchema', () => {
    assert.throws(
      () =>
        UserPublicKeysSchema.parse({
          signingKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: 'abc', d: 'private!' },
          encryptionKeyJwk: { kty: 'OKP', crv: 'X25519', x: 'def' }
        }),
      /Private JWK not allowed/
    );
  });

  it('validates Kubernetes cluster and role schemas', () => {
    const cluster = RegisterK8sClusterInputSchema.parse({
      name: 'prod-eks',
      mode: 'oidc',
      issuer: 'https://kubernetes.default.svc.cluster.local',
      jwksUri: 'https://kubernetes.default.svc.cluster.local/openid/v1/jwks'
    });
    assert.equal(cluster.mode, 'oidc');

    const role = CreateK8sRoleInputSchema.parse({
      name: 'payments-api',
      clusterId: 'k8s_cls_123',
      environment: 'production',
      allowedNamespaces: ['payments'],
      allowedServiceAccounts: ['payments-sa'],
      encryptionPublicJwk: { kty: 'OKP', crv: 'X25519', x: 'abc' }
    });
    assert.equal(role.audience, 'nullsec');
  });

  it('validates service token schema', () => {
    const parsed = ServiceTokenSchema.parse({
      id: 'tok_123',
      projectId: 'my-web-app',
      environment: 'ci',
      name: 'GitHub Actions Deploy Token',
      createdAt: new Date().toISOString()
    });
    assert.equal(parsed.environment, 'ci');
  });
});
