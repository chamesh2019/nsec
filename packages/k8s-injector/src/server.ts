import { AuthenticationError, NullSecApiClient, type SecretsResponseDTO } from '@nsec/core';
import { assertPublicJwk, type JWK, unwrapProjectKeyWithPrivateKey, wrapProjectKeyForRecipient } from '@nsec/crypto';
import { Hono } from 'hono';
import type { TokenReviewVerifier } from './broker.js';
import { type AdmissionReview, type InjectorConfig, mutatePodAdmissionReview } from './mutator.js';

export const INJECTOR_VERSION = '0.4.0';

export interface InjectorServerOptions {
  serverUrl: string;
  clusterPrivateKeyJwk: JWK;
  tokenVerifier: TokenReviewVerifier;
  injectorConfig?: InjectorConfig;
}

export function createInjectorServer(options: InjectorServerOptions): Hono {
  const app = new Hono();
  const audience = options.injectorConfig?.audience || 'nullsec';

  app.get('/healthz', (c) => c.json({ status: 'ok', service: 'nullsec-k8s-injector', version: INJECTOR_VERSION }));
  app.get('/readyz', (c) => c.json({ status: 'ready', service: 'nullsec-k8s-injector', version: INJECTOR_VERSION }));

  // MutatingAdmissionWebhook endpoint
  app.post('/mutate', async (c) => {
    const review = (await c.req.json()) as AdmissionReview;
    const response = mutatePodAdmissionReview(review, options.injectorConfig);
    return c.json(response, 200);
  });

  // Zero-Knowledge Ephemeral Key Re-Wrap Broker
  // Never decrypts secretsPayload — only unwraps the 32-byte ProjectKeyJwk and re-wraps it to the Pod's ephemeral X25519 key.
  app.post('/v1/k8s/rewrap', async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as {
      serviceAccountJwt?: string;
      ephemeralPublicJwk?: JWK;
      project?: string;
      environment?: string;
      role?: string;
    };

    if (!body.serviceAccountJwt || !body.ephemeralPublicJwk || !body.role) {
      return c.json(
        { error: 'ValidationError', message: 'serviceAccountJwt, ephemeralPublicJwk, and role are required.' },
        400
      );
    }

    try {
      assertPublicJwk(body.ephemeralPublicJwk, 'X25519');
    } catch (err: unknown) {
      return c.json({ error: 'ValidationError', message: (err as Error)?.message }, 400);
    }

    const identity = await options.tokenVerifier.verifyServiceAccountToken(body.serviceAccountJwt, audience);
    if (!identity.authenticated || !identity.namespace || !identity.serviceAccount) {
      return c.json(
        { error: 'AuthenticationError', message: identity.error || 'ServiceAccount authentication failed.' },
        401
      );
    }

    const client = new NullSecApiClient({ serverUrl: options.serverUrl });
    let secretsResponse: SecretsResponseDTO;
    try {
      secretsResponse = await client.fetchSecretsWithK8sJwt({
        roleName: body.role,
        serviceAccountJwt: body.serviceAccountJwt,
        projectId: body.project,
        environment: body.environment
      });
    } catch (err: unknown) {
      const status = err instanceof AuthenticationError ? 403 : 502;
      return c.json({ error: (err as Error)?.name || 'UpstreamError', message: (err as Error)?.message }, status);
    }

    try {
      const projectKey = await unwrapProjectKeyWithPrivateKey(
        secretsResponse.encryptedProjectKey,
        options.clusterPrivateKeyJwk
      );
      const ephemeralWrappedProjectKey = await wrapProjectKeyForRecipient(projectKey, body.ephemeralPublicJwk);

      return c.json(
        {
          secretsPayload: secretsResponse.secretsPayload,
          ephemeralWrappedProjectKey,
          version: secretsResponse.version,
          updatedAt: secretsResponse.updatedAt
        },
        200
      );
    } catch (err: unknown) {
      return c.json(
        { error: 'RewrapError', message: (err as Error)?.message || 'Failed to re-wrap project key.' },
        500
      );
    }
  });

  return app;
}
