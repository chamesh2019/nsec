import assert from 'node:assert/strict';
import http from 'node:http';
import { after, before, describe, it } from 'node:test';
import { generatePrincipalKeyBundle, verifyApiRequestJwt } from '@nsec/crypto';
import { NullSecApiClient } from '../src/client/index.js';

describe('NullSecApiClient', () => {
  let server: http.Server;
  let serverUrl: string;
  let lastReceivedHeaders: http.IncomingHttpHeaders = {};
  let lastReceivedMethod = '';
  let lastReceivedPath = '';
  let lastReceivedRawBody = '';

  before(async () => {
    server = http.createServer(async (req, res) => {
      lastReceivedHeaders = req.headers;
      lastReceivedMethod = req.method || 'GET';
      lastReceivedPath = req.url || '/';
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(chunk as Buffer);
      lastReceivedRawBody = Buffer.concat(chunks).toString('utf-8');

      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (req.url?.includes('/api/v1/projects/proj_123/environments/production/secrets')) {
        res.end(
          JSON.stringify({
            projectId: 'proj_123',
            environment: 'production',
            secretsPayload: { jwe: 'a.b.c.d.e', version: 2 },
            encryptedProjectKey: { jwe: 'f.g.h.i.j', alg: 'ECDH-ES+A256KW', kid: 'kid_1' },
            version: 2,
            updatedAt: new Date().toISOString()
          })
        );
      } else if (req.url?.includes('/api/v1/projects')) {
        res.end(
          JSON.stringify({
            id: 'proj_123',
            name: 'demo-app',
            environments: ['development', 'production'],
            members: [],
            createdAt: '',
            updatedAt: ''
          })
        );
      } else {
        res.end(JSON.stringify({ success: true, version: 1 }));
      }
    });

    await new Promise<void>((resolve) => server.listen(0, resolve));
    const port = (server.address() as { port: number }).port;
    serverUrl = `http://localhost:${port}`;
  });

  after(() => {
    server.close();
  });

  it('sends NSec-JWS Authorization header verified by @nsec/crypto', async () => {
    const bundle = await generatePrincipalKeyBundle();
    const client = new NullSecApiClient({
      serverUrl,
      signingKeys: {
        privateKeyJwk: bundle.signing.privateKeyJwk,
        publicKeyJwk: bundle.signing.publicKeyJwk
      }
    });

    const project = await client.getProject('proj_123');
    assert.equal(project.id, 'proj_123');

    const authHeader = lastReceivedHeaders['authorization'];
    assert.ok(authHeader?.startsWith('NSec-JWS '));
    const jwt = authHeader.slice('NSec-JWS '.length);
    const verified = await verifyApiRequestJwt(jwt, {
      method: lastReceivedMethod,
      path: lastReceivedPath,
      bodyText: lastReceivedRawBody
    });
    assert.equal(verified.valid, true);
    assert.equal(verified.kid, bundle.signing.kid);
  });

  it('supports bearer token authentication for split service tokens', async () => {
    const client = new NullSecApiClient({
      serverUrl,
      bearerToken: 'nst_tok_abc_secret'
    });

    await client.getProject('proj_123');
    assert.equal(lastReceivedHeaders['authorization'], 'Bearer nst_tok_abc_secret');
  });

  it('fetches environment secrets matching JWE schema', async () => {
    const bundle = await generatePrincipalKeyBundle();
    const client = new NullSecApiClient({
      serverUrl,
      signingKeys: {
        privateKeyJwk: bundle.signing.privateKeyJwk,
        publicKeyJwk: bundle.signing.publicKeyJwk
      }
    });

    const secretsRes = await client.fetchSecrets('proj_123', 'production');
    assert.equal(secretsRes.projectId, 'proj_123');
    assert.equal(secretsRes.environment, 'production');
    assert.equal(secretsRes.encryptedProjectKey.alg, 'ECDH-ES+A256KW');
    assert.equal(secretsRes.secretsPayload.version, 2);
  });
});
