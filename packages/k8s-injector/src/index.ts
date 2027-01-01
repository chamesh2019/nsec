import fs from 'node:fs/promises';
import https from 'node:https';
import { createAdaptorServer, serve } from '@hono/node-server';
import type { JWK } from '@nsec/crypto';
import { KubernetesTokenReviewVerifier } from './broker.js';
import { createInjectorServer } from './server.js';

export * from './broker.js';
export * from './mutator.js';
export * from './server.js';

async function main(): Promise<void> {
  const serverUrl = process.env.NSEC_SERVER_URL || 'http://nullsec-server:4000';
  const keyPath = process.env.NSEC_CLUSTER_PRIVATE_KEY_PATH;
  if (!keyPath) {
    throw new Error('NSEC_CLUSTER_PRIVATE_KEY_PATH is required.');
  }
  const clusterPrivateKeyJwk = JSON.parse(await fs.readFile(keyPath, 'utf-8')) as JWK;
  const port = parseInt(process.env.PORT || '8443', 10);
  const host = process.env.HOST || '0.0.0.0';
  const tokenVerifier = new KubernetesTokenReviewVerifier();

  const app = createInjectorServer({
    serverUrl,
    clusterPrivateKeyJwk,
    tokenVerifier,
    injectorConfig: {
      agentImage: process.env.NSEC_AGENT_IMAGE,
      brokerUrl: process.env.NSEC_BROKER_URL,
      audience: process.env.NSEC_K8S_AUDIENCE || 'nullsec',
      defaultMountPath: process.env.NSEC_DEFAULT_MOUNT_PATH || '/nullsec/secrets'
    }
  });

  const tlsCertFile = process.env.TLS_CERT_FILE;
  const tlsKeyFile = process.env.TLS_KEY_FILE;
  if (tlsCertFile && tlsKeyFile) {
    const [cert, key] = await Promise.all([fs.readFile(tlsCertFile), fs.readFile(tlsKeyFile)]);
    const server = createAdaptorServer({
      fetch: app.fetch,
      createServer: https.createServer,
      serverOptions: { cert, key }
    });
    server.listen(port, host, () => {
      console.log(`nullsec k8s-injector (TLS) listening at https://${host}:${port}`);
    });
  } else {
    serve({ fetch: app.fetch, port, hostname: host }, (info) => {
      console.log(`nullsec k8s-injector listening at http://${host}:${info.port}`);
    });
  }
}

const isEntry =
  process.argv[1] &&
  !process.argv[1].includes('test') &&
  (process.argv[1].endsWith('nsec-k8s-injector') ||
    process.argv[1].endsWith('index.js') ||
    process.argv[1].endsWith('index.ts'));

if (isEntry) {
  main().catch((err) => {
    console.error('[nsec-k8s-injector] fatal:', err);
    process.exit(1);
  });
}
