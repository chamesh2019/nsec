import { KubernetesOperatorBackend } from './k8s-backend.js';
import { NullSecSecretReconciler } from './reconciler.js';

export * from './k8s-backend.js';
export * from './reconciler.js';
export * from './types.js';

export const OPERATOR_VERSION = '0.4.0';

async function main(): Promise<void> {
  const intervalSeconds = parseInt(process.env.NSEC_RECONCILE_INTERVAL_SECONDS || '30', 10);
  const backend = new KubernetesOperatorBackend();
  const reconciler = new NullSecSecretReconciler(backend, {
    operatorNamespace: process.env.POD_NAMESPACE || 'nullsec-system'
  });

  const controller = new AbortController();
  process.on('SIGTERM', () => controller.abort());
  process.on('SIGINT', () => controller.abort());

  console.log(`nullsec k8s-operator v${OPERATOR_VERSION} reconciling every ${intervalSeconds}s`);
  await reconciler.startPollingLoop(Math.max(5, intervalSeconds) * 1000, controller.signal);
}

const isEntry =
  process.argv[1] &&
  !process.argv[1].includes('test') &&
  (process.argv[1].endsWith('nsec-k8s-operator') ||
    process.argv[1].endsWith('index.js') ||
    process.argv[1].endsWith('index.ts'));

if (isEntry) {
  main().catch((err) => {
    console.error('[nsec-k8s-operator] fatal:', err);
    process.exit(1);
  });
}
