import { NullSecAgent, type NullSecAgentConfig } from './agent.js';
import type { SecretOutputFormat } from './renderer.js';

export * from './agent.js';
export * from './renderer.js';

export const AGENT_VERSION = '0.4.0';

function configFromEnv(): NullSecAgentConfig {
  const mode = process.env.NSEC_AGENT_MODE === 'sidecar' ? 'sidecar' : 'init';
  const project = process.env.NSEC_PROJECT || '';
  const environment = process.env.NSEC_ENV || 'production';
  const role = process.env.NSEC_K8S_ROLE || '';
  const outputDir = process.env.NSEC_OUTPUT_DIR || '/nullsec/secrets';
  const format = (process.env.NSEC_OUTPUT_FORMAT || 'files') as SecretOutputFormat;
  const refreshIntervalSeconds = process.env.NSEC_REFRESH_INTERVAL_SECONDS
    ? parseInt(process.env.NSEC_REFRESH_INTERVAL_SECONDS, 10)
    : 60;

  if (!project || !role) {
    throw new Error('NSEC_PROJECT and NSEC_K8S_ROLE environment variables are required.');
  }

  return {
    mode,
    project,
    environment,
    role,
    brokerUrl: process.env.NSEC_BROKER_URL,
    serverUrl: process.env.NSEC_SERVER_URL,
    rolePrivateKeyPath: process.env.NSEC_ROLE_KEY_PATH,
    saTokenPath: process.env.NSEC_SA_TOKEN_PATH,
    outputDir,
    format,
    templateContent: process.env.NSEC_TEMPLATE_CONTENT,
    templateFile: process.env.NSEC_TEMPLATE_FILE,
    templateOutput: process.env.NSEC_TEMPLATE_OUTPUT,
    refreshIntervalSeconds
  };
}

const isEntry =
  process.argv[1] &&
  !process.argv[1].includes('test') &&
  (process.argv[1].endsWith('nsec-agent') ||
    process.argv[1].endsWith('index.js') ||
    process.argv[1].endsWith('index.ts'));

if (isEntry) {
  const config = configFromEnv();
  const agent = new NullSecAgent(config);
  const controller = new AbortController();
  process.on('SIGTERM', () => controller.abort());
  process.on('SIGINT', () => controller.abort());

  (config.mode === 'init' ? agent.runOnce() : agent.runLoop(controller.signal)).catch((err) => {
    console.error('[nsec-agent] fatal:', err);
    process.exit(1);
  });
}
