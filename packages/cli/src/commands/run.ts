import {
  type EncryptedSecretsEnvelopeDTO,
  loadConfig,
  NullSecApiClient,
  type NullSecConfig,
  type WrappedProjectKeyDTO
} from '@nsec/core';
import {
  decryptSecretsPayload,
  type JWK,
  parseSplitServiceToken,
  unwrapProjectKeyWithPrivateKey,
  unwrapProjectKeyWithServiceToken
} from '@nsec/crypto';
import { createCredentialStore, type KeyringCredentials, type KeyringStorage } from '@nsec/keyring';
import { isNetworkError, SecretsCache } from '../cache.js';
import { runCommandWithSecrets } from '../runner.js';
import { getRequiredCredentials } from './auth-helper.js';

export interface ExecuteRunOptions {
  env?: string;
  configOverride?: Partial<NullSecConfig>;
  credentialStore?: KeyringStorage;
  serviceToken?: string;
  signingKeys?: { privateKeyJwk: JWK; publicKeyJwk: JWK };
  encryptionPrivateKeyJwk?: JWK;
  cacheStore?: SecretsCache;
  offline?: boolean;
  noCache?: boolean;
  command: string[];
}

export async function executeRun(options: ExecuteRunOptions): Promise<number> {
  const config = await loadConfig(process.cwd(), options.configOverride);
  const environment = options.env || config.defaultEnvironment || 'development';
  const cache = options.cacheStore || new SecretsCache();

  // 1. Zero-Knowledge Split-Key CI/CD Service Token flow
  const serviceToken = options.serviceToken || process.env.NULLSEC_TOKEN || process.env.NSEC_TOKEN;
  if (serviceToken) {
    const { authBearer, wrapKeyJwk } = parseSplitServiceToken(serviceToken);
    const client = new NullSecApiClient({
      serverUrl: config.serverUrl,
      bearerToken: authBearer
    });
    const secretsResponse = await client.fetchSecrets(config.project, environment);
    const projectKey = await unwrapProjectKeyWithServiceToken(secretsResponse.encryptedProjectKey, wrapKeyJwk);
    const decryptedSecrets = await decryptSecretsPayload(secretsResponse.secretsPayload, projectKey);
    return runCommandWithSecrets(options.command, decryptedSecrets);
  }

  // 2. Developer PC OS Keyring / Argon2id File flow (with offline encrypted cache)
  const storage = options.credentialStore || (await createCredentialStore({ mode: config.storage }));
  let creds: KeyringCredentials | undefined;
  if (!options.encryptionPrivateKeyJwk) {
    creds = await getRequiredCredentials(config.project, storage, config.serverUrl);
  }

  const encPrivateKeyJwk = options.encryptionPrivateKeyJwk || (creds!.encryptionPrivateKeyJwk as JWK);
  const signPrivJwk = options.signingKeys?.privateKeyJwk || (creds!.signingPrivateKeyJwk as JWK);
  const signPubJwk = options.signingKeys?.publicKeyJwk || (creds!.signingPublicKeyJwk as JWK);

  let secretsPayload: EncryptedSecretsEnvelopeDTO;
  let encryptedProjectKey: WrappedProjectKeyDTO;

  if (options.offline) {
    const cached = await cache.get(config.serverUrl, config.project, environment);
    if (!cached) {
      throw new Error(
        `Offline mode error: No cached secrets found for project "${config.project}" (${environment}). Run online first to populate cache.`
      );
    }
    console.error(`ℹ Running in offline mode using cached secrets (v${cached.version}, cached ${cached.cachedAt})`);
    secretsPayload = cached.secretsPayload;
    encryptedProjectKey = cached.encryptedProjectKey;
  } else {
    const client = new NullSecApiClient({
      serverUrl: config.serverUrl,
      signingKeys: { privateKeyJwk: signPrivJwk, publicKeyJwk: signPubJwk }
    });

    try {
      const secretsResponse = await client.fetchSecrets(config.project, environment);
      secretsPayload = secretsResponse.secretsPayload;
      encryptedProjectKey = secretsResponse.encryptedProjectKey;

      if (!options.noCache) {
        await cache.set(config.serverUrl, config.project, environment, {
          projectId: config.project,
          environment,
          serverUrl: config.serverUrl,
          secretsPayload,
          encryptedProjectKey,
          version: secretsResponse.version,
          updatedAt: secretsResponse.updatedAt
        });
      }
    } catch (err: unknown) {
      if (isNetworkError(err) && !options.noCache) {
        const cached = await cache.get(config.serverUrl, config.project, environment);
        if (cached) {
          console.error(
            `⚠ Offline: Server unreachable (${config.serverUrl}). Using cached secrets (v${cached.version}, cached ${cached.cachedAt})`
          );
          secretsPayload = cached.secretsPayload;
          encryptedProjectKey = cached.encryptedProjectKey;
        } else {
          throw new Error(
            `Server unreachable (${config.serverUrl}) and no cached secrets found for project "${config.project}" (${environment}).`
          );
        }
      } else {
        throw err;
      }
    }
  }

  const projectKey = await unwrapProjectKeyWithPrivateKey(encryptedProjectKey, encPrivateKeyJwk);
  const decryptedSecrets = await decryptSecretsPayload(secretsPayload, projectKey);
  return runCommandWithSecrets(options.command, decryptedSecrets);
}
