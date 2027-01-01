import fs from 'node:fs/promises';
import { loadConfig, NullSecApiClient, type NullSecConfig } from '@nsec/core';
import {
  decryptSecretsPayload,
  type JWK,
  parseSplitServiceToken,
  unwrapProjectKeyWithPrivateKey,
  unwrapProjectKeyWithServiceToken
} from '@nsec/crypto';
import { createCredentialStore, type KeyringStorage, type StorageMode } from '@nsec/keyring';

export const SDK_VERSION = '0.4.0';

export interface NullSecOptions {
  project?: string;
  env?: string;
  serverUrl?: string;
  /** Zero-Knowledge split service token (nst_<id>_<authSecret>.<wrapKey>) */
  serviceToken?: string;
  /** Kubernetes auth role name (reads projected SA JWT from k8sTokenPath) */
  k8sRole?: string;
  k8sTokenPath?: string;
  /** Private X25519 JWK matching the enrolled Kubernetes role */
  k8sPrivateKeyJwk?: JWK;
  /** Local developer keyring / file storage mode */
  storage?: StorageMode;
  passphrase?: string;
  credentialStore?: KeyringStorage;
  cwd?: string;
}

export class NullSec {
  private readonly options: NullSecOptions;
  private cachedSecrets: Record<string, string> | null = null;
  private cachedVersion: number | null = null;

  constructor(options: NullSecOptions = {}) {
    this.options = options;
  }

  private async resolveConfig(): Promise<NullSecConfig> {
    const cwd = this.options.cwd || process.cwd();
    const overrides: Partial<NullSecConfig> = {};
    if (this.options.project) overrides.project = this.options.project;
    if (this.options.env) overrides.defaultEnvironment = this.options.env;
    if (this.options.serverUrl) overrides.serverUrl = this.options.serverUrl;
    if (this.options.storage) overrides.storage = this.options.storage;
    return loadConfig(cwd, overrides);
  }

  private async fetchAndDecrypt(): Promise<{ secrets: Record<string, string>; version: number }> {
    const config = await this.resolveConfig();
    const environment = this.options.env || config.defaultEnvironment || 'development';
    const serverUrl = (this.options.serverUrl || config.serverUrl).replace(/\/$/, '');

    // 1. Split-key CI/CD Service Token mode (strict Zero-Knowledge)
    const serviceToken = this.options.serviceToken || process.env.NSEC_TOKEN || process.env.NULLSEC_TOKEN;
    if (serviceToken) {
      const { authBearer, wrapKeyJwk } = parseSplitServiceToken(serviceToken);
      const client = new NullSecApiClient({ serverUrl, bearerToken: authBearer });
      const res = await client.fetchSecrets(config.project, environment);
      const projectKey = await unwrapProjectKeyWithServiceToken(res.encryptedProjectKey, wrapKeyJwk);
      const secrets = await decryptSecretsPayload(res.secretsPayload, projectKey);
      return { secrets, version: res.version };
    }

    // 2. Kubernetes workload ServiceAccount mode (strict Zero-Knowledge, zero K8s client dependency)
    const k8sRole = this.options.k8sRole || process.env.NSEC_K8S_ROLE;
    if (k8sRole && this.options.k8sPrivateKeyJwk) {
      const tokenPath =
        this.options.k8sTokenPath ||
        process.env.NSEC_SA_TOKEN_PATH ||
        '/var/run/secrets/kubernetes.io/serviceaccount/token';
      const serviceAccountJwt = (await fs.readFile(tokenPath, 'utf-8')).trim();
      const client = new NullSecApiClient({ serverUrl });
      const res = await client.fetchSecretsWithK8sJwt({
        roleName: k8sRole,
        serviceAccountJwt,
        projectId: config.project,
        environment
      });
      const projectKey = await unwrapProjectKeyWithPrivateKey(res.encryptedProjectKey, this.options.k8sPrivateKeyJwk);
      const secrets = await decryptSecretsPayload(res.secretsPayload, projectKey);
      return { secrets, version: res.version };
    }

    // 3. Developer PC OS Keyring / Argon2id File credentials
    const store =
      this.options.credentialStore ||
      (await createCredentialStore({
        mode: this.options.storage || config.storage,
        passphrase: this.options.passphrase
      }));

    const serverAccount = `server:${serverUrl}`;
    const creds = (await store.getCredentials(serverAccount)) || (await store.getCredentials('default'));
    if (!creds) {
      throw new Error(
        `No NullSec credentials found for ${serverUrl}. Run "nsec register <email> --server ${serverUrl}" or set NSEC_TOKEN.`
      );
    }

    const client = new NullSecApiClient({
      serverUrl,
      signingKeys: {
        privateKeyJwk: creds.signingPrivateKeyJwk as JWK,
        publicKeyJwk: creds.signingPublicKeyJwk as JWK
      }
    });
    const res = await client.fetchSecrets(config.project, environment);
    const projectKey = await unwrapProjectKeyWithPrivateKey(
      res.encryptedProjectKey,
      creds.encryptionPrivateKeyJwk as JWK
    );
    const secrets = await decryptSecretsPayload(res.secretsPayload, projectKey);
    return { secrets, version: res.version };
  }

  public async getAllSecrets(options: { forceRefresh?: boolean } = {}): Promise<Record<string, string>> {
    if (!options.forceRefresh && this.cachedSecrets) {
      return { ...this.cachedSecrets };
    }
    const { secrets, version } = await this.fetchAndDecrypt();
    this.cachedSecrets = secrets;
    this.cachedVersion = version;
    return { ...secrets };
  }

  public async getSecret(key: string, options: { forceRefresh?: boolean } = {}): Promise<string | undefined> {
    const secrets = await this.getAllSecrets(options);
    return secrets[key];
  }

  public async injectEnv(
    options: { override?: boolean; forceRefresh?: boolean } = {}
  ): Promise<Record<string, string>> {
    const secrets = await this.getAllSecrets({ forceRefresh: options.forceRefresh });
    for (const [k, v] of Object.entries(secrets)) {
      if (options.override || process.env[k] === undefined) {
        process.env[k] = v;
      }
    }
    return secrets;
  }

  public watch(
    intervalMs: number,
    onUpdate: (secrets: Record<string, string>, version: number) => void,
    onError?: (err: unknown) => void
  ): () => void {
    let stopped = false;
    const tick = async () => {
      if (stopped) return;
      try {
        const { secrets, version } = await this.fetchAndDecrypt();
        if (this.cachedVersion === null || version !== this.cachedVersion) {
          this.cachedSecrets = secrets;
          this.cachedVersion = version;
          onUpdate({ ...secrets }, version);
        }
      } catch (err) {
        onError?.(err);
      }
    };

    const timer = setInterval(() => {
      void tick();
    }, intervalMs);
    if (typeof timer.unref === 'function') timer.unref();

    return () => {
      stopped = true;
      clearInterval(timer);
    };
  }
}
