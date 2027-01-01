import fs from 'node:fs/promises';
import { type EncryptedSecretsEnvelopeDTO, NullSecApiClient, type WrappedProjectKeyDTO } from '@nsec/core';
import {
  decryptSecretsPayload,
  generateEncryptionKeyPair,
  type JWK,
  unwrapProjectKeyWithPrivateKey
} from '@nsec/crypto';
import { type SecretOutputFormat, SecretRenderer } from './renderer.js';

export const DEFAULT_SA_TOKEN_PATHS = [
  '/var/run/secrets/nullsec.io/serviceaccount/token',
  '/var/run/secrets/kubernetes.io/serviceaccount/token'
];

export interface NullSecAgentConfig {
  mode: 'init' | 'sidecar';
  project: string;
  environment: string;
  role: string;
  /** Broker URL (preferred inside Kubernetes pods injected by @nsec/k8s-injector) */
  brokerUrl?: string;
  /** Direct NullSec Server URL (used when rolePrivateKeyJwk/Path is mounted directly) */
  serverUrl?: string;
  rolePrivateKeyJwk?: JWK;
  rolePrivateKeyPath?: string;
  saTokenPath?: string;
  outputDir: string;
  format: SecretOutputFormat;
  templateContent?: string;
  templateFile?: string;
  templateOutput?: string;
  refreshIntervalSeconds?: number;
  fetchImpl?: typeof fetch;
}

interface BrokerRewrapResponse {
  secretsPayload: EncryptedSecretsEnvelopeDTO;
  ephemeralWrappedProjectKey: WrappedProjectKeyDTO;
  version: number;
  updatedAt: string;
}

export class NullSecAgent {
  private readonly config: NullSecAgentConfig;
  private readonly renderer = new SecretRenderer();
  private lastVersion: number | null = null;
  private ephemeralKeyPair: Awaited<ReturnType<typeof generateEncryptionKeyPair>> | null = null;

  constructor(config: NullSecAgentConfig) {
    this.config = config;
  }

  private async readServiceAccountToken(): Promise<string> {
    if (this.config.saTokenPath) {
      return (await fs.readFile(this.config.saTokenPath, 'utf-8')).trim();
    }
    for (const candidate of DEFAULT_SA_TOKEN_PATHS) {
      try {
        return (await fs.readFile(candidate, 'utf-8')).trim();
      } catch {
        // try next fallback path
      }
    }
    throw new Error('Could not locate a projected Kubernetes ServiceAccount JWT.');
  }

  private async fetchAndDecrypt(): Promise<{ secrets: Record<string, string>; version: number }> {
    const serviceAccountJwt = await this.readServiceAccountToken();
    const fetchFn = this.config.fetchImpl ?? fetch;

    if (this.config.brokerUrl) {
      if (!this.ephemeralKeyPair) {
        // Generated strictly in memory; never written to disk
        this.ephemeralKeyPair = await generateEncryptionKeyPair();
      }
      const url = `${this.config.brokerUrl.replace(/\/$/, '')}/v1/k8s/rewrap`;
      const res = await fetchFn(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          serviceAccountJwt,
          ephemeralPublicJwk: this.ephemeralKeyPair.publicKeyJwk,
          project: this.config.project,
          environment: this.config.environment,
          role: this.config.role
        })
      });
      if (!res.ok) {
        const text = await res.text();
        throw new Error(`Broker rewrap failed (HTTP ${res.status}): ${text}`);
      }
      const data = (await res.json()) as BrokerRewrapResponse;
      const projectKey = await unwrapProjectKeyWithPrivateKey(
        data.ephemeralWrappedProjectKey,
        this.ephemeralKeyPair.privateKeyJwk
      );
      const secrets = await decryptSecretsPayload(data.secretsPayload, projectKey);
      return { secrets, version: data.version };
    }

    if (!this.config.serverUrl) {
      throw new Error('NullSecAgent requires either brokerUrl or serverUrl.');
    }
    let privateKeyJwk = this.config.rolePrivateKeyJwk;
    if (!privateKeyJwk && this.config.rolePrivateKeyPath) {
      privateKeyJwk = JSON.parse(await fs.readFile(this.config.rolePrivateKeyPath, 'utf-8')) as JWK;
    }
    if (!privateKeyJwk) {
      throw new Error('Direct mode requires rolePrivateKeyJwk or rolePrivateKeyPath.');
    }

    const client = new NullSecApiClient({ serverUrl: this.config.serverUrl });
    const res = await client.fetchSecretsWithK8sJwt({
      roleName: this.config.role,
      serviceAccountJwt,
      projectId: this.config.project,
      environment: this.config.environment
    });
    const projectKey = await unwrapProjectKeyWithPrivateKey(res.encryptedProjectKey, privateKeyJwk);
    const secrets = await decryptSecretsPayload(res.secretsPayload, projectKey);
    return { secrets, version: res.version };
  }

  public async runOnce(): Promise<{ version: number; updated: boolean; files: string[] }> {
    const { secrets, version } = await this.fetchAndDecrypt();
    if (this.lastVersion !== null && this.lastVersion === version) {
      return { version, updated: false, files: [] };
    }
    const files = await this.renderer.render(secrets, {
      outputDir: this.config.outputDir,
      format: this.config.format,
      templateContent: this.config.templateContent,
      templateFile: this.config.templateFile,
      templateOutput: this.config.templateOutput
    });
    this.lastVersion = version;
    return { version, updated: true, files };
  }

  public async runLoop(signal?: AbortSignal): Promise<void> {
    const intervalMs = Math.max(1, this.config.refreshIntervalSeconds ?? 60) * 1000;
    await this.runOnce();

    while (!signal?.aborted) {
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, intervalMs);
        if (signal) {
          const onAbort = () => {
            clearTimeout(timer);
            resolve();
          };
          signal.addEventListener('abort', onAbort, { once: true });
        }
      });
      if (signal?.aborted) break;
      try {
        await this.runOnce();
      } catch (err: unknown) {
        console.error(`[nsec-agent] refresh error: ${(err as Error)?.message}`);
      }
    }
  }
}
