import { NullSecApiClient } from '@nsec/core';
import { blake2bHashHex, decryptSecretsPayload, type JWK, unwrapProjectKeyWithPrivateKey } from '@nsec/crypto';
import {
  ANNOTATION_CONTENT_HASH,
  ANNOTATION_VERSION,
  CRD_GROUP,
  CRD_VERSION,
  type K8sOperatorBackend,
  type K8sSecretObject,
  type NullSecSecretObject
} from './types.js';

export interface ReconcileResult {
  name: string;
  namespace: string;
  synced: boolean;
  skippedUnchanged: boolean;
  version?: number;
  error?: string;
}

export class NullSecSecretReconciler {
  private readonly backend: K8sOperatorBackend;
  private readonly operatorNamespace: string;

  constructor(backend: K8sOperatorBackend, options: { operatorNamespace?: string } = {}) {
    this.backend = backend;
    this.operatorNamespace = options.operatorNamespace || process.env.POD_NAMESPACE || 'nullsec-system';
  }

  private async setErrorStatus(resource: NullSecSecretObject, reason: string, message: string): Promise<void> {
    await this.backend.updateNullSecSecretStatus(resource.metadata.namespace, resource.metadata.name, {
      syncedVersion: resource.status?.syncedVersion,
      lastSyncedAt: resource.status?.lastSyncedAt,
      contentHash: resource.status?.contentHash,
      conditions: [
        {
          type: 'Ready',
          status: 'False',
          reason,
          message,
          lastTransitionTime: new Date().toISOString()
        }
      ]
    });
  }

  public async reconcileOne(resource: NullSecSecretObject): Promise<ReconcileResult> {
    const { name, namespace } = resource.metadata;
    try {
      const storeKind = resource.spec.storeRef.kind || 'NullSecClusterStore';
      const store = await this.backend.getStore(storeKind, resource.spec.storeRef.name, namespace);
      if (!store) {
        const msg = `${storeKind} "${resource.spec.storeRef.name}" not found.`;
        await this.setErrorStatus(resource, 'StoreNotFound', msg);
        return { name, namespace, synced: false, skippedUnchanged: false, error: msg };
      }

      const keyRef = store.spec.auth.privateKeySecretRef;
      const keyNs = keyRef.namespace || (storeKind === 'NullSecStore' ? namespace : this.operatorNamespace);
      const keySecret = await this.backend.readSecret(keyNs, keyRef.name);
      const encodedJwk = keySecret?.data?.[keyRef.key];
      if (!encodedJwk) {
        const msg = `Private key secret "${keyNs}/${keyRef.name}" missing key "${keyRef.key}".`;
        await this.setErrorStatus(resource, 'PrivateKeyNotFound', msg);
        return { name, namespace, synced: false, skippedUnchanged: false, error: msg };
      }

      const rolePrivateJwk = JSON.parse(Buffer.from(encodedJwk, 'base64').toString('utf-8')) as JWK;
      const serviceAccountJwt = await this.backend.getServiceAccountToken(store.spec.auth.serviceAccountTokenPath);

      const client = new NullSecApiClient({ serverUrl: store.spec.serverUrl });
      const res = await client.fetchSecretsWithK8sJwt({
        roleName: store.spec.auth.roleName,
        serviceAccountJwt,
        projectId: resource.spec.project,
        environment: resource.spec.environment
      });

      const projectKey = await unwrapProjectKeyWithPrivateKey(res.encryptedProjectKey, rolePrivateJwk);
      const rawSecrets = await decryptSecretsPayload(res.secretsPayload, projectKey);

      // Apply optional includeKeys filter & keyMappings
      const includeSet =
        Array.isArray(resource.spec.includeKeys) && resource.spec.includeKeys.length > 0
          ? new Set(resource.spec.includeKeys)
          : null;
      const mappings = resource.spec.keyMappings || {};
      const data: Record<string, string> = {};

      for (const k of Object.keys(rawSecrets).sort()) {
        if (includeSet && !includeSet.has(k)) continue;
        const targetKey = mappings[k] || k;
        data[targetKey] = Buffer.from(rawSecrets[k], 'utf-8').toString('base64');
      }

      const contentHash = await blake2bHashHex(JSON.stringify(data));
      const existingTarget = await this.backend.readSecret(namespace, resource.spec.target.name);
      const existingHash = existingTarget?.metadata.annotations?.[ANNOTATION_CONTENT_HASH];
      const existingVersion = existingTarget?.metadata.annotations?.[ANNOTATION_VERSION];

      // Skip write ONLY if target secret exists AND matches exact content hash & version (heals drift!)
      if (existingTarget && existingHash === contentHash && existingVersion === String(res.version)) {
        return { name, namespace, synced: true, skippedUnchanged: true, version: res.version };
      }

      const secretObj: K8sSecretObject = {
        apiVersion: 'v1',
        kind: 'Secret',
        type: resource.spec.target.type || 'Opaque',
        metadata: {
          name: resource.spec.target.name,
          namespace,
          labels: {
            'app.kubernetes.io/managed-by': 'nullsec-operator',
            ...(resource.spec.target.labels || {})
          },
          annotations: {
            ...(resource.spec.target.annotations || {}),
            [ANNOTATION_CONTENT_HASH]: contentHash,
            [ANNOTATION_VERSION]: String(res.version)
          },
          ...(resource.metadata.uid
            ? {
                ownerReferences: [
                  {
                    apiVersion: `${CRD_GROUP}/${CRD_VERSION}`,
                    kind: 'NullSecSecret',
                    name: resource.metadata.name,
                    uid: resource.metadata.uid,
                    controller: true,
                    blockOwnerDeletion: true
                  }
                ]
              }
            : {})
        },
        data
      };

      await this.backend.upsertSecret(secretObj);
      await this.backend.updateNullSecSecretStatus(namespace, name, {
        syncedVersion: res.version,
        lastSyncedAt: new Date().toISOString(),
        contentHash,
        conditions: [
          {
            type: 'Ready',
            status: 'True',
            reason: 'Synced',
            message: `Synced version ${res.version} to Secret "${namespace}/${resource.spec.target.name}".`,
            lastTransitionTime: new Date().toISOString()
          }
        ]
      });

      return { name, namespace, synced: true, skippedUnchanged: false, version: res.version };
    } catch (err: unknown) {
      const msg = (err as Error)?.message || String(err);
      await this.setErrorStatus(resource, 'SyncFailed', msg);
      return { name, namespace, synced: false, skippedUnchanged: false, error: msg };
    }
  }

  public async reconcileAll(): Promise<ReconcileResult[]> {
    const items = await this.backend.listNullSecSecrets();
    const results: ReconcileResult[] = [];
    for (const item of items) {
      results.push(await this.reconcileOne(item));
    }
    return results;
  }

  public async startPollingLoop(intervalMs: number, signal?: AbortSignal): Promise<void> {
    await this.reconcileAll();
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
        await this.reconcileAll();
      } catch (err: unknown) {
        console.error(`[nsec-k8s-operator] reconcile loop error: ${(err as Error)?.message}`);
      }
    }
  }
}
