import fs from 'node:fs/promises';
import { CoreV1Api, CustomObjectsApi, KubeConfig, type V1Secret } from '@kubernetes/client-node';
import {
  CRD_CLUSTER_STORE_PLURAL,
  CRD_GROUP,
  CRD_SECRET_PLURAL,
  CRD_STORE_PLURAL,
  CRD_VERSION,
  type K8sOperatorBackend,
  type K8sSecretObject,
  type NullSecSecretObject,
  type NullSecSecretStatus,
  type NullSecStoreObject
} from './types.js';

const DEFAULT_SA_TOKEN_PATH = '/var/run/secrets/kubernetes.io/serviceaccount/token';

function isNotFoundError(err: unknown): boolean {
  const anyErr = err as { code?: number; statusCode?: number; response?: { statusCode?: number } };
  const code = anyErr?.code ?? anyErr?.statusCode ?? anyErr?.response?.statusCode;
  return code === 404;
}

export class KubernetesOperatorBackend implements K8sOperatorBackend {
  private readonly coreApi: CoreV1Api;
  private readonly customApi: CustomObjectsApi;

  constructor(kubeConfig?: KubeConfig) {
    const kc = kubeConfig || new KubeConfig();
    if (!kubeConfig) {
      kc.loadFromDefault();
    }
    this.coreApi = kc.makeApiClient(CoreV1Api);
    this.customApi = kc.makeApiClient(CustomObjectsApi);
  }

  async listNullSecSecrets(): Promise<NullSecSecretObject[]> {
    const res = (await this.customApi.listCustomObjectForAllNamespaces({
      group: CRD_GROUP,
      version: CRD_VERSION,
      resourcePlural: CRD_SECRET_PLURAL
    })) as { items?: NullSecSecretObject[] };
    return res.items || [];
  }

  async getStore(
    kind: 'NullSecClusterStore' | 'NullSecStore',
    name: string,
    namespace: string
  ): Promise<NullSecStoreObject | null> {
    try {
      if (kind === 'NullSecClusterStore') {
        return (await this.customApi.getClusterCustomObject({
          group: CRD_GROUP,
          version: CRD_VERSION,
          plural: CRD_CLUSTER_STORE_PLURAL,
          name
        })) as NullSecStoreObject;
      }
      return (await this.customApi.getNamespacedCustomObject({
        group: CRD_GROUP,
        version: CRD_VERSION,
        namespace,
        plural: CRD_STORE_PLURAL,
        name
      })) as NullSecStoreObject;
    } catch (err) {
      if (isNotFoundError(err)) return null;
      throw err;
    }
  }

  async readSecret(namespace: string, name: string): Promise<K8sSecretObject | null> {
    try {
      const s = await this.coreApi.readNamespacedSecret({ namespace, name });
      return {
        apiVersion: 'v1',
        kind: 'Secret',
        type: s.type || 'Opaque',
        metadata: {
          name: s.metadata?.name || name,
          namespace: s.metadata?.namespace || namespace,
          labels: s.metadata?.labels,
          annotations: s.metadata?.annotations,
          ownerReferences: s.metadata?.ownerReferences as K8sSecretObject['metadata']['ownerReferences']
        },
        data: s.data || {}
      };
    } catch (err) {
      if (isNotFoundError(err)) return null;
      throw err;
    }
  }

  async upsertSecret(secret: K8sSecretObject): Promise<void> {
    const existing = await this.readSecret(secret.metadata.namespace, secret.metadata.name);
    const body: V1Secret = {
      apiVersion: 'v1',
      kind: 'Secret',
      type: secret.type,
      metadata: secret.metadata,
      data: secret.data
    };

    if (existing) {
      await this.coreApi.replaceNamespacedSecret({
        namespace: secret.metadata.namespace,
        name: secret.metadata.name,
        body
      });
    } else {
      await this.coreApi.createNamespacedSecret({
        namespace: secret.metadata.namespace,
        body
      });
    }
  }

  async updateNullSecSecretStatus(namespace: string, name: string, status: NullSecSecretStatus): Promise<void> {
    const current = (await this.customApi.getNamespacedCustomObject({
      group: CRD_GROUP,
      version: CRD_VERSION,
      namespace,
      plural: CRD_SECRET_PLURAL,
      name
    })) as NullSecSecretObject;

    await this.customApi.replaceNamespacedCustomObjectStatus({
      group: CRD_GROUP,
      version: CRD_VERSION,
      namespace,
      plural: CRD_SECRET_PLURAL,
      name,
      body: {
        ...current,
        status
      }
    });
  }

  async getServiceAccountToken(customPath?: string): Promise<string> {
    return (await fs.readFile(customPath || DEFAULT_SA_TOKEN_PATH, 'utf-8')).trim();
  }
}
