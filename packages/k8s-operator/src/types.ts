export const CRD_GROUP = 'secrets.nullsec.io';
export const CRD_VERSION = 'v1alpha1';
export const CRD_CLUSTER_STORE_PLURAL = 'nullsecclusterstores';
export const CRD_STORE_PLURAL = 'nullsecstores';
export const CRD_SECRET_PLURAL = 'nullsecsecrets';

export const ANNOTATION_CONTENT_HASH = 'secrets.nullsec.io/content-hash';
export const ANNOTATION_VERSION = 'secrets.nullsec.io/version';

export interface NullSecStoreSpec {
  serverUrl: string;
  auth: {
    roleName: string;
    serviceAccountTokenPath?: string;
    privateKeySecretRef: {
      name: string;
      namespace?: string;
      key: string;
    };
  };
}

export interface NullSecStoreObject {
  apiVersion: `${typeof CRD_GROUP}/${typeof CRD_VERSION}`;
  kind: 'NullSecClusterStore' | 'NullSecStore';
  metadata: {
    name: string;
    namespace?: string;
    uid?: string;
  };
  spec: NullSecStoreSpec;
}

export interface NullSecSecretCondition {
  type: 'Ready';
  status: 'True' | 'False';
  reason: string;
  message: string;
  lastTransitionTime: string;
}

export interface NullSecSecretStatus {
  syncedVersion?: number;
  lastSyncedAt?: string;
  contentHash?: string;
  conditions: NullSecSecretCondition[];
}

export interface NullSecSecretObject {
  apiVersion: `${typeof CRD_GROUP}/${typeof CRD_VERSION}`;
  kind: 'NullSecSecret';
  metadata: {
    name: string;
    namespace: string;
    uid?: string;
    resourceVersion?: string;
  };
  spec: {
    storeRef: {
      name: string;
      kind?: 'NullSecClusterStore' | 'NullSecStore';
    };
    project: string;
    environment: string;
    refreshIntervalSeconds?: number;
    includeKeys?: string[];
    keyMappings?: Record<string, string>;
    target: {
      name: string;
      type?: 'Opaque' | 'kubernetes.io/tls' | 'kubernetes.io/dockerconfigjson';
      labels?: Record<string, string>;
      annotations?: Record<string, string>;
    };
  };
  status?: NullSecSecretStatus;
}

export interface K8sSecretObject {
  apiVersion: 'v1';
  kind: 'Secret';
  type: string;
  metadata: {
    name: string;
    namespace: string;
    labels?: Record<string, string>;
    annotations?: Record<string, string>;
    ownerReferences?: Array<{
      apiVersion: string;
      kind: string;
      name: string;
      uid: string;
      controller: boolean;
      blockOwnerDeletion?: boolean;
    }>;
  };
  data: Record<string, string>;
}

export interface K8sOperatorBackend {
  listNullSecSecrets(): Promise<NullSecSecretObject[]>;
  getStore(
    kind: 'NullSecClusterStore' | 'NullSecStore',
    name: string,
    namespace: string
  ): Promise<NullSecStoreObject | null>;
  readSecret(namespace: string, name: string): Promise<K8sSecretObject | null>;
  upsertSecret(secret: K8sSecretObject): Promise<void>;
  updateNullSecSecretStatus(namespace: string, name: string, status: NullSecSecretStatus): Promise<void>;
  getServiceAccountToken(customPath?: string): Promise<string>;
}
