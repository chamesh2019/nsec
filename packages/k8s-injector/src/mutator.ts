export interface JsonPatchOp {
  op: 'add' | 'replace' | 'remove';
  path: string;
  value?: unknown;
}

export interface PodContainer {
  name: string;
  image?: string;
  env?: Array<{ name: string; value: string }>;
  volumeMounts?: Array<{ name: string; mountPath: string; readOnly?: boolean }>;
  securityContext?: Record<string, unknown>;
  resources?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface PodObject {
  metadata?: {
    name?: string;
    namespace?: string;
    annotations?: Record<string, string>;
    [key: string]: unknown;
  };
  spec?: {
    volumes?: Array<Record<string, unknown>>;
    initContainers?: PodContainer[];
    containers?: PodContainer[];
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

export interface AdmissionReviewRequest {
  uid: string;
  namespace?: string;
  object?: PodObject;
  [key: string]: unknown;
}

export interface AdmissionReviewResponse {
  uid: string;
  allowed: boolean;
  patchType?: 'JSONPatch';
  patch?: string;
  status?: {
    code?: number;
    message?: string;
  };
}

export interface AdmissionReview {
  apiVersion: string;
  kind: string;
  request?: AdmissionReviewRequest;
  response?: AdmissionReviewResponse;
}

export interface InjectorConfig {
  agentImage?: string;
  brokerUrl?: string;
  audience?: string;
  defaultMountPath?: string;
  defaultRefreshIntervalSeconds?: number;
}

const DEFAULT_AGENT_IMAGE = 'ghcr.io/chamesh2019/nsec-agent:0.4.0';
const DEFAULT_BROKER_URL = 'http://nullsec-injector.nullsec-system.svc:8080';
const SECRETS_VOLUME_NAME = 'nullsec-secrets';
const SA_TOKEN_VOLUME_NAME = 'nullsec-sa-token';
const SA_TOKEN_MOUNT_PATH = '/var/run/secrets/nullsec.io/serviceaccount';

function escapeJsonPointer(segment: string): string {
  return segment.replace(/~/g, '~0').replace(/\//g, '~1');
}

function buildAgentContainer(options: {
  name: string;
  mode: 'init' | 'sidecar';
  image: string;
  brokerUrl: string;
  project: string;
  environment: string;
  role: string;
  format: string;
  mountPath: string;
  refreshIntervalSeconds: number;
  templateContent?: string;
  templateOutput?: string;
}): PodContainer {
  const env: Array<{ name: string; value: string }> = [
    { name: 'NSEC_AGENT_MODE', value: options.mode },
    { name: 'NSEC_BROKER_URL', value: options.brokerUrl },
    { name: 'NSEC_PROJECT', value: options.project },
    { name: 'NSEC_ENV', value: options.environment },
    { name: 'NSEC_K8S_ROLE', value: options.role },
    { name: 'NSEC_OUTPUT_DIR', value: options.mountPath },
    { name: 'NSEC_OUTPUT_FORMAT', value: options.format },
    { name: 'NSEC_SA_TOKEN_PATH', value: `${SA_TOKEN_MOUNT_PATH}/token` },
    { name: 'NSEC_REFRESH_INTERVAL_SECONDS', value: String(options.refreshIntervalSeconds) }
  ];

  if (options.templateContent !== undefined) {
    env.push({ name: 'NSEC_TEMPLATE_CONTENT', value: options.templateContent });
  }
  if (options.templateOutput !== undefined) {
    env.push({ name: 'NSEC_TEMPLATE_OUTPUT', value: options.templateOutput });
  }

  return {
    name: options.name,
    image: options.image,
    imagePullPolicy: 'IfNotPresent',
    env,
    volumeMounts: [
      { name: SECRETS_VOLUME_NAME, mountPath: options.mountPath, readOnly: false },
      { name: SA_TOKEN_VOLUME_NAME, mountPath: SA_TOKEN_MOUNT_PATH, readOnly: true }
    ],
    securityContext: {
      runAsNonRoot: true,
      runAsUser: 65532,
      readOnlyRootFilesystem: true,
      allowPrivilegeEscalation: false,
      capabilities: {
        drop: ['ALL']
      }
    }
  };
}

export function mutatePodAdmissionReview(review: AdmissionReview, config: InjectorConfig = {}): AdmissionReview {
  const req = review.request;
  const uid = req?.uid || '';
  const pod = req?.object;

  if (!req || !pod?.spec) {
    return {
      apiVersion: 'admission.k8s.io/v1',
      kind: 'AdmissionReview',
      response: { uid, allowed: true }
    };
  }

  const annotations = pod.metadata?.annotations || {};
  if (annotations['nullsec.io/inject'] !== 'true' || annotations['nullsec.io/injected'] === 'true') {
    return {
      apiVersion: 'admission.k8s.io/v1',
      kind: 'AdmissionReview',
      response: { uid, allowed: true }
    };
  }

  const project = annotations['nullsec.io/project'];
  const role = annotations['nullsec.io/role'];
  if (!project || !role) {
    return {
      apiVersion: 'admission.k8s.io/v1',
      kind: 'AdmissionReview',
      response: {
        uid,
        allowed: false,
        status: {
          code: 400,
          message:
            'Pod has nullsec.io/inject="true" but is missing required annotations "nullsec.io/project" and/or "nullsec.io/role".'
        }
      }
    };
  }

  const environment = annotations['nullsec.io/env'] || 'production';
  const format = annotations['nullsec.io/format'] || 'files';
  const mountPath = annotations['nullsec.io/mount-path'] || config.defaultMountPath || '/nullsec/secrets';
  const initOnly = annotations['nullsec.io/agent-init-only'] === 'true';
  const audience = config.audience || 'nullsec';
  const agentImage = config.agentImage || DEFAULT_AGENT_IMAGE;
  const brokerUrl = config.brokerUrl || DEFAULT_BROKER_URL;
  const refreshIntervalSeconds = annotations['nullsec.io/refresh-interval']
    ? parseInt(annotations['nullsec.io/refresh-interval'], 10)
    : (config.defaultRefreshIntervalSeconds ?? 60);

  const ops: JsonPatchOp[] = [];

  // 1. Add RAM-backed tmpfs secrets volume + short-lived projected SA token volume
  const newVolumes = [
    {
      name: SECRETS_VOLUME_NAME,
      emptyDir: { medium: 'Memory' }
    },
    {
      name: SA_TOKEN_VOLUME_NAME,
      projected: {
        sources: [
          {
            serviceAccountToken: {
              path: 'token',
              expirationSeconds: 600,
              audience
            }
          }
        ]
      }
    }
  ];

  if (!Array.isArray(pod.spec.volumes) || pod.spec.volumes.length === 0) {
    ops.push({ op: 'add', path: '/spec/volumes', value: newVolumes });
  } else {
    for (const v of newVolumes) {
      ops.push({ op: 'add', path: '/spec/volumes/-', value: v });
    }
  }

  // 2. Mount RAM-backed secrets volume read-only into every existing application container
  const existingContainers = Array.isArray(pod.spec.containers) ? pod.spec.containers : [];
  existingContainers.forEach((container, index) => {
    const mount = { name: SECRETS_VOLUME_NAME, mountPath, readOnly: true };
    if (!Array.isArray(container.volumeMounts) || container.volumeMounts.length === 0) {
      ops.push({ op: 'add', path: `/spec/containers/${index}/volumeMounts`, value: [mount] });
    } else {
      ops.push({ op: 'add', path: `/spec/containers/${index}/volumeMounts/-`, value: mount });
    }
  });

  // 3. Inject nsec-agent initContainer
  const initContainer = buildAgentContainer({
    name: 'nsec-agent-init',
    mode: 'init',
    image: agentImage,
    brokerUrl,
    project,
    environment,
    role,
    format,
    mountPath,
    refreshIntervalSeconds,
    templateContent: annotations['nullsec.io/template'],
    templateOutput: annotations['nullsec.io/template-output']
  });

  if (!Array.isArray(pod.spec.initContainers) || pod.spec.initContainers.length === 0) {
    ops.push({ op: 'add', path: '/spec/initContainers', value: [initContainer] });
  } else {
    ops.push({ op: 'add', path: '/spec/initContainers/0', value: initContainer });
  }

  // 4. Inject nsec-agent live-refresh sidecar unless agent-init-only is true
  if (!initOnly) {
    const sidecar = buildAgentContainer({
      name: 'nsec-agent-sidecar',
      mode: 'sidecar',
      image: agentImage,
      brokerUrl,
      project,
      environment,
      role,
      format,
      mountPath,
      refreshIntervalSeconds,
      templateContent: annotations['nullsec.io/template'],
      templateOutput: annotations['nullsec.io/template-output']
    });
    ops.push({ op: 'add', path: '/spec/containers/-', value: sidecar });
  }

  // 5. Mark pod as injected (idempotency guard)
  const injectedKey = `/metadata/annotations/${escapeJsonPointer('nullsec.io/injected')}`;
  if (!pod.metadata?.annotations) {
    ops.push({ op: 'add', path: '/metadata/annotations', value: { 'nullsec.io/injected': 'true' } });
  } else {
    ops.push({ op: 'add', path: injectedKey, value: 'true' });
  }

  // Kubernetes AdmissionReview patch MUST be standard padded base64 (not base64url)
  const patch = Buffer.from(JSON.stringify(ops), 'utf-8').toString('base64');

  return {
    apiVersion: 'admission.k8s.io/v1',
    kind: 'AdmissionReview',
    response: {
      uid,
      allowed: true,
      patchType: 'JSONPatch',
      patch
    }
  };
}
