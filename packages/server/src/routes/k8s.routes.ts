import {
  CreateK8sRoleInputSchema,
  GrantK8sRoleKeyInputSchema,
  type K8sClusterDTO,
  type K8sRoleDTO,
  K8sSecretsLoginInputSchema,
  RegisterK8sClusterInputSchema,
  type SecretsResponseDTO
} from '@nsec/core';
import { generateId, type JSONWebKeySet, verifyOidcJwtWithJwks } from '@nsec/crypto';
import { Hono } from 'hono';
import type { DatabaseAdapter, StoredK8sClusterRecord } from '../db/types.js';
import { authenticateRequest } from '../middleware/auth.js';
import { checkProjectAccess } from '../middleware/rbac.js';

export interface K8sTokenIdentity {
  namespace: string;
  serviceAccount: string;
}

export function parseServiceAccountSubject(sub: string): K8sTokenIdentity | null {
  const parts = sub.split(':');
  if (parts.length !== 4 || parts[0] !== 'system' || parts[1] !== 'serviceaccount') {
    return null;
  }
  return { namespace: parts[2], serviceAccount: parts[3] };
}

function extractIdentityFromOidcPayload(payload: Record<string, unknown>): K8sTokenIdentity | null {
  const k8sClaim = payload['kubernetes.io'] as { namespace?: string; serviceaccount?: { name?: string } } | undefined;
  if (k8sClaim?.namespace && k8sClaim.serviceaccount?.name) {
    return { namespace: k8sClaim.namespace, serviceAccount: k8sClaim.serviceaccount.name };
  }
  if (typeof payload.sub === 'string') {
    return parseServiceAccountSubject(payload.sub);
  }
  return null;
}

function matchesPattern(allowedList: string[], value: string): boolean {
  return allowedList.includes('*') || allowedList.includes(value);
}

function toPublicCluster(c: StoredK8sClusterRecord): K8sClusterDTO {
  return {
    id: c.id,
    name: c.name,
    mode: c.mode,
    issuer: c.issuer,
    jwksUri: c.jwksUri,
    kubernetesApiUrl: c.kubernetesApiUrl,
    caCertPem: c.caCertPem,
    tokenReviewerJwtConfigured: Boolean(c.reviewerJwt),
    createdAt: c.createdAt
  };
}

export interface K8sRoutesOptions {
  fetchImpl?: typeof fetch;
}

export function createK8sRoutes(db: DatabaseAdapter, options: K8sRoutesOptions = {}): Hono {
  const router = new Hono();
  const fetchFn = options.fetchImpl ?? fetch;

  // POST /api/v1/k8s/clusters (server admin only)
  router.post('/api/v1/k8s/clusters', async (c) => {
    const { auth, body } = await authenticateRequest(c, db);
    if (!auth.authenticated || !auth.user) {
      return c.json({ error: 'AuthenticationError', message: auth.error || 'Unauthorized' }, 401);
    }
    if (auth.user.role !== 'admin') {
      return c.json({ error: 'Forbidden', message: 'Server admin role required to register K8s clusters.' }, 403);
    }

    const parseResult = RegisterK8sClusterInputSchema.safeParse(body);
    if (!parseResult.success) {
      return c.json({ error: 'ValidationError', message: parseResult.error.message }, 400);
    }

    const data = parseResult.data;
    if (data.mode === 'oidc' && !data.jwksUri && !data.localJwks) {
      return c.json(
        { error: 'ValidationError', message: 'OIDC cluster mode requires either jwksUri or localJwks.' },
        400
      );
    }
    if (data.mode === 'token_review' && !data.kubernetesApiUrl) {
      return c.json({ error: 'ValidationError', message: 'token_review cluster mode requires kubernetesApiUrl.' }, 400);
    }

    if (await db.getK8sCluster(data.name)) {
      return c.json({ error: 'ConflictError', message: `Cluster "${data.name}" already exists.` }, 409);
    }

    const record: StoredK8sClusterRecord = {
      id: generateId('k8s_cls', 12),
      name: data.name,
      mode: data.mode,
      issuer: data.issuer,
      jwksUri: data.jwksUri,
      localJwks: data.localJwks,
      kubernetesApiUrl: data.kubernetesApiUrl,
      caCertPem: data.caCertPem,
      reviewerJwt: data.reviewerJwt,
      createdAt: new Date().toISOString()
    };

    await db.saveK8sCluster(record);
    return c.json(toPublicCluster(record), 201);
  });

  // GET /api/v1/k8s/clusters (authenticated users)
  router.get('/api/v1/k8s/clusters', async (c) => {
    const { auth } = await authenticateRequest(c, db);
    if (!auth.authenticated || !auth.user) {
      return c.json({ error: 'AuthenticationError', message: auth.error || 'Unauthorized' }, 401);
    }
    const clusters = await db.listK8sClusters();
    return c.json(clusters.map(toPublicCluster), 200);
  });

  // DELETE /api/v1/k8s/clusters/:id (server admin only)
  router.delete('/api/v1/k8s/clusters/:id', async (c) => {
    const { auth } = await authenticateRequest(c, db);
    if (!auth.authenticated || !auth.user) {
      return c.json({ error: 'AuthenticationError', message: auth.error || 'Unauthorized' }, 401);
    }
    if (auth.user.role !== 'admin') {
      return c.json({ error: 'Forbidden', message: 'Server admin role required to delete K8s clusters.' }, 403);
    }
    const success = await db.deleteK8sCluster(c.req.param('id'));
    return c.json({ success }, 200);
  });

  // POST /api/v1/projects/:id/k8s-roles (project admin only)
  router.post('/api/v1/projects/:id/k8s-roles', async (c) => {
    const { auth, body } = await authenticateRequest(c, db);
    if (!auth.authenticated || !auth.user) {
      return c.json({ error: 'AuthenticationError', message: auth.error || 'Unauthorized' }, 401);
    }

    const project = await db.getProject(c.req.param('id'));
    if (!project) {
      return c.json({ error: 'NotFoundError', message: 'Project not found' }, 404);
    }

    const access = checkProjectAccess(project, auth.user, ['admin']);
    if (!access.allowed) {
      return c.json({ error: 'Forbidden', message: access.error }, 403);
    }

    const parseResult = CreateK8sRoleInputSchema.safeParse(body);
    if (!parseResult.success) {
      return c.json({ error: 'ValidationError', message: parseResult.error.message }, 400);
    }

    const input = parseResult.data;
    const cluster = await db.getK8sCluster(input.clusterId);
    if (!cluster) {
      return c.json({ error: 'NotFoundError', message: `Kubernetes cluster "${input.clusterId}" not found.` }, 404);
    }
    if (await db.getK8sRole(input.name)) {
      return c.json({ error: 'ConflictError', message: `Kubernetes role "${input.name}" already exists.` }, 409);
    }

    const role = {
      id: generateId('k8s_rol', 12),
      name: input.name,
      clusterId: cluster.id,
      projectId: project.id,
      environment: input.environment,
      allowedNamespaces: input.allowedNamespaces,
      allowedServiceAccounts: input.allowedServiceAccounts,
      encryptionPublicJwk: input.encryptionPublicJwk,
      audience: input.audience || 'nullsec',
      createdAt: new Date().toISOString()
    };

    await db.saveK8sRole(role);
    const dto: K8sRoleDTO = { ...role, hasWrappedKey: false };
    return c.json(dto, 201);
  });

  // GET /api/v1/projects/:id/k8s-roles
  router.get('/api/v1/projects/:id/k8s-roles', async (c) => {
    const { auth } = await authenticateRequest(c, db);
    if (!auth.authenticated || !auth.user) {
      return c.json({ error: 'AuthenticationError', message: auth.error || 'Unauthorized' }, 401);
    }

    const project = await db.getProject(c.req.param('id'));
    if (!project) {
      return c.json({ error: 'NotFoundError', message: 'Project not found' }, 404);
    }

    const access = checkProjectAccess(project, auth.user, ['admin', 'developer', 'viewer']);
    if (!access.allowed) {
      return c.json({ error: 'Forbidden', message: access.error }, 403);
    }

    const roles = await db.listK8sRoles(project.id);
    const dtos: K8sRoleDTO[] = [];
    for (const r of roles) {
      const secrets = await db.getSecrets(project.id, r.environment);
      dtos.push({
        ...r,
        hasWrappedKey: Boolean(secrets?.projectKeys[r.id])
      });
    }
    return c.json(dtos, 200);
  });

  // PUT /api/v1/projects/:id/k8s-roles/:roleId/key (project admin only)
  router.put('/api/v1/projects/:id/k8s-roles/:roleId/key', async (c) => {
    const { auth, body } = await authenticateRequest(c, db);
    if (!auth.authenticated || !auth.user) {
      return c.json({ error: 'AuthenticationError', message: auth.error || 'Unauthorized' }, 401);
    }

    const project = await db.getProject(c.req.param('id'));
    if (!project) {
      return c.json({ error: 'NotFoundError', message: 'Project not found' }, 404);
    }

    const access = checkProjectAccess(project, auth.user, ['admin']);
    if (!access.allowed) {
      return c.json({ error: 'Forbidden', message: access.error }, 403);
    }

    const role = await db.getK8sRole(c.req.param('roleId'));
    if (!role || role.projectId !== project.id) {
      return c.json({ error: 'NotFoundError', message: 'Kubernetes role not found in this project.' }, 404);
    }

    const parseResult = GrantK8sRoleKeyInputSchema.safeParse(body);
    if (!parseResult.success) {
      return c.json({ error: 'ValidationError', message: parseResult.error.message }, 400);
    }

    const existingSecrets = await db.getSecrets(project.id, role.environment);
    if (!existingSecrets) {
      return c.json(
        { error: 'NotFoundError', message: `No secrets exist yet for environment "${role.environment}".` },
        404
      );
    }

    await db.saveProjectKey(project.id, role.environment, role.id, parseResult.data.wrappedProjectKey);
    return c.json({ success: true }, 200);
  });

  // DELETE /api/v1/projects/:id/k8s-roles/:roleId (project admin only)
  router.delete('/api/v1/projects/:id/k8s-roles/:roleId', async (c) => {
    const { auth } = await authenticateRequest(c, db);
    if (!auth.authenticated || !auth.user) {
      return c.json({ error: 'AuthenticationError', message: auth.error || 'Unauthorized' }, 401);
    }

    const project = await db.getProject(c.req.param('id'));
    if (!project) {
      return c.json({ error: 'NotFoundError', message: 'Project not found' }, 404);
    }

    const access = checkProjectAccess(project, auth.user, ['admin']);
    if (!access.allowed) {
      return c.json({ error: 'Forbidden', message: access.error }, 403);
    }

    const role = await db.getK8sRole(c.req.param('roleId'));
    if (!role || role.projectId !== project.id) {
      return c.json({ error: 'NotFoundError', message: 'Kubernetes role not found in this project.' }, 404);
    }

    const success = await db.deleteK8sRole(project.id, role.id);
    return c.json({ success }, 200);
  });

  // POST /api/v1/auth/k8s/secrets - Exchange verified Kubernetes ServiceAccount JWT for encrypted JWE envelope
  router.post('/api/v1/auth/k8s/secrets', async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const parseResult = K8sSecretsLoginInputSchema.safeParse(body);
    if (!parseResult.success) {
      return c.json({ error: 'ValidationError', message: parseResult.error.message }, 400);
    }

    const { roleName, serviceAccountJwt } = parseResult.data;
    const role = await db.getK8sRole(roleName);
    if (!role) {
      return c.json({ error: 'AuthenticationError', message: `Unknown Kubernetes role "${roleName}".` }, 401);
    }

    const cluster = await db.getK8sCluster(role.clusterId);
    if (!cluster) {
      return c.json({ error: 'AuthenticationError', message: 'Cluster configuration for role not found.' }, 401);
    }

    // Verify optional project/environment overrides match role binding
    if (parseResult.data.projectId) {
      const requestedProject = await db.getProject(parseResult.data.projectId);
      if (!requestedProject || requestedProject.id !== role.projectId) {
        return c.json({ error: 'Forbidden', message: 'Role is not authorized for the requested project.' }, 403);
      }
    }
    if (parseResult.data.environment && parseResult.data.environment !== role.environment) {
      return c.json({ error: 'Forbidden', message: 'Role is not authorized for the requested environment.' }, 403);
    }

    let identity: K8sTokenIdentity | null = null;

    if (cluster.mode === 'oidc') {
      const verified = await verifyOidcJwtWithJwks(serviceAccountJwt, {
        jwksUri: cluster.jwksUri,
        localJwks: cluster.localJwks as JSONWebKeySet | undefined,
        issuer: cluster.issuer,
        audience: role.audience
      });
      if (!verified.valid || !verified.payload) {
        return c.json({ error: 'AuthenticationError', message: verified.error || 'Invalid Kubernetes OIDC JWT.' }, 401);
      }
      identity = extractIdentityFromOidcPayload(verified.payload);
    } else {
      // TokenReview API mode
      const apiBase = cluster.kubernetesApiUrl!.replace(/\/$/, '');
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (cluster.reviewerJwt) {
        headers['Authorization'] = `Bearer ${cluster.reviewerJwt}`;
      }
      let trResponse: Response;
      try {
        trResponse = await fetchFn(`${apiBase}/apis/authentication.k8s.io/v1/tokenreviews`, {
          method: 'POST',
          headers,
          body: JSON.stringify({
            apiVersion: 'authentication.k8s.io/v1',
            kind: 'TokenReview',
            spec: {
              token: serviceAccountJwt,
              audiences: [role.audience]
            }
          })
        });
      } catch (err: unknown) {
        return c.json(
          {
            error: 'AuthenticationError',
            message: `Kubernetes TokenReview request failed: ${(err as Error)?.message}`
          },
          502
        );
      }
      if (!trResponse.ok) {
        return c.json(
          { error: 'AuthenticationError', message: `TokenReview API returned HTTP ${trResponse.status}.` },
          401
        );
      }
      const trData = (await trResponse.json()) as {
        status?: { authenticated?: boolean; user?: { username?: string }; error?: string };
      };
      if (!trData.status?.authenticated || !trData.status.user?.username) {
        return c.json(
          {
            error: 'AuthenticationError',
            message: trData.status?.error || 'Kubernetes TokenReview rejected service account token.'
          },
          401
        );
      }
      identity = parseServiceAccountSubject(trData.status.user.username);
    }

    if (!identity) {
      return c.json(
        { error: 'AuthenticationError', message: 'Unable to parse Kubernetes namespace/serviceAccount from token.' },
        401
      );
    }

    if (
      !matchesPattern(role.allowedNamespaces, identity.namespace) ||
      !matchesPattern(role.allowedServiceAccounts, identity.serviceAccount)
    ) {
      return c.json(
        {
          error: 'Forbidden',
          message: `ServiceAccount ${identity.namespace}:${identity.serviceAccount} is not permitted by role "${role.name}".`
        },
        403
      );
    }

    const secretsRecord = await db.getSecrets(role.projectId, role.environment);
    if (!secretsRecord) {
      return c.json(
        { error: 'NotFoundError', message: `No secrets found for environment "${role.environment}".` },
        404
      );
    }

    const wrappedKey = secretsRecord.projectKeys[role.id];
    if (!wrappedKey) {
      return c.json(
        {
          error: 'Forbidden',
          message: `Role "${role.name}" has not been granted a wrapped project key yet. Run "nsec k8s grant ${role.name}".`
        },
        403
      );
    }

    const response: SecretsResponseDTO = {
      projectId: role.projectId,
      environment: role.environment,
      secretsPayload: secretsRecord.secretsPayload,
      encryptedProjectKey: wrappedKey,
      version: secretsRecord.version,
      updatedAt: secretsRecord.updatedAt
    };
    return c.json(response, 200);
  });

  return router;
}
