import { type SecretsResponseDTO, UploadSecretsInputSchema, type WrappedProjectKeyDTO } from '@nsec/core';
import { Hono } from 'hono';
import type { DatabaseAdapter } from '../db/types.js';
import { authenticateRequest } from '../middleware/auth.js';
import { checkProjectAccess } from '../middleware/rbac.js';

export function createSecretRoutes(db: DatabaseAdapter): Hono {
  const router = new Hono();

  // PUT /api/v1/projects/:id/environments/:env/secrets
  router.put('/api/v1/projects/:id/environments/:env/secrets', async (c) => {
    const { auth, body } = await authenticateRequest(c, db);
    if (!auth.authenticated || !auth.user) {
      return c.json({ error: 'AuthenticationError', message: auth.error || 'Unauthorized' }, 401);
    }

    const idOrName = c.req.param('id');
    const env = c.req.param('env');
    const project = await db.getProject(idOrName);
    if (!project) {
      return c.json({ error: 'NotFoundError', message: `Project ${idOrName} not found` }, 404);
    }

    const access = checkProjectAccess(project, auth.user, ['admin', 'developer'], env);
    if (!access.allowed) {
      return c.json({ error: 'Forbidden', message: access.error }, 403);
    }

    const parseResult = UploadSecretsInputSchema.safeParse(body);
    if (!parseResult.success) {
      return c.json({ error: 'ValidationError', message: parseResult.error.message }, 400);
    }

    const { secretsPayload, projectKeys } = parseResult.data;
    const existing = await db.getSecrets(project.id, env);
    const version = existing ? existing.version + 1 : 1;

    await db.saveSecrets({
      projectId: project.id,
      environment: env,
      secretsPayload: { jwe: secretsPayload.jwe, version },
      projectKeys,
      version,
      updatedAt: new Date().toISOString()
    });

    return c.json({ success: true, version }, 200);
  });

  // GET /api/v1/projects/:id/environments/:env/secrets
  router.get('/api/v1/projects/:id/environments/:env/secrets', async (c) => {
    const { auth } = await authenticateRequest(c, db);
    if (!auth.authenticated) {
      return c.json({ error: 'AuthenticationError', message: auth.error || 'Unauthorized' }, 401);
    }

    const idOrName = c.req.param('id');
    const env = c.req.param('env');
    const project = await db.getProject(idOrName);
    if (!project) {
      return c.json({ error: 'NotFoundError', message: `Project ${idOrName} not found` }, 404);
    }

    let encryptedKey: WrappedProjectKeyDTO | undefined;
    const secretsRecord = await db.getSecrets(project.id, env);

    if (auth.user) {
      const access = checkProjectAccess(project, auth.user, ['admin', 'developer', 'viewer'], env);
      if (!access.allowed) {
        return c.json({ error: 'Forbidden', message: access.error }, 403);
      }
      if (!secretsRecord) {
        return c.json(
          { error: 'NotFoundError', message: `No secrets found for project ${project.name} in ${env}` },
          404
        );
      }
      encryptedKey = secretsRecord.projectKeys[auth.user.id];
    } else if (auth.serviceToken) {
      if (auth.serviceToken.projectId !== project.id || auth.serviceToken.environment !== env) {
        return c.json({ error: 'Forbidden', message: 'Service token not authorized for this environment.' }, 403);
      }
      if (!secretsRecord) {
        return c.json(
          { error: 'NotFoundError', message: `No secrets found for project ${project.name} in ${env}` },
          404
        );
      }
      encryptedKey = secretsRecord.projectKeys[auth.serviceToken.id];
    }

    if (!secretsRecord || !encryptedKey) {
      return c.json(
        {
          error: 'Forbidden',
          message: `Principal does not have a wrapped project key for environment "${env}".`
        },
        403
      );
    }

    const response: SecretsResponseDTO = {
      projectId: project.id,
      environment: env,
      secretsPayload: secretsRecord.secretsPayload,
      encryptedProjectKey: encryptedKey,
      version: secretsRecord.version,
      updatedAt: secretsRecord.updatedAt
    };

    return c.json(response, 200);
  });

  return router;
}
