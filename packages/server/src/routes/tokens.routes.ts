import { CreateServiceTokenInputSchema, type ServiceTokenDTO } from '@nsec/core';
import { Hono } from 'hono';
import type { DatabaseAdapter } from '../db/types.js';
import { authenticateRequest } from '../middleware/auth.js';
import { checkProjectAccess } from '../middleware/rbac.js';

export function createTokenRoutes(db: DatabaseAdapter): Hono {
  const router = new Hono();

  // POST /api/v1/projects/:id/tokens - Store split-key service token authHash + wrapped key (zero-knowledge)
  router.post('/api/v1/projects/:id/tokens', async (c) => {
    const { auth, body } = await authenticateRequest(c, db);
    if (!auth.authenticated || !auth.user) {
      return c.json({ error: 'AuthenticationError', message: auth.error || 'Unauthorized' }, 401);
    }

    const project = await db.getProject(c.req.param('id'));
    if (!project) {
      return c.json({ error: 'NotFoundError', message: 'Project not found' }, 404);
    }

    const parseResult = CreateServiceTokenInputSchema.safeParse(body);
    if (!parseResult.success) {
      return c.json({ error: 'ValidationError', message: parseResult.error.message }, 400);
    }

    const { id: tokenId, environment, name, authHash, wrappedProjectKey, expiresAt } = parseResult.data;

    const access = checkProjectAccess(project, auth.user, ['admin', 'developer'], environment);
    if (!access.allowed) {
      return c.json({ error: 'Forbidden', message: access.error }, 403);
    }

    const existingSecrets = await db.getSecrets(project.id, environment);
    if (!existingSecrets) {
      return c.json({ error: 'NotFoundError', message: `No secrets found in environment "${environment}".` }, 404);
    }

    const createdAt = new Date().toISOString();
    await db.saveServiceToken({
      id: tokenId,
      projectId: project.id,
      environment,
      name,
      tokenHash: authHash,
      expiresAt,
      createdAt
    });
    await db.saveProjectKey(project.id, environment, tokenId, wrappedProjectKey);

    const response: ServiceTokenDTO = {
      id: tokenId,
      projectId: project.id,
      environment,
      name,
      expiresAt,
      createdAt
    };
    return c.json(response, 201);
  });

  // GET /api/v1/projects/:id/tokens
  router.get('/api/v1/projects/:id/tokens', async (c) => {
    const { auth } = await authenticateRequest(c, db);
    if (!auth.authenticated || !auth.user) {
      return c.json({ error: 'AuthenticationError', message: auth.error || 'Unauthorized' }, 401);
    }

    const project = await db.getProject(c.req.param('id'));
    if (!project) {
      return c.json({ error: 'NotFoundError', message: 'Project not found' }, 404);
    }

    const access = checkProjectAccess(project, auth.user, ['admin', 'developer']);
    if (!access.allowed) {
      return c.json({ error: 'Forbidden', message: access.error }, 403);
    }

    const tokens = await db.listServiceTokens(project.id);
    const safeTokens: ServiceTokenDTO[] = tokens.map((t) => ({
      id: t.id,
      projectId: t.projectId,
      environment: t.environment,
      name: t.name,
      expiresAt: t.expiresAt,
      createdAt: t.createdAt
    }));
    return c.json(safeTokens, 200);
  });

  // DELETE /api/v1/projects/:id/tokens/:tokenId
  router.delete('/api/v1/projects/:id/tokens/:tokenId', async (c) => {
    const { auth } = await authenticateRequest(c, db);
    if (!auth.authenticated || !auth.user) {
      return c.json({ error: 'AuthenticationError', message: auth.error || 'Unauthorized' }, 401);
    }

    const project = await db.getProject(c.req.param('id'));
    if (!project) {
      return c.json({ error: 'NotFoundError', message: 'Project not found' }, 404);
    }

    const access = checkProjectAccess(project, auth.user, ['admin', 'developer']);
    if (!access.allowed) {
      return c.json({ error: 'Forbidden', message: access.error }, 403);
    }

    const success = await db.deleteServiceToken(project.id, c.req.param('tokenId'));
    return c.json({ success }, 200);
  });

  return router;
}
