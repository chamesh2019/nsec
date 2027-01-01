import { AddMemberInputSchema, type ProjectDTO } from '@nsec/core';
import { generateId } from '@nsec/crypto';
import { Hono } from 'hono';
import type { DatabaseAdapter } from '../db/types.js';
import { authenticateRequest } from '../middleware/auth.js';
import { checkProjectAccess } from '../middleware/rbac.js';

export function createProjectRoutes(db: DatabaseAdapter): Hono {
  const router = new Hono();

  // POST /api/v1/projects
  router.post('/api/v1/projects', async (c) => {
    const { auth, body } = await authenticateRequest(c, db);
    if (!auth.authenticated || !auth.user) {
      return c.json({ error: 'AuthenticationError', message: auth.error || 'Unauthorized' }, 401);
    }
    if (!body.name || typeof body.name !== 'string') {
      return c.json({ error: 'ValidationError', message: 'Project name is required' }, 400);
    }
    if (await db.getProject(body.name)) {
      return c.json({ error: 'ConflictError', message: `Project "${body.name}" already exists.` }, 409);
    }

    const now = new Date().toISOString();
    const environments: string[] = Array.isArray(body.environments)
      ? body.environments
      : ['development', 'staging', 'production'];

    const newProject: ProjectDTO = {
      id: generateId('proj', 16),
      name: body.name,
      environments,
      members: [
        {
          userId: auth.user.id,
          email: auth.user.email,
          role: 'admin',
          environments,
          joinedAt: now
        }
      ],
      createdAt: now,
      updatedAt: now
    };

    await db.saveProject(newProject);
    return c.json(newProject, 201);
  });

  // GET /api/v1/projects/:id
  router.get('/api/v1/projects/:id', async (c) => {
    const { auth } = await authenticateRequest(c, db);
    if (!auth.authenticated) {
      return c.json({ error: 'AuthenticationError', message: auth.error || 'Unauthorized' }, 401);
    }

    const project = await db.getProject(c.req.param('id'));
    if (!project) {
      return c.json({ error: 'NotFoundError', message: 'Project not found' }, 404);
    }

    if (auth.user) {
      const access = checkProjectAccess(project, auth.user, ['admin', 'developer', 'viewer']);
      if (!access.allowed) {
        return c.json({ error: 'Forbidden', message: access.error }, 403);
      }
    } else if (auth.serviceToken && auth.serviceToken.projectId !== project.id) {
      return c.json({ error: 'Forbidden', message: 'Service token not scoped to this project.' }, 403);
    }

    return c.json(project, 200);
  });

  // POST /api/v1/projects/:id/members (project admin only)
  router.post('/api/v1/projects/:id/members', async (c) => {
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

    const parseResult = AddMemberInputSchema.safeParse(body);
    if (!parseResult.success) {
      return c.json({ error: 'ValidationError', message: parseResult.error.message }, 400);
    }

    const { email, role, environments, environmentKeys } = parseResult.data;
    const targetUser = await db.getUserByEmail(email);
    if (!targetUser) {
      return c.json({ error: 'NotFoundError', message: `User "${email}" is not registered.` }, 404);
    }

    await db.addProjectMember(project.id, {
      userId: targetUser.id,
      email: targetUser.email,
      role,
      environments,
      joinedAt: new Date().toISOString()
    });

    for (const [env, wrappedKey] of Object.entries(environmentKeys)) {
      await db.saveProjectKey(project.id, env, targetUser.id, wrappedKey);
    }

    const updated = await db.getProject(project.id);
    return c.json(updated, 200);
  });

  // DELETE /api/v1/projects/:id/members/:userId (project admin only)
  router.delete('/api/v1/projects/:id/members/:userId', async (c) => {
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

    const userId = c.req.param('userId');
    const removed = await db.removeProjectMember(project.id, userId);
    for (const env of project.environments) {
      await db.deleteProjectKey(project.id, env, userId);
    }
    return c.json({ success: removed }, 200);
  });

  return router;
}
