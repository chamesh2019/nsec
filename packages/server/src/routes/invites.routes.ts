import { CreateInviteInputSchema, type InviteTokenDTO } from '@nsec/core';
import { generateId, randomUrlSafeToken } from '@nsec/crypto';
import { Hono } from 'hono';
import type { DatabaseAdapter, StoredInviteTokenRecord } from '../db/types.js';
import { authenticateRequest, hashToken } from '../middleware/auth.js';

export function createInviteRoutes(db: DatabaseAdapter): Hono {
  const router = new Hono();

  router.post('/api/v1/invites', async (c) => {
    const { auth, body } = await authenticateRequest(c, db);
    if (!auth.authenticated || !auth.user) {
      return c.json({ error: 'AuthenticationError', message: auth.error || 'Unauthorized' }, 401);
    }
    if (auth.user.role !== 'admin') {
      return c.json({ error: 'Forbidden', message: 'Admin role required to generate invite tokens.' }, 403);
    }

    const parseResult = CreateInviteInputSchema.safeParse(body);
    if (!parseResult.success) {
      return c.json({ error: 'ValidationError', message: parseResult.error.message }, 400);
    }

    const { email, role, expiresAt } = parseResult.data;
    if (await db.getUserByEmail(email)) {
      return c.json({ error: 'ConflictError', message: `User "${email}" is already registered.` }, 409);
    }

    const tokenId = generateId('inv', 16);
    const rawSecret = await randomUrlSafeToken(24);
    const fullToken = `ns_inv_${tokenId}_${rawSecret}`;
    const tokenHash = await hashToken(fullToken);

    const record: StoredInviteTokenRecord = {
      id: tokenId,
      email,
      tokenHash,
      role: role || 'member',
      invitedBy: auth.user.email,
      expiresAt,
      createdAt: new Date().toISOString()
    };
    await db.saveInviteToken(record);

    const response: InviteTokenDTO = {
      id: tokenId,
      email,
      role: record.role,
      token: fullToken,
      invitedBy: record.invitedBy,
      expiresAt: record.expiresAt,
      createdAt: record.createdAt
    };
    return c.json(response, 201);
  });

  router.get('/api/v1/invites', async (c) => {
    const { auth } = await authenticateRequest(c, db);
    if (!auth.authenticated || !auth.user) {
      return c.json({ error: 'AuthenticationError', message: auth.error || 'Unauthorized' }, 401);
    }
    if (auth.user.role !== 'admin') {
      return c.json({ error: 'Forbidden', message: 'Admin role required to view invite tokens.' }, 403);
    }

    const invites = await db.listInviteTokens();
    const safeInvites: InviteTokenDTO[] = invites.map((inv) => ({
      id: inv.id,
      email: inv.email,
      role: inv.role,
      invitedBy: inv.invitedBy,
      expiresAt: inv.expiresAt,
      createdAt: inv.createdAt
    }));
    return c.json(safeInvites, 200);
  });

  router.delete('/api/v1/invites/:id', async (c) => {
    const { auth } = await authenticateRequest(c, db);
    if (!auth.authenticated || !auth.user) {
      return c.json({ error: 'AuthenticationError', message: auth.error || 'Unauthorized' }, 401);
    }
    if (auth.user.role !== 'admin') {
      return c.json({ error: 'Forbidden', message: 'Admin role required to revoke invite tokens.' }, 403);
    }

    const success = await db.deleteInviteToken(c.req.param('id'));
    return c.json({ success }, 200);
  });

  return router;
}
