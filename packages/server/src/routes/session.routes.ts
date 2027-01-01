import { verifyDashboardTicketJwt } from '@nsec/crypto';
import { Hono } from 'hono';
import type { DatabaseAdapter } from '../db/types.js';
import {
  createPersistentSession,
  deletePersistentSession,
  extractSessionToken,
  getPersistentSession,
  SESSION_COOKIE_NAME
} from '../middleware/session.js';
import { SERVER_VERSION } from '../version.js';

export function createSessionRoutes(db: DatabaseAdapter): Hono {
  const router = new Hono();

  // POST /api/v1/auth/session
  router.post('/api/v1/auth/session', async (c) => {
    const body = await c.req.json().catch(() => ({}));
    if (!body || typeof body.ticket !== 'string') {
      return c.json({ error: 'ValidationError', message: 'Missing or invalid "ticket" JWT string.' }, 400);
    }

    const verified = await verifyDashboardTicketJwt(body.ticket);
    if (!verified.valid || !verified.kid || !verified.jti || !verified.email) {
      return c.json({ error: 'AuthenticationError', message: verified.error || 'Invalid login ticket.' }, 401);
    }

    const expiresAtMs = (verified.exp ? verified.exp * 1000 : Date.now() + 60_000) + 60_000;
    const isFresh = await db.consumeNonce(verified.jti, expiresAtMs);
    if (!isFresh) {
      return c.json({ error: 'AuthenticationError', message: 'Login ticket replay detected.' }, 401);
    }

    const user = await db.getUserBySigningKid(verified.kid);
    if (!user) {
      return c.json({ error: 'AuthenticationError', message: 'Signing key not registered.' }, 401);
    }

    if (user.email.toLowerCase() !== verified.email.toLowerCase()) {
      return c.json({ error: 'ValidationError', message: 'Ticket email does not match registered user.' }, 400);
    }

    if (user.role !== 'admin') {
      return c.json({ error: 'Forbidden', message: 'Administrator role required for web dashboard.' }, 403);
    }

    const { token, record } = await createPersistentSession(db, user.id);
    c.header(
      'Set-Cookie',
      `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=7200`
    );

    return c.json(
      {
        token,
        user: {
          id: user.id,
          email: user.email,
          role: user.role,
          publicKeys: user.publicKeys,
          createdAt: user.createdAt
        },
        expiresAt: record.expiresAt
      },
      200
    );
  });

  // GET /api/v1/auth/session/me
  router.get('/api/v1/auth/session/me', async (c) => {
    const token = extractSessionToken(c.req.header());
    if (!token) {
      return c.json({ error: 'AuthenticationError', message: 'No active session' }, 401);
    }

    const session = await getPersistentSession(db, token);
    if (!session) {
      return c.json({ error: 'AuthenticationError', message: 'Session expired or invalid' }, 401);
    }

    const user = await db.getUserById(session.userId);
    if (!user) {
      return c.json({ error: 'AuthenticationError', message: 'Session user not found' }, 401);
    }

    const allUsers = await db.listUsers();
    const invites = await db.listInviteTokens();
    const projects = await db.getProjectsForUser(user.id);

    return c.json(
      {
        user: {
          id: user.id,
          email: user.email,
          role: user.role,
          publicKeys: user.publicKeys,
          createdAt: user.createdAt
        },
        stats: {
          totalUsers: allUsers.length,
          adminUsers: allUsers.filter((u) => u.role === 'admin').length,
          pendingInvites: invites.length,
          totalProjects: projects.length
        },
        version: SERVER_VERSION
      },
      200
    );
  });

  // DELETE /api/v1/auth/session
  router.delete('/api/v1/auth/session', async (c) => {
    const token = extractSessionToken(c.req.header());
    if (token) {
      await deletePersistentSession(db, token);
    }
    c.header(
      'Set-Cookie',
      `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT`
    );
    return c.json({ success: true }, 200);
  });

  return router;
}
