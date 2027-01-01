import {
  CreateInviteInputSchema,
  RegisterUserInputSchema,
  RotateKeysInputSchema,
  type ServerUserRole,
  UpdateUserRoleInputSchema,
  type UserDTO
} from '@nsec/core';
import { computeJwkThumbprint, constantTimeEqual, generateId } from '@nsec/crypto';
import { Hono } from 'hono';
import type { DatabaseAdapter, StoredUserRecord } from '../db/types.js';
import { authenticateRequest, hashToken } from '../middleware/auth.js';

function toPublicUser(user: StoredUserRecord): UserDTO {
  return {
    id: user.id,
    email: user.email,
    role: user.role,
    publicKeys: user.publicKeys,
    createdAt: user.createdAt
  };
}

export function createAuthRoutes(db: DatabaseAdapter): Hono {
  const router = new Hono();

  // POST /api/v1/auth/register
  router.post('/api/v1/auth/register', async (c) => {
    const body = await c.req.json().catch(() => ({}));
    const parseResult = RegisterUserInputSchema.safeParse(body);
    if (!parseResult.success) {
      return c.json({ error: 'ValidationError', message: parseResult.error.message }, 400);
    }

    const { email, publicKeys, token } = parseResult.data;
    const existing = await db.getUserByEmail(email);
    if (existing) {
      return c.json(
        {
          error: 'ConflictError',
          message: `User "${email}" is already registered. Authenticate and use /api/v1/auth/rotate-keys to rotate keys.`
        },
        409
      );
    }

    const signingKid = await computeJwkThumbprint(publicKeys.signingKeyJwk);
    const existingKey = await db.getUserBySigningKid(signingKid);
    if (existingKey) {
      return c.json({ error: 'ConflictError', message: 'Signing key is already registered to another user.' }, 409);
    }

    let role: ServerUserRole = 'member';
    const totalUsers = await db.countUsers();
    const bootstrapToken = process.env.NSEC_BOOTSTRAP_TOKEN;

    if (totalUsers === 0) {
      role = 'admin';
    } else if (bootstrapToken && token && (await constantTimeEqual(token, bootstrapToken))) {
      role = 'admin';
    } else {
      if (!token) {
        return c.json(
          {
            error: 'AuthenticationError',
            message: 'Registration requires an invite token. Request an invite from a server administrator.'
          },
          401
        );
      }

      const tokenHash = await hashToken(token);
      const invite = await db.getInviteTokenByHash(tokenHash);
      if (!invite) {
        return c.json({ error: 'AuthenticationError', message: 'Invalid or revoked invite token.' }, 401);
      }
      if (invite.expiresAt && new Date(invite.expiresAt).getTime() < Date.now()) {
        await db.deleteInviteToken(invite.id);
        return c.json({ error: 'AuthenticationError', message: 'Invite token has expired.' }, 401);
      }
      if (invite.email.toLowerCase() !== email.toLowerCase()) {
        return c.json(
          {
            error: 'ValidationError',
            message: `Invite token was issued for "${invite.email}", not "${email}".`
          },
          400
        );
      }

      role = invite.role || 'member';
      await db.deleteInviteToken(invite.id);
    }

    const newUser: StoredUserRecord = {
      id: generateId('usr', 16),
      email,
      role,
      signingKid,
      publicKeys: {
        signingKeyJwk: { ...publicKeys.signingKeyJwk, kid: signingKid },
        encryptionKeyJwk: publicKeys.encryptionKeyJwk
      },
      createdAt: new Date().toISOString()
    };

    await db.saveUser(newUser);
    return c.json(toPublicUser(newUser), 201);
  });

  // POST /api/v1/auth/rotate-keys
  router.post('/api/v1/auth/rotate-keys', async (c) => {
    const { auth, body } = await authenticateRequest(c, db);
    if (!auth.authenticated || !auth.user) {
      return c.json({ error: 'AuthenticationError', message: auth.error || 'Authentication required' }, 401);
    }

    const parseResult = RotateKeysInputSchema.safeParse(body);
    if (!parseResult.success) {
      return c.json({ error: 'ValidationError', message: parseResult.error.message }, 400);
    }

    const newSigningKid = await computeJwkThumbprint(parseResult.data.publicKeys.signingKeyJwk);
    const updated: StoredUserRecord = {
      ...auth.user,
      signingKid: newSigningKid,
      publicKeys: {
        signingKeyJwk: { ...parseResult.data.publicKeys.signingKeyJwk, kid: newSigningKid },
        encryptionKeyJwk: parseResult.data.publicKeys.encryptionKeyJwk
      }
    };
    await db.saveUser(updated);
    return c.json(toPublicUser(updated), 200);
  });

  // GET /api/v1/users (admin only)
  router.get('/api/v1/users', async (c) => {
    const { auth } = await authenticateRequest(c, db);
    if (!auth.authenticated || !auth.user) {
      return c.json({ error: 'AuthenticationError', message: auth.error || 'Unauthorized' }, 401);
    }
    if (auth.user.role !== 'admin') {
      return c.json({ error: 'Forbidden', message: 'Admin role required to list server users.' }, 403);
    }

    const users = await db.listUsers();
    return c.json(users.map(toPublicUser), 200);
  });

  // PATCH /api/v1/users/:id/role (admin only)
  router.patch('/api/v1/users/:id/role', async (c) => {
    const { auth, body } = await authenticateRequest(c, db);
    if (!auth.authenticated || !auth.user) {
      return c.json({ error: 'AuthenticationError', message: auth.error || 'Unauthorized' }, 401);
    }
    if (auth.user.role !== 'admin') {
      return c.json({ error: 'Forbidden', message: 'Admin role required to update user roles.' }, 403);
    }

    const id = c.req.param('id');
    const targetUser = await db.getUserById(id);
    if (!targetUser) {
      return c.json({ error: 'NotFoundError', message: `User ${id} not found` }, 404);
    }

    const parseResult = UpdateUserRoleInputSchema.safeParse(body);
    if (!parseResult.success) {
      return c.json({ error: 'ValidationError', message: parseResult.error.message }, 400);
    }

    const { role } = parseResult.data;
    if (targetUser.role === 'admin' && role !== 'admin') {
      const allUsers = await db.listUsers();
      if (allUsers.filter((u) => u.role === 'admin').length <= 1) {
        return c.json({ error: 'ValidationError', message: 'Cannot demote the only server administrator.' }, 400);
      }
    }

    await db.updateUserRole(id, role);
    targetUser.role = role;
    return c.json(toPublicUser(targetUser), 200);
  });

  // GET /api/v1/users/:idOrEmail (authenticated users only - prevents user enumeration)
  router.get('/api/v1/users/:idOrEmail', async (c) => {
    const { auth } = await authenticateRequest(c, db);
    if (!auth.authenticated || !auth.user) {
      return c.json({ error: 'AuthenticationError', message: auth.error || 'Unauthorized' }, 401);
    }

    const idOrEmail = decodeURIComponent(c.req.param('idOrEmail'));
    const user = (await db.getUserById(idOrEmail)) || (await db.getUserByEmail(idOrEmail));
    if (!user) {
      return c.json({ error: 'NotFoundError', message: 'User not found' }, 404);
    }

    return c.json(toPublicUser(user), 200);
  });

  // Re-export schema reference to satisfy biome if needed
  void CreateInviteInputSchema;

  return router;
}
