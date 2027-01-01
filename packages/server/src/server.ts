import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { createDashboardRoutes } from './dashboard/dashboard.js';
import { MemoryDatabaseAdapter } from './db/memory-adapter.js';
import type { DatabaseAdapter } from './db/types.js';
import { createAuthRoutes } from './routes/auth.routes.js';
import { createInviteRoutes } from './routes/invites.routes.js';
import { createK8sRoutes } from './routes/k8s.routes.js';
import { createProjectRoutes } from './routes/projects.routes.js';
import { createSecretRoutes } from './routes/secrets.routes.js';
import { createSessionRoutes } from './routes/session.routes.js';
import { createTokenRoutes } from './routes/tokens.routes.js';
import { SERVER_VERSION } from './version.js';

export interface ServerOptions {
  db?: DatabaseAdapter;
  fetchImpl?: typeof fetch;
}

export function createHonoServer(options: ServerOptions = {}): Hono {
  const db = options.db || new MemoryDatabaseAdapter();
  const app = new Hono();

  app.use('*', cors());

  app.get('/health', (c) => {
    return c.json({ status: 'ok', service: 'nullsec-server', version: SERVER_VERSION });
  });

  app.get('/readyz', async (c) => {
    try {
      await db.ping();
      return c.json({ status: 'ready', service: 'nullsec-server', version: SERVER_VERSION });
    } catch (err: unknown) {
      return c.json({ status: 'not_ready', error: (err as Error)?.message || 'Database check failed' }, 503);
    }
  });

  app.route('/', createDashboardRoutes());
  app.route('/', createSessionRoutes(db));
  app.route('/', createAuthRoutes(db));
  app.route('/', createInviteRoutes(db));
  app.route('/', createProjectRoutes(db));
  app.route('/', createSecretRoutes(db));
  app.route('/', createTokenRoutes(db));
  app.route('/', createK8sRoutes(db, { fetchImpl: options.fetchImpl }));

  app.onError((err, c) => {
    console.error('Server Exception:', err);
    return c.json(
      {
        error: err.name || 'InternalServerError',
        message: err.message || 'Internal Server Error'
      },
      500
    );
  });

  return app;
}

export const createServer = createHonoServer;
