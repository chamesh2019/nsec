import type { Server } from 'node:http';
import { serve } from '@hono/node-server';
import type { Hono } from 'hono';
import { type DatabaseAdapter, MemoryDatabaseAdapter, SqliteDatabaseAdapter } from './db/index.js';
import { createHonoServer } from './server.js';

export * from './dashboard/dashboard.js';
export * from './dashboard/html.js';
export * from './db/index.js';
export * from './middleware/index.js';
export * from './routes/index.js';
export * from './server.js';
export * from './version.js';

export function serveServer(
  app: Hono,
  options: { port?: number; hostname?: string } = {}
): Promise<{ server: Server; port: number; url: string }> {
  const port = options.port ?? 0;
  const hostname = options.hostname ?? '127.0.0.1';

  return new Promise((resolve) => {
    const server = serve(
      {
        fetch: app.fetch,
        port,
        hostname
      },
      (info) => {
        resolve({
          server: server as unknown as Server,
          port: info.port,
          url: `http://${hostname}:${info.port}`
        });
      }
    );
  });
}

export async function startServer(
  options: { port?: number; host?: string; db?: DatabaseAdapter } = {}
): Promise<Server> {
  const port = options.port || parseInt(process.env.PORT || '4000', 10);
  const host = options.host || process.env.HOST || '0.0.0.0';

  let db = options.db;
  if (!db) {
    const dbPath = process.env.DATABASE_PATH || process.env.SQLITE_PATH;
    db = dbPath ? new SqliteDatabaseAdapter(dbPath) : new MemoryDatabaseAdapter();
  }

  const app = createHonoServer({ db });
  const { server } = await serveServer(app, { port, hostname: host });
  console.log(`nullsec zero-knowledge server listening at http://${host}:${port}`);
  return server;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  startServer().catch((err) => {
    console.error('Failed to start server:', err);
    process.exit(1);
  });
}
