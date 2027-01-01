import { createHonoServer, type D1Database, D1DatabaseAdapter } from '@nsec/server';

export interface Env {
  DB: D1Database;
  NSEC_BOOTSTRAP_TOKEN?: string;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (env.NSEC_BOOTSTRAP_TOKEN && typeof process !== 'undefined' && process.env) {
      process.env.NSEC_BOOTSTRAP_TOKEN = env.NSEC_BOOTSTRAP_TOKEN;
    }
    const app = createHonoServer({ db: new D1DatabaseAdapter(env.DB) });
    return app.fetch(request);
  }
};
