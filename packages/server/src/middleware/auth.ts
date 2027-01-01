import { blake2bHashHex, verifyApiRequestJwt } from '@nsec/crypto';
import type { Context } from 'hono';
import type { DatabaseAdapter, StoredServiceTokenRecord, StoredUserRecord } from '../db/types.js';
import { extractSessionToken, getPersistentSession } from './session.js';

export interface AuthResult {
  authenticated: boolean;
  user?: StoredUserRecord;
  serviceToken?: StoredServiceTokenRecord;
  error?: string;
}

export async function hashToken(token: string): Promise<string> {
  return blake2bHashHex(token);
}

export async function authenticateRequest(
  c: Context,
  db: DatabaseAdapter
): Promise<{ auth: AuthResult; rawBody: string; body: any }> {
  const method = c.req.method.toUpperCase();
  const url = new URL(c.req.url);
  const path = url.pathname + url.search;
  const rawBody = method === 'GET' || method === 'HEAD' || method === 'DELETE' ? '' : await c.req.text();
  let body: any = {};
  if (rawBody.length > 0) {
    try {
      body = JSON.parse(rawBody);
    } catch {
      body = {};
    }
  }

  const headers = c.req.header();
  const getHeader = (name: string): string | undefined => {
    const val = headers[name.toLowerCase()];
    return Array.isArray(val) ? val[0] : val;
  };

  // 1. Check active dashboard session (cookie or Bearer ns_sess_...)
  const sessionToken = extractSessionToken(headers);
  if (sessionToken) {
    const session = await getPersistentSession(db, sessionToken);
    if (session) {
      const user = await db.getUserById(session.userId);
      if (user) {
        return { auth: { authenticated: true, user }, rawBody, body };
      }
    }
  }

  const authHeader = getHeader('authorization');

  // 2. Check split CI/CD service token (Authorization: Bearer nst_...)
  if (authHeader?.startsWith('Bearer nst_')) {
    const bearer = authHeader.slice('Bearer '.length).trim();
    if (bearer.includes('.')) {
      return {
        auth: {
          authenticated: false,
          error: 'Do not send the client-side wrapKey segment (after ".") to the server.'
        },
        rawBody,
        body
      };
    }
    const tokenHash = await hashToken(bearer);
    const tokenRecord = await db.getServiceTokenByHash(tokenHash);
    if (!tokenRecord) {
      return { auth: { authenticated: false, error: 'Invalid or revoked service token.' }, rawBody, body };
    }
    if (tokenRecord.expiresAt && new Date(tokenRecord.expiresAt).getTime() < Date.now()) {
      return { auth: { authenticated: false, error: 'Service token has expired.' }, rawBody, body };
    }
    return { auth: { authenticated: true, serviceToken: tokenRecord }, rawBody, body };
  }

  // 3. Check NSec-JWS Ed25519 request token
  if (authHeader?.startsWith('NSec-JWS ')) {
    const jwt = authHeader.slice('NSec-JWS '.length).trim();
    const verified = await verifyApiRequestJwt(jwt, {
      method,
      path,
      bodyText: rawBody
    });
    if (!verified.valid || !verified.kid || !verified.jti) {
      return {
        auth: { authenticated: false, error: verified.error || 'Invalid NSec-JWS signature.' },
        rawBody,
        body
      };
    }

    const expiresAtMs = (verified.exp ? verified.exp * 1000 : Date.now() + 60_000) + 60_000;
    const isFresh = await db.consumeNonce(verified.jti, expiresAtMs);
    if (!isFresh) {
      return {
        auth: { authenticated: false, error: 'Request authentication token replay detected.' },
        rawBody,
        body
      };
    }

    const user = await db.getUserBySigningKid(verified.kid);
    if (!user) {
      return {
        auth: { authenticated: false, error: 'Signing key not registered with any server user.' },
        rawBody,
        body
      };
    }

    return { auth: { authenticated: true, user }, rawBody, body };
  }

  return { auth: { authenticated: false, error: 'Missing authentication credentials.' }, rawBody, body };
}
