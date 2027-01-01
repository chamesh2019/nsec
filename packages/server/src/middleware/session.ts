import { blake2bHashHex, randomUrlSafeToken } from '@nsec/crypto';
import type { DatabaseAdapter, StoredSessionRecord } from '../db/types.js';

export const SESSION_COOKIE_NAME = 'nsec_session';
export const SESSION_TOKEN_PREFIX = 'ns_sess_';

export async function createPersistentSession(
  db: DatabaseAdapter,
  userId: string,
  ttlMs = 2 * 60 * 60 * 1000
): Promise<{ token: string; record: StoredSessionRecord }> {
  const random = await randomUrlSafeToken(32);
  const token = `${SESSION_TOKEN_PREFIX}${random}`;
  const tokenHash = await blake2bHashHex(token);
  const now = Date.now();
  const record: StoredSessionRecord = {
    tokenHash,
    userId,
    createdAt: now,
    expiresAt: now + ttlMs
  };
  await db.saveSession(record);
  return { token, record };
}

export async function getPersistentSession(db: DatabaseAdapter, token: string): Promise<StoredSessionRecord | null> {
  const tokenHash = await blake2bHashHex(token);
  return db.getSession(tokenHash);
}

export async function deletePersistentSession(db: DatabaseAdapter, token: string): Promise<boolean> {
  const tokenHash = await blake2bHashHex(token);
  return db.deleteSession(tokenHash);
}

export function extractSessionToken(headers: Record<string, string | string[] | undefined>): string | null {
  const getHeader = (name: string): string | undefined => {
    const val = headers[name.toLowerCase()];
    return Array.isArray(val) ? val[0] : val;
  };

  const cookieHeader = getHeader('cookie');
  if (cookieHeader) {
    const match = cookieHeader.match(/(?:^|;\s*)nsec_session=([^;]+)/);
    if (match?.[1]) {
      return decodeURIComponent(match[1]);
    }
  }

  const authHeader = getHeader('authorization');
  if (authHeader?.startsWith(`Bearer ${SESSION_TOKEN_PREFIX}`)) {
    return authHeader.slice('Bearer '.length).trim();
  }

  return null;
}
