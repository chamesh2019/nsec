import {
  createLocalJWKSet,
  createRemoteJWKSet,
  decodeProtectedHeader,
  importJWK,
  type JSONWebKeySet,
  type JWK,
  jwtVerify,
  SignJWT
} from 'jose';
import { assertPublicJwk, computeJwkThumbprint, stripPrivateJwkFields } from './keys.js';
import { blake2bHashHex, constantTimeEqual, generateId } from './sodium.js';
import type {
  ApiRequestJwtVerificationResult,
  DashboardTicketPayload,
  DashboardTicketVerificationResult,
  OidcVerificationResult
} from './types.js';

const AUTH_JWT_TYP = 'nsec-auth+jwt';
const TICKET_JWT_TYP = 'nsec-ticket+jwt';

export async function signApiRequestJwt(options: {
  method: string;
  path: string;
  bodyText?: string;
  privateKeyJwk: JWK;
  publicKeyJwk: JWK;
  expiresInSeconds?: number;
}): Promise<string> {
  const pubJwk = stripPrivateJwkFields(options.publicKeyJwk);
  assertPublicJwk(pubJwk, 'Ed25519');
  const kid = pubJwk.kid || (await computeJwkThumbprint(pubJwk));
  const privKey = await importJWK(options.privateKeyJwk, 'EdDSA');

  const claims: Record<string, unknown> = {
    htm: options.method.toUpperCase(),
    htu: options.path
  };
  if (options.bodyText && options.bodyText.length > 0) {
    claims.ath = await blake2bHashHex(options.bodyText);
  }

  return new SignJWT(claims)
    .setProtectedHeader({
      alg: 'EdDSA',
      typ: AUTH_JWT_TYP,
      jwk: { ...pubJwk, kid },
      kid
    })
    .setIssuedAt()
    .setExpirationTime(`${options.expiresInSeconds ?? 60}s`)
    .setJti(generateId('jti', 16))
    .sign(privKey);
}

export async function verifyApiRequestJwt(
  jwt: string,
  expected: {
    method: string;
    path: string;
    bodyText?: string;
    maxAgeSeconds?: number;
  }
): Promise<ApiRequestJwtVerificationResult> {
  try {
    const header = decodeProtectedHeader(jwt);
    if (header.alg !== 'EdDSA' || header.typ !== AUTH_JWT_TYP) {
      return { valid: false, error: 'Invalid authentication JWT header (alg/typ mismatch).' };
    }
    if (!header.jwk || typeof header.jwk !== 'object') {
      return { valid: false, error: 'Missing embedded public JWK in authentication JWT header.' };
    }
    assertPublicJwk(header.jwk as JWK, 'Ed25519');
    const publicKeyJwk = header.jwk as JWK;
    const expectedKid = await computeJwkThumbprint(publicKeyJwk);
    if (header.kid && header.kid !== expectedKid) {
      return { valid: false, error: 'JWT kid does not match embedded JWK thumbprint.' };
    }

    const pubKey = await importJWK(publicKeyJwk, 'EdDSA');
    const { payload } = await jwtVerify(jwt, pubKey, {
      algorithms: ['EdDSA'],
      typ: AUTH_JWT_TYP,
      maxTokenAge: `${expected.maxAgeSeconds ?? 60}s`,
      clockTolerance: 10
    });

    if (typeof payload.jti !== 'string' || payload.jti.length === 0) {
      return { valid: false, error: 'Authentication JWT missing required jti claim.' };
    }
    if (String(payload.htm).toUpperCase() !== expected.method.toUpperCase()) {
      return { valid: false, error: `HTTP method mismatch (expected ${expected.method}, got ${String(payload.htm)}).` };
    }
    if (payload.htu !== expected.path) {
      return { valid: false, error: `HTTP path mismatch (expected ${expected.path}, got ${String(payload.htu)}).` };
    }

    const bodyText = expected.bodyText ?? '';
    if (bodyText.length > 0) {
      if (typeof payload.ath !== 'string') {
        return { valid: false, error: 'Authentication JWT missing body hash (ath) claim.' };
      }
      const computedHash = await blake2bHashHex(bodyText);
      const matches = await constantTimeEqual(computedHash, payload.ath);
      if (!matches) {
        return { valid: false, error: 'Request body hash (ath) mismatch.' };
      }
    } else if (payload.ath !== undefined) {
      return { valid: false, error: 'Unexpected body hash (ath) on empty request body.' };
    }

    return {
      valid: true,
      publicKeyJwk: { ...publicKeyJwk, kid: expectedKid },
      kid: expectedKid,
      jti: payload.jti,
      exp: payload.exp
    };
  } catch (err: unknown) {
    return { valid: false, error: (err as Error)?.message || 'Invalid authentication JWT.' };
  }
}

export async function signDashboardTicketJwt(
  payload: DashboardTicketPayload,
  privateKeyJwk: JWK,
  publicKeyJwk: JWK,
  expiresInSeconds = 60
): Promise<string> {
  const pubJwk = stripPrivateJwkFields(publicKeyJwk);
  assertPublicJwk(pubJwk, 'Ed25519');
  const kid = pubJwk.kid || (await computeJwkThumbprint(pubJwk));
  const privKey = await importJWK(privateKeyJwk, 'EdDSA');

  return new SignJWT({ action: 'dashboard_login' })
    .setProtectedHeader({
      alg: 'EdDSA',
      typ: TICKET_JWT_TYP,
      jwk: { ...pubJwk, kid },
      kid
    })
    .setSubject(payload.email)
    .setAudience(payload.serverUrl.replace(/\/$/, ''))
    .setIssuedAt()
    .setExpirationTime(`${expiresInSeconds}s`)
    .setJti(generateId('tkt', 16))
    .sign(privKey);
}

export async function verifyDashboardTicketJwt(
  jwt: string,
  options: { expectedAudience?: string; maxAgeSeconds?: number } = {}
): Promise<DashboardTicketVerificationResult> {
  try {
    const header = decodeProtectedHeader(jwt);
    if (header.alg !== 'EdDSA' || header.typ !== TICKET_JWT_TYP) {
      return { valid: false, error: 'Invalid dashboard ticket JWT header.' };
    }
    if (!header.jwk || typeof header.jwk !== 'object') {
      return { valid: false, error: 'Missing embedded public JWK in dashboard ticket.' };
    }
    assertPublicJwk(header.jwk as JWK, 'Ed25519');
    const publicKeyJwk = header.jwk as JWK;
    const kid = await computeJwkThumbprint(publicKeyJwk);
    const pubKey = await importJWK(publicKeyJwk, 'EdDSA');

    const { payload } = await jwtVerify(jwt, pubKey, {
      algorithms: ['EdDSA'],
      typ: TICKET_JWT_TYP,
      audience: options.expectedAudience ? options.expectedAudience.replace(/\/$/, '') : undefined,
      maxTokenAge: `${options.maxAgeSeconds ?? 60}s`,
      clockTolerance: 10
    });

    if (payload.action !== 'dashboard_login' || !payload.sub || !payload.jti) {
      return { valid: false, error: 'Dashboard ticket missing required claims.' };
    }

    return {
      valid: true,
      email: payload.sub,
      serverUrl:
        typeof payload.aud === 'string' ? payload.aud : Array.isArray(payload.aud) ? payload.aud[0] : undefined,
      publicKeyJwk: { ...publicKeyJwk, kid },
      kid,
      jti: payload.jti,
      exp: payload.exp
    };
  } catch (err: unknown) {
    return { valid: false, error: (err as Error)?.message || 'Invalid dashboard ticket.' };
  }
}

export async function verifyOidcJwtWithJwks(
  jwt: string,
  options: {
    jwksUri?: string;
    localJwks?: JSONWebKeySet;
    issuer?: string;
    audience?: string | string[];
  }
): Promise<OidcVerificationResult> {
  try {
    if (!options.jwksUri && !options.localJwks) {
      return { valid: false, error: 'Either jwksUri or localJwks is required for OIDC verification.' };
    }
    const keySet = options.localJwks
      ? createLocalJWKSet(options.localJwks)
      : createRemoteJWKSet(new URL(options.jwksUri!));

    const { payload } = await jwtVerify(jwt, keySet, {
      issuer: options.issuer,
      audience: options.audience
    });

    return { valid: true, payload: payload as Record<string, unknown> };
  } catch (err: unknown) {
    return { valid: false, error: (err as Error)?.message || 'OIDC JWT verification failed.' };
  }
}
