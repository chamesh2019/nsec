import { calculateJwkThumbprint, exportJWK, generateKeyPair, type JWK } from 'jose';
import { InvalidKeyError } from './errors.js';
import type { JsonWebKeyPair, PrincipalKeyBundle } from './types.js';

export function assertPublicJwk(jwk: JWK, expectedCrv?: 'Ed25519' | 'X25519'): void {
  if (!jwk || typeof jwk !== 'object' || typeof jwk.kty !== 'string') {
    throw new InvalidKeyError('Expected a valid JWK object with a "kty" field.');
  }
  if ('d' in jwk && jwk.d !== undefined) {
    throw new InvalidKeyError('Private JWK parameter "d" is not allowed where a public JWK is expected.');
  }
  if (expectedCrv && (jwk.kty !== 'OKP' || jwk.crv !== expectedCrv)) {
    throw new InvalidKeyError(`Expected OKP/${expectedCrv} public JWK, got ${jwk.kty}/${String(jwk.crv)}.`);
  }
}

export function stripPrivateJwkFields(jwk: JWK): JWK {
  const { d: _d, p: _p, q: _q, dp: _dp, dq: _dq, qi: _qi, oth: _oth, ...publicOnly } = jwk;
  return publicOnly;
}

export async function computeJwkThumbprint(jwk: JWK): Promise<string> {
  if (!jwk || typeof jwk !== 'object' || typeof jwk.kty !== 'string') {
    throw new InvalidKeyError('Valid JWK required to compute thumbprint.');
  }
  return calculateJwkThumbprint(jwk, 'sha256');
}

export async function formatKeyFingerprint(jwk: JWK): Promise<string> {
  const thumb = await computeJwkThumbprint(jwk);
  const short = thumb.slice(0, 16);
  return short.match(/.{1,4}/g)?.join(':') || short;
}

export async function generateSigningKeyPair(): Promise<JsonWebKeyPair> {
  const { publicKey, privateKey } = await generateKeyPair('EdDSA', {
    crv: 'Ed25519',
    extractable: true
  });
  const publicKeyJwk = await exportJWK(publicKey);
  const privateKeyJwk = await exportJWK(privateKey);
  const kid = await calculateJwkThumbprint(publicKeyJwk, 'sha256');

  publicKeyJwk.alg = 'EdDSA';
  publicKeyJwk.use = 'sig';
  publicKeyJwk.kid = kid;

  privateKeyJwk.alg = 'EdDSA';
  privateKeyJwk.use = 'sig';
  privateKeyJwk.kid = kid;

  return { publicKeyJwk, privateKeyJwk, kid };
}

export async function generateEncryptionKeyPair(): Promise<JsonWebKeyPair> {
  const { publicKey, privateKey } = await generateKeyPair('ECDH-ES+A256KW', {
    crv: 'X25519',
    extractable: true
  });
  const publicKeyJwk = await exportJWK(publicKey);
  const privateKeyJwk = await exportJWK(privateKey);
  const kid = await calculateJwkThumbprint(publicKeyJwk, 'sha256');

  publicKeyJwk.alg = 'ECDH-ES+A256KW';
  publicKeyJwk.use = 'enc';
  publicKeyJwk.kid = kid;

  privateKeyJwk.alg = 'ECDH-ES+A256KW';
  privateKeyJwk.use = 'enc';
  privateKeyJwk.kid = kid;

  return { publicKeyJwk, privateKeyJwk, kid };
}

export async function generatePrincipalKeyBundle(): Promise<PrincipalKeyBundle> {
  const [signing, encryption] = await Promise.all([generateSigningKeyPair(), generateEncryptionKeyPair()]);
  return { signing, encryption };
}
