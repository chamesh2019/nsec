import type { JWK } from 'jose';

export type { JSONWebKeySet, JWK } from 'jose';

export interface JsonWebKeyPair {
  publicKeyJwk: JWK;
  privateKeyJwk: JWK;
  kid: string;
}

export interface PrincipalKeyBundle {
  signing: JsonWebKeyPair;
  encryption: JsonWebKeyPair;
}

export interface PublicPrincipalKeys {
  signingKeyJwk: JWK;
  encryptionKeyJwk: JWK;
}

export interface EncryptedSecretsEnvelope {
  jwe: string;
  version: number;
}

export interface WrappedProjectKey {
  jwe: string;
  alg: 'ECDH-ES+A256KW' | 'A256KW';
  kid?: string;
}

export interface SplitServiceToken {
  tokenId: string;
  fullToken: string;
  authBearer: string;
  authHash: string;
  wrapKeyJwk: JWK;
  wrappedProjectKey: WrappedProjectKey;
}

export interface ParsedSplitServiceToken {
  tokenId: string;
  authBearer: string;
  wrapKeyJwk: JWK;
}

export interface ApiRequestJwtVerificationResult {
  valid: boolean;
  publicKeyJwk?: JWK;
  kid?: string;
  jti?: string;
  exp?: number;
  error?: string;
}

export interface DashboardTicketPayload {
  email: string;
  serverUrl: string;
}

export interface DashboardTicketVerificationResult {
  valid: boolean;
  email?: string;
  serverUrl?: string;
  publicKeyJwk?: JWK;
  kid?: string;
  jti?: string;
  exp?: number;
  error?: string;
}

export interface OidcVerificationResult {
  valid: boolean;
  payload?: Record<string, unknown>;
  error?: string;
}
