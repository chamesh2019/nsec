import { CompactEncrypt, compactDecrypt, exportJWK, generateSecret, importJWK, type JWK } from 'jose';
import { DecryptionError, InvalidKeyError } from './errors.js';
import { assertPublicJwk, computeJwkThumbprint } from './keys.js';
import { blake2bHashHex, generateId, randomUrlSafeToken } from './sodium.js';
import type {
  EncryptedSecretsEnvelope,
  ParsedSplitServiceToken,
  SplitServiceToken,
  WrappedProjectKey
} from './types.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const SECRETS_JWE_TYP = 'nsec-secrets+jwe';
const KEYWRAP_JWE_TYP = 'nsec-keywrap+jwe';
const TOKENWRAP_JWE_TYP = 'nsec-tokenwrap+jwe';
const SPLIT_TOKEN_PREFIX = 'nst_';

export async function generateProjectMasterKey(): Promise<JWK> {
  const key = await generateSecret('A256GCM', { extractable: true });
  const jwk = await exportJWK(key);
  jwk.alg = 'A256GCM';
  jwk.use = 'enc';
  return jwk;
}

export async function encryptSecretsPayload(
  secrets: Record<string, string>,
  projectKeyJwk: JWK,
  version = 1
): Promise<EncryptedSecretsEnvelope> {
  if (!projectKeyJwk || projectKeyJwk.kty !== 'oct' || !projectKeyJwk.k) {
    throw new InvalidKeyError('Project master key must be a symmetric "oct" JWK.');
  }
  const key = await importJWK(projectKeyJwk, 'A256GCM');
  const plaintext = encoder.encode(JSON.stringify(secrets));
  const jwe = await new CompactEncrypt(plaintext)
    .setProtectedHeader({
      alg: 'dir',
      enc: 'A256GCM',
      typ: SECRETS_JWE_TYP,
      cty: 'application/json'
    })
    .encrypt(key);

  return { jwe, version };
}

export async function decryptSecretsPayload(
  envelope: EncryptedSecretsEnvelope | string,
  projectKeyJwk: JWK
): Promise<Record<string, string>> {
  const jwe = typeof envelope === 'string' ? envelope : envelope?.jwe;
  if (!jwe) {
    throw new DecryptionError('Missing JWE secrets envelope.');
  }
  if (!projectKeyJwk || projectKeyJwk.kty !== 'oct' || !projectKeyJwk.k) {
    throw new InvalidKeyError('Project master key must be a symmetric "oct" JWK.');
  }
  try {
    const key = await importJWK(projectKeyJwk, 'A256GCM');
    const { plaintext, protectedHeader } = await compactDecrypt(jwe, key, {
      keyManagementAlgorithms: ['dir'],
      contentEncryptionAlgorithms: ['A256GCM']
    });
    if (protectedHeader.typ !== SECRETS_JWE_TYP) {
      throw new DecryptionError(`Unexpected JWE type header: ${String(protectedHeader.typ)}`);
    }
    return JSON.parse(decoder.decode(plaintext)) as Record<string, string>;
  } catch (err: unknown) {
    if (err instanceof DecryptionError) throw err;
    throw new DecryptionError((err as Error)?.message || 'Failed to decrypt secrets envelope.');
  }
}

export async function wrapProjectKeyForRecipient(
  projectKeyJwk: JWK,
  recipientEncryptionPublicJwk: JWK
): Promise<WrappedProjectKey> {
  if (!projectKeyJwk || projectKeyJwk.kty !== 'oct' || !projectKeyJwk.k) {
    throw new InvalidKeyError('Project master key must be a symmetric "oct" JWK.');
  }
  assertPublicJwk(recipientEncryptionPublicJwk, 'X25519');
  const kid = recipientEncryptionPublicJwk.kid || (await computeJwkThumbprint(recipientEncryptionPublicJwk));
  const recipientKey = await importJWK(recipientEncryptionPublicJwk, 'ECDH-ES+A256KW');
  const payload = encoder.encode(JSON.stringify(projectKeyJwk));

  const jwe = await new CompactEncrypt(payload)
    .setProtectedHeader({
      alg: 'ECDH-ES+A256KW',
      enc: 'A256GCM',
      typ: KEYWRAP_JWE_TYP,
      kid
    })
    .encrypt(recipientKey);

  return {
    jwe,
    alg: 'ECDH-ES+A256KW',
    kid
  };
}

export async function unwrapProjectKeyWithPrivateKey(
  wrapped: WrappedProjectKey | string,
  recipientEncryptionPrivateJwk: JWK
): Promise<JWK> {
  const jwe = typeof wrapped === 'string' ? wrapped : wrapped?.jwe;
  if (!jwe) {
    throw new InvalidKeyError('Wrapped project key JWE is required.');
  }
  if (
    !recipientEncryptionPrivateJwk ||
    recipientEncryptionPrivateJwk.kty !== 'OKP' ||
    recipientEncryptionPrivateJwk.crv !== 'X25519' ||
    !recipientEncryptionPrivateJwk.d
  ) {
    throw new InvalidKeyError('Recipient private key must be an X25519 private JWK.');
  }
  try {
    const privateKey = await importJWK(recipientEncryptionPrivateJwk, 'ECDH-ES+A256KW');
    const { plaintext, protectedHeader } = await compactDecrypt(jwe, privateKey, {
      keyManagementAlgorithms: ['ECDH-ES+A256KW'],
      contentEncryptionAlgorithms: ['A256GCM']
    });
    if (protectedHeader.typ !== KEYWRAP_JWE_TYP) {
      throw new DecryptionError(`Unexpected wrapped key JWE type: ${String(protectedHeader.typ)}`);
    }
    const projectKeyJwk = JSON.parse(decoder.decode(plaintext)) as JWK;
    if (!projectKeyJwk || projectKeyJwk.kty !== 'oct' || !projectKeyJwk.k) {
      throw new DecryptionError('Unwrapped payload is not a valid symmetric JWK.');
    }
    return projectKeyJwk;
  } catch (err: unknown) {
    if (err instanceof DecryptionError) throw err;
    throw new DecryptionError((err as Error)?.message || 'Failed to unwrap project key.');
  }
}

export async function createSplitServiceToken(projectKeyJwk: JWK): Promise<SplitServiceToken> {
  if (!projectKeyJwk || projectKeyJwk.kty !== 'oct' || !projectKeyJwk.k) {
    throw new InvalidKeyError('Project master key must be a symmetric "oct" JWK.');
  }
  const tokenId = generateId('tok', 16);
  const authSecret = await randomUrlSafeToken(32);
  const authBearer = `${SPLIT_TOKEN_PREFIX}${tokenId}_${authSecret}`;
  const authHash = await blake2bHashHex(authBearer);

  const wrapKey = await generateSecret('A256KW', { extractable: true });
  const wrapKeyJwk = await exportJWK(wrapKey);
  wrapKeyJwk.alg = 'A256KW';
  wrapKeyJwk.use = 'enc';
  if (!wrapKeyJwk.k) {
    throw new InvalidKeyError('Failed to export generated wrap key.');
  }

  const jwe = await new CompactEncrypt(encoder.encode(JSON.stringify(projectKeyJwk)))
    .setProtectedHeader({
      alg: 'A256KW',
      enc: 'A256GCM',
      typ: TOKENWRAP_JWE_TYP,
      kid: tokenId
    })
    .encrypt(wrapKey);

  const fullToken = `${authBearer}.${wrapKeyJwk.k}`;
  const wrappedProjectKey: WrappedProjectKey = {
    jwe,
    alg: 'A256KW',
    kid: tokenId
  };

  return {
    tokenId,
    fullToken,
    authBearer,
    authHash,
    wrapKeyJwk,
    wrappedProjectKey
  };
}

export function parseSplitServiceToken(fullToken: string): ParsedSplitServiceToken {
  if (!fullToken || typeof fullToken !== 'string') {
    throw new InvalidKeyError('Service token must be a non-empty string.');
  }
  const trimmed = fullToken.trim();
  if (!trimmed.startsWith(SPLIT_TOKEN_PREFIX)) {
    throw new InvalidKeyError('Invalid service token prefix (expected "nst_").');
  }
  const dotIndex = trimmed.indexOf('.');
  if (dotIndex <= SPLIT_TOKEN_PREFIX.length || dotIndex === trimmed.length - 1) {
    throw new InvalidKeyError('Malformed split service token (expected "nst_<id>_<secret>.<wrapKey>").');
  }
  const authBearer = trimmed.slice(0, dotIndex);
  const wrapKeyB64 = trimmed.slice(dotIndex + 1);
  if (wrapKeyB64.includes('.')) {
    throw new InvalidKeyError('Malformed split service token: unexpected extra "." separator.');
  }

  const withoutPrefix = authBearer.slice(SPLIT_TOKEN_PREFIX.length);
  // Format: tok_<16-char nanoid>_<authSecret>
  const secondUnderscore = withoutPrefix.indexOf('_', withoutPrefix.indexOf('_') + 1);
  if (!withoutPrefix.startsWith('tok_') || secondUnderscore <= 4 || secondUnderscore >= withoutPrefix.length - 1) {
    throw new InvalidKeyError('Malformed service token identifier.');
  }
  const tokenId = withoutPrefix.slice(0, secondUnderscore);

  const wrapKeyJwk: JWK = {
    kty: 'oct',
    k: wrapKeyB64,
    alg: 'A256KW',
    use: 'enc'
  };

  return {
    tokenId,
    authBearer,
    wrapKeyJwk
  };
}

export async function unwrapProjectKeyWithServiceToken(
  wrapped: WrappedProjectKey | string,
  wrapKeyJwk: JWK
): Promise<JWK> {
  const jwe = typeof wrapped === 'string' ? wrapped : wrapped?.jwe;
  if (!jwe) {
    throw new InvalidKeyError('Wrapped project key JWE is required.');
  }
  if (!wrapKeyJwk || wrapKeyJwk.kty !== 'oct' || !wrapKeyJwk.k) {
    throw new InvalidKeyError('Service token wrap key must be a symmetric "oct" JWK.');
  }
  try {
    const key = await importJWK(wrapKeyJwk, 'A256KW');
    const { plaintext, protectedHeader } = await compactDecrypt(jwe, key, {
      keyManagementAlgorithms: ['A256KW'],
      contentEncryptionAlgorithms: ['A256GCM']
    });
    if (protectedHeader.typ !== TOKENWRAP_JWE_TYP) {
      throw new DecryptionError(`Unexpected token-wrapped key JWE type: ${String(protectedHeader.typ)}`);
    }
    const projectKeyJwk = JSON.parse(decoder.decode(plaintext)) as JWK;
    if (!projectKeyJwk || projectKeyJwk.kty !== 'oct' || !projectKeyJwk.k) {
      throw new DecryptionError('Unwrapped payload is not a valid symmetric JWK.');
    }
    return projectKeyJwk;
  } catch (err: unknown) {
    if (err instanceof DecryptionError) throw err;
    throw new DecryptionError((err as Error)?.message || 'Failed to unwrap project key with service token.');
  }
}
