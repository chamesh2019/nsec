import _sodium from 'libsodium-wrappers-sumo';
import { customAlphabet } from 'nanoid';
import { DecryptionError, InvalidKeyError } from './errors.js';

export type Sodium = typeof _sodium;

let sodiumInstance: Sodium | null = null;

export async function getSodium(): Promise<Sodium> {
  if (sodiumInstance) return sodiumInstance;
  const candidate = (_sodium as unknown as { default?: Sodium }).default ?? _sodium;
  await candidate.ready;
  sodiumInstance = candidate;
  return candidate;
}

const urlSafeId = customAlphabet('0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-', 16);

export function generateId(prefix: string, size = 16): string {
  if (size === 16) return `${prefix}_${urlSafeId()}`;
  return `${prefix}_${urlSafeId(size)}`;
}

export async function randomUrlSafeToken(byteLength = 32): Promise<string> {
  const sodium = await getSodium();
  const bytes = sodium.randombytes_buf(byteLength);
  return sodium.to_base64(bytes, sodium.base64_variants.URLSAFE_NO_PADDING);
}

export async function blake2bHashHex(input: string | Uint8Array): Promise<string> {
  const sodium = await getSodium();
  const digest = sodium.crypto_generichash(32, input, null);
  return sodium.to_hex(digest);
}

export async function constantTimeEqual(a: string, b: string): Promise<boolean> {
  const sodium = await getSodium();
  const digestA = sodium.crypto_generichash(32, a, null);
  const digestB = sodium.crypto_generichash(32, b, null);
  return sodium.memcmp(digestA, digestB) && a.length === b.length;
}

export async function toBase64Url(input: string | Uint8Array): Promise<string> {
  const sodium = await getSodium();
  return sodium.to_base64(input, sodium.base64_variants.URLSAFE_NO_PADDING);
}

export async function fromBase64Url(input: string): Promise<Uint8Array> {
  const sodium = await getSodium();
  return sodium.from_base64(input, sodium.base64_variants.URLSAFE_NO_PADDING);
}

interface PassphraseEncryptedBundle {
  v: 1;
  alg: 'argon2id+xsalsa20poly1305';
  salt: string;
  nonce: string;
  ciphertext: string;
}

export async function encryptWithPassphrase(plaintext: string, passphrase: string): Promise<string> {
  if (!passphrase) {
    throw new InvalidKeyError('Passphrase cannot be empty.');
  }
  const sodium = await getSodium();
  const salt = sodium.randombytes_buf(sodium.crypto_pwhash_SALTBYTES);
  const key = sodium.crypto_pwhash(
    sodium.crypto_secretbox_KEYBYTES,
    passphrase,
    salt,
    sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE,
    sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE,
    sodium.crypto_pwhash_ALG_ARGON2ID13
  );
  const nonce = sodium.randombytes_buf(sodium.crypto_secretbox_NONCEBYTES);
  const ciphertext = sodium.crypto_secretbox_easy(plaintext, nonce, key);

  const bundle: PassphraseEncryptedBundle = {
    v: 1,
    alg: 'argon2id+xsalsa20poly1305',
    salt: sodium.to_base64(salt, sodium.base64_variants.URLSAFE_NO_PADDING),
    nonce: sodium.to_base64(nonce, sodium.base64_variants.URLSAFE_NO_PADDING),
    ciphertext: sodium.to_base64(ciphertext, sodium.base64_variants.URLSAFE_NO_PADDING)
  };
  return JSON.stringify(bundle);
}

export async function decryptWithPassphrase(bundleJson: string, passphrase: string): Promise<string> {
  if (!passphrase) {
    throw new InvalidKeyError('Passphrase cannot be empty.');
  }
  let bundle: PassphraseEncryptedBundle;
  try {
    bundle = JSON.parse(bundleJson) as PassphraseEncryptedBundle;
  } catch {
    throw new DecryptionError('Malformed encrypted credential bundle JSON.');
  }
  if (
    bundle?.v !== 1 ||
    bundle.alg !== 'argon2id+xsalsa20poly1305' ||
    !bundle.salt ||
    !bundle.nonce ||
    !bundle.ciphertext
  ) {
    throw new DecryptionError('Unsupported or incomplete encrypted credential bundle.');
  }

  try {
    const sodium = await getSodium();
    const salt = sodium.from_base64(bundle.salt, sodium.base64_variants.URLSAFE_NO_PADDING);
    const nonce = sodium.from_base64(bundle.nonce, sodium.base64_variants.URLSAFE_NO_PADDING);
    const ciphertext = sodium.from_base64(bundle.ciphertext, sodium.base64_variants.URLSAFE_NO_PADDING);
    const key = sodium.crypto_pwhash(
      sodium.crypto_secretbox_KEYBYTES,
      passphrase,
      salt,
      sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE,
      sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE,
      sodium.crypto_pwhash_ALG_ARGON2ID13
    );
    const plaintextBytes = sodium.crypto_secretbox_open_easy(ciphertext, nonce, key);
    return sodium.to_string(plaintextBytes);
  } catch {
    throw new DecryptionError('Invalid passphrase or corrupted encrypted credential store.');
  }
}

export function isPassphraseEncryptedBundle(raw: string): boolean {
  try {
    const parsed = JSON.parse(raw) as Partial<PassphraseEncryptedBundle>;
    return parsed?.v === 1 && parsed?.alg === 'argon2id+xsalsa20poly1305' && typeof parsed.ciphertext === 'string';
  } catch {
    return false;
  }
}
