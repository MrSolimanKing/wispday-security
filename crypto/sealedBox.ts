/**
 * Sealed box: encrypt something so that ONLY the owner of a private key can open it.
 * Write-only by design – whoever seals can never open again, not even what it sealed itself.
 *
 *   recipient key pair (p, P)      X25519, derived from a seed (never stored)
 *   one-time key pair  (e, E)      fresh for every sealed item, e is thrown away
 *   shared = X25519(e, P) = X25519(p, E)
 *   key    = HKDF-SHA256(ikm: shared, salt: E ‖ P, info: <label>, 32 bytes)
 *   data   = AES-256-GCM(key, nonce: 12 random bytes)   (tag 16 bytes, no AAD)
 *
 * Used by: Share to Wispday (the write-only inbox, ios/WispdayShare/ShareCrypto.swift seals,
 * the app opens). Meant to be reused later for shared journals (wrapping a collection key for a
 * member's identity key) with a different label.
 *
 * Pure and dependency-injected: pass a Node-compatible crypto (react-native-quick-crypto in the
 * app, Node's `crypto` in tests). Keys are imported/exported through fixed DER prefixes, which
 * both support. Reference vectors: __tests__/makeSealedBoxVectors.py (Python `cryptography`).
 */
import { Buffer } from 'buffer';

/** The subset of Node's crypto API this needs. */
export type CryptoLike = {
  createPrivateKey: (input: any) => any;
  createPublicKey: (input: any) => any;
  diffieHellman: (options: { privateKey: any; publicKey: any }) => any;
  hkdfSync: (digest: string, ikm: any, salt: any, info: any, keylen: number) => any;
  createCipheriv: (alg: string, key: any, iv: any) => any;
  createDecipheriv: (alg: string, key: any, iv: any) => any;
  randomBytes: (n: number) => any;
};

// X25519 DER wrappers (RFC 8410): PKCS#8 private key and SPKI public key around the raw 32 bytes.
const PKCS8_X25519_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');
const SPKI_X25519_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');

export const KEY_BYTES = 32;
export const NONCE_BYTES = 12;
export const TAG_BYTES = 16;

const buf = (b: any) => Buffer.from(b as any);

export type X25519KeyPair = { privateKey: any; publicKeyRaw: Buffer };

/** HKDF-SHA256 → 32 bytes. */
export function hkdf32(c: CryptoLike, ikm: Buffer, salt: Buffer, info: string): Buffer {
  return buf(c.hkdfSync('sha256', ikm, salt, Buffer.from(info, 'utf8'), KEY_BYTES));
}

/** Private key object from 32 raw bytes (X25519 clamps them itself). */
export function privateKeyFromRaw(c: CryptoLike, raw32: Buffer): any {
  if (raw32.length !== KEY_BYTES) throw new Error('X25519 private key must be 32 bytes');
  return c.createPrivateKey({ key: Buffer.concat([PKCS8_X25519_PREFIX, raw32]), format: 'der', type: 'pkcs8' });
}

/** Public key object from 32 raw bytes. */
export function publicKeyFromRaw(c: CryptoLike, raw32: Buffer): any {
  if (raw32.length !== KEY_BYTES) throw new Error('X25519 public key must be 32 bytes');
  return c.createPublicKey({ key: Buffer.concat([SPKI_X25519_PREFIX, raw32]), format: 'der', type: 'spki' });
}

/** The raw 32 bytes of a public key object. */
export function publicKeyRaw(c: CryptoLike, publicKey: any): Buffer {
  const der = buf(publicKey.export({ type: 'spki', format: 'der' }));
  if (der.length !== SPKI_X25519_PREFIX.length + KEY_BYTES) throw new Error('unexpected X25519 public key');
  return der.subarray(der.length - KEY_BYTES);
}

/**
 * The recipient key pair, derived from secret key material with a label
 * (e.g. master key + "wispday-share-inbox-v1/key"). Same input → same key pair on every device.
 */
export function keyPairFromSecret(c: CryptoLike, secret: Buffer, label: string): X25519KeyPair {
  const seed = hkdf32(c, secret, Buffer.alloc(0), label);
  try {
    return keyPairFromSeed(c, seed);
  } finally {
    seed.fill(0);
  }
}

/** The key pair for an already-derived 32-byte seed (e.g. EncryptionService.deriveSecret(label)). */
export function keyPairFromSeed(c: CryptoLike, seed32: Buffer): X25519KeyPair {
  const privateKey = privateKeyFromRaw(c, seed32);
  return { privateKey, publicKeyRaw: publicFromPrivate(c, privateKey) };
}

// X25519 base point u = 9 (RFC 7748).
const X25519_BASE_POINT = (() => { const b = Buffer.alloc(KEY_BYTES); b[0] = 9; return b; })();

/**
 * The raw public key of a private key, computed as X25519(private, 9) – the definition of an
 * X25519 public key. Deliberately NOT createPublicKey(privateKey).export(): on the device
 * react-native-quick-crypto returned different bytes there (self-test, 1 Dec 2026), while its
 * X25519 key agreement matches Node / Python / CryptoKit.
 */
export function publicFromPrivate(c: CryptoLike, privateKey: any): Buffer {
  const out = buf(c.diffieHellman({ privateKey, publicKey: publicKeyFromRaw(c, X25519_BASE_POINT) }));
  if (out.length !== KEY_BYTES) throw new Error('unexpected X25519 public key length');
  return out;
}

/** SPKI DER (base64) of a raw public key – the format the server stores for the identity key. */
export function spkiFromRaw(raw32: Buffer): Buffer {
  return Buffer.concat([SPKI_X25519_PREFIX, raw32]);
}

export type SealedHeader = { ephemeralPublic: Buffer; recipientPublic: Buffer };

/** The symmetric key both sides agree on (recipient side: own private key + sender's E). */
export function openKey(c: CryptoLike, recipient: X25519KeyPair, ephemeralPublic: Buffer, label: string): Buffer {
  const shared = buf(c.diffieHellman({ privateKey: recipient.privateKey, publicKey: publicKeyFromRaw(c, ephemeralPublic) }));
  try {
    return hkdf32(c, shared, Buffer.concat([ephemeralPublic, recipient.publicKeyRaw]), label);
  } finally {
    shared.fill(0);
  }
}

/** Sender side (JS): a fresh one-time key pair and the symmetric key for `recipientPublic`. */
export function sealKey(
  c: CryptoLike,
  recipientPublic: Buffer,
  label: string,
  ephemeralSeedForTests?: Buffer,
): { key: Buffer; ephemeralPublic: Buffer } {
  const eSeed = ephemeralSeedForTests ? Buffer.from(ephemeralSeedForTests) : buf(c.randomBytes(KEY_BYTES));
  try {
    const e = privateKeyFromRaw(c, eSeed);
    const ephemeralPublic = publicFromPrivate(c, e);
    const shared = buf(c.diffieHellman({ privateKey: e, publicKey: publicKeyFromRaw(c, recipientPublic) }));
    try {
      return { key: hkdf32(c, shared, Buffer.concat([ephemeralPublic, recipientPublic]), label), ephemeralPublic };
    } finally {
      shared.fill(0);
    }
  } finally {
    eSeed.fill(0); // the one-time private key is gone: the sender can't open what it sealed
  }
}

/** AES-256-GCM encrypt (nonce random unless given for tests). */
export function aesGcmEncrypt(c: CryptoLike, key: Buffer, plaintext: Buffer, nonceForTests?: Buffer) {
  const nonce = nonceForTests ? Buffer.from(nonceForTests) : buf(c.randomBytes(NONCE_BYTES));
  const cipher = c.createCipheriv('aes-256-gcm', key, nonce);
  const ciphertext = Buffer.concat([buf(cipher.update(plaintext)), buf(cipher.final())]);
  const tag = buf(cipher.getAuthTag());
  return { nonce, ciphertext, tag };
}

/** AES-256-GCM decrypt; throws if anything was changed (wrong key, tampered data, wrong tag). */
export function aesGcmDecrypt(c: CryptoLike, key: Buffer, nonce: Buffer, ciphertext: Buffer, tag: Buffer): Buffer {
  if (nonce.length !== NONCE_BYTES || tag.length !== TAG_BYTES) throw new Error('bad nonce or tag length');
  const decipher = c.createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAuthTag(tag);
  return Buffer.concat([buf(decipher.update(ciphertext)), buf(decipher.final())]);
}
