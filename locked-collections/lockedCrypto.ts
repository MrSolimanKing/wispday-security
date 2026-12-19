/**
 * Locked Collections – real encryption (phase 1: keys + field format, no wiring yet).
 * Design: WISPDAY_LOCKED_COLLECTIONS_ENCRYPTION.md
 *
 *   KEK   = HKDF-SHA256(Argon2id(64 MiB, t3) or PBKDF2-SHA256 600k (NFC password, salt) ‖ accountKey,
 *                       salt "wispday-locked|kek|<gen>", info "wispday-locked|kek|v1")
 *   LK    = 32 random bytes per generation, stored only as AES-256-GCM(KEK, LK)
 *   field = "WLC1~<gen>~<iv>:<tag>:<ct>"  (AES-256-GCM, AAD binds gen, item id and field name)
 *
 * The field format keeps three ':' parts on purpose: older app versions (JS and the native mirror)
 * then show "Unreadable" and their edit screen refuses to save it, so they can never overwrite it.
 */
import { Buffer } from 'buffer';

export type LockedCryptoLike = {
  hkdfSync: (digest: string, ikm: any, salt: any, info: any, keylen: number) => any;
  createCipheriv: (alg: string, key: any, iv: any) => any;
  createDecipheriv: (alg: string, key: any, iv: any) => any;
  randomBytes: (n: number) => any;
  pbkdf2: (password: any, salt: any, iterations: number, keylen: number, digest: string, cb: (err: any, key: any) => void) => void;
  /** react-native-quick-crypto >= 1.1 (OpenSSL 3.2+). Optional: checked by `argon2SelfTest` before use. */
  argon2?: (algorithm: string, params: { message: any; nonce: any; parallelism: number; tagLength: number; memory: number; passes: number; secret?: any; associatedData?: any }, cb: (err: any, out: any) => void) => void;
};

/** How the password is stretched. Recorded in the wrap, so it can change later without breaking anything. */
export type LockedKdf =
  | { alg: 'argon2id'; m: number; t: number; p: number }   // m in KiB
  | { alg: 'pbkdf2'; iter: number }
  /** "Use Face ID / Passcode" mode: no password; the key is protected by the account key only
   *  (opens on every device of the account after the device's own Face ID / passcode check). */
  | { alg: 'account' };

export type LockedMode = 'password' | 'device';
export const lockedModeOf = (w: { kdf: LockedKdf }): LockedMode => (w.kdf.alg === 'account' ? 'device' : 'password');

/** 64 MiB, 3 passes: each guess needs 64 MiB of memory, which slows graphics-card cracking a lot. */
export const LOCKED_ARGON2: LockedKdf = { alg: 'argon2id', m: 65536, t: 3, p: 1 };
const ARGON2_LIMITS = { mMin: 19456, mMax: 1048576, tMin: 2, tMax: 10, pMax: 4 };

export const LOCKED_FIELD_PREFIX = 'WLC1~';
export const LOCKED_PASSWORD_MIN = 8;
export const LOCKED_PASSWORD_MAX = 128;
export const LOCKED_PBKDF2_ITERATIONS = 600_000;
export const LOCKED_PBKDF2_MIN_ITERATIONS = 310_000;
export const LOCKED_PBKDF2_MAX_ITERATIONS = 5_000_000;
const KEY_BYTES = 32;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const VERIFIER_BYTES = 16;
const FIELD_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,40}$/;

const buf = (x: any): Buffer => (Buffer.isBuffer(x) ? x : Buffer.from(x));
const utf8 = (s: string) => Buffer.from(s, 'utf8');

/** Synced (inside the encrypted collection meta). Never contains the password, KEK or LK. */
export interface LockedKeyWrap {
  v: 1;
  gen: number;
  salt: string;      // base64
  kdf: LockedKdf;
  /** Wrap version: +1 on every Change Password, so the newest wrap always wins (see lockedKeyring.ts). */
  wv: number;
  /** ms timestamp of that change (tie-break only). */
  at: number;
  /** Password hint (password mode only; max 60 chars). Not secret, but stored inside the encrypted collection meta. */
  hint?: string | null;
  wrapped: string;   // base64: iv ‖ ct ‖ tag
  verifier: string;  // base64
}

export class LockedPasswordError extends Error {
  constructor(public code: 'too_short' | 'too_long' | 'mismatch' | 'empty') { super(code); this.name = 'LockedPasswordError'; }
}

export function normalizeLockedPassword(password: string): string {
  return String(password ?? '').normalize('NFC');
}

/** Returns an error code for a new password, or null when it is acceptable. */
export function checkNewLockedPassword(password: string, verify: string): LockedPasswordError['code'] | null {
  const p = normalizeLockedPassword(password);
  if (!p) return 'empty';
  if ([...p].length < LOCKED_PASSWORD_MIN) return 'too_short';
  if ([...p].length > LOCKED_PASSWORD_MAX) return 'too_long';
  if (p !== normalizeLockedPassword(verify)) return 'mismatch';
  return null;
}

/** True when the hint gives the password away (contains it, case-insensitive). */
export function hintRevealsPassword(hint: string | null | undefined, password: string): boolean {
  const h = String(hint ?? '').normalize('NFC').toLowerCase().replace(/\s+/g, '');
  const p = normalizeLockedPassword(password).toLowerCase().replace(/\s+/g, '');
  return !!h && !!p && h.includes(p);
}

export const LOCKED_HINT_MAX = 60;
export function cleanHint(raw: string | null | undefined): string | null {
  if (typeof raw !== 'string') return null;
  const t = raw.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s{2,}/g, ' ').trim();
  return t ? [...t].slice(0, LOCKED_HINT_MAX).join('') : null;
}

function checkGen(gen: number) {
  if (!Number.isInteger(gen) || gen < 1 || gen > 1_000_000) throw new Error('bad generation');
}

export function checkLockedKdf(kdf: LockedKdf): void {
  if (kdf?.alg === 'account') return;
  if (kdf?.alg === 'pbkdf2') {
    if (!Number.isInteger(kdf.iter) || kdf.iter < LOCKED_PBKDF2_MIN_ITERATIONS || kdf.iter > LOCKED_PBKDF2_MAX_ITERATIONS) throw new Error('bad iterations');
    return;
  }
  if (kdf?.alg === 'argon2id') {
    const L = ARGON2_LIMITS;
    if (!Number.isInteger(kdf.m) || kdf.m < L.mMin || kdf.m > L.mMax) throw new Error('bad argon2 memory');
    if (!Number.isInteger(kdf.t) || kdf.t < L.tMin || kdf.t > L.tMax) throw new Error('bad argon2 passes');
    if (!Number.isInteger(kdf.p) || kdf.p < 1 || kdf.p > L.pMax) throw new Error('bad argon2 parallelism');
    return;
  }
  throw new Error('unknown kdf');
}

function stretch(c: LockedCryptoLike, pwd: Buffer, salt: Buffer, kdf: LockedKdf): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const done = (err: any, out: any) => (err ? reject(err) : resolve(buf(out)));
    try {
      if (kdf.alg === 'pbkdf2') return c.pbkdf2(pwd, salt, kdf.iter, KEY_BYTES, 'sha256', done);
      if (kdf.alg !== 'argon2id') return reject(new Error('no password stretching for this mode'));
      if (!c.argon2) return reject(new Error('kdf_unavailable'));
      c.argon2('argon2id', { message: pwd, nonce: salt, parallelism: kdf.p, tagLength: KEY_BYTES, memory: kdf.m, passes: kdf.t }, done);
    } catch (e) { reject(e); }
  });
}

export async function deriveLockedKek(
  c: LockedCryptoLike, p: { password: string; salt: Buffer; kdf: LockedKdf; accountKey: Buffer; gen: number },
): Promise<Buffer> {
  checkGen(p.gen);
  checkLockedKdf(p.kdf);
  if (!p.accountKey || p.accountKey.length < 16) throw new Error('missing account key');
  if (p.salt.length !== SALT_BYTES) throw new Error('bad salt');
  if (p.kdf.alg === 'account') {
    return buf(c.hkdfSync('sha256', p.accountKey, utf8(`wispday-locked|kek|${p.gen}`), utf8('wispday-locked|device-kek|v1'), KEY_BYTES));
  }
  const stretched = await stretch(c, utf8(normalizeLockedPassword(p.password)), p.salt, p.kdf);
  try {
    const ikm = Buffer.concat([stretched, p.accountKey]);
    const kek = buf(c.hkdfSync('sha256', ikm, utf8(`wispday-locked|kek|${p.gen}`), utf8('wispday-locked|kek|v1'), KEY_BYTES));
    ikm.fill(0);
    return kek;
  } finally { stretched.fill(0); }
}

/**
 * RFC 9106 §5.3 argon2id test vector. Run once per launch before Argon2 is used, so a device whose
 * crypto library can't do Argon2 correctly falls back to PBKDF2 instead of making a key it can't reopen.
 */
export function argon2SelfTest(c: LockedCryptoLike): Promise<boolean> {
  if (!c.argon2) return Promise.resolve(false);
  const expected = '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659';
  return new Promise(resolve => {
    try {
      c.argon2!('argon2id', {
        message: Buffer.alloc(32, 1), nonce: Buffer.alloc(16, 2), secret: Buffer.alloc(8, 3), associatedData: Buffer.alloc(12, 4),
        parallelism: 4, tagLength: 32, memory: 32, passes: 3,
      }, (err, out) => resolve(!err && buf(out).toString('hex') === expected));
    } catch { resolve(false); }
  });
}

/** The KDF for a NEW password on this device: Argon2id when it passes the self-test, else PBKDF2. */
export async function pickLockedKdf(c: LockedCryptoLike): Promise<LockedKdf> {
  return (await argon2SelfTest(c)) ? LOCKED_ARGON2 : { alg: 'pbkdf2', iter: LOCKED_PBKDF2_ITERATIONS };
}

function verifierOf(c: LockedCryptoLike, lk: Buffer, gen: number): Buffer {
  return buf(c.hkdfSync('sha256', lk, utf8(String(gen)), utf8('wispday-locked|verify|v1'), VERIFIER_BYTES));
}

function fieldKeyOf(c: LockedCryptoLike, lk: Buffer, gen: number): Buffer {
  return buf(c.hkdfSync('sha256', lk, utf8(String(gen)), utf8('wispday-locked|field|v1'), KEY_BYTES));
}

function sealWrap(c: LockedCryptoLike, kek: Buffer, lk: Buffer, gen: number): string {
  const iv = buf(c.randomBytes(IV_BYTES));
  const cipher = c.createCipheriv('aes-256-gcm', kek, iv);
  cipher.setAAD(utf8(`wispday-locked|wrap|v1|${gen}`));
  const ct = Buffer.concat([buf(cipher.update(lk)), buf(cipher.final())]);
  return Buffer.concat([iv, ct, buf(cipher.getAuthTag())]).toString('base64');
}

/** New password + new locked key (first lock, or Reset Password = next generation). */
export async function createLockedKey(
  c: LockedCryptoLike, p: { password: string; accountKey: Buffer; gen: number; kdf: LockedKdf; hint?: string | null },
): Promise<{ lk: Buffer; wrap: LockedKeyWrap }> {
  checkGen(p.gen);
  const lk = buf(c.randomBytes(KEY_BYTES));
  const wrap = await rewrapLockedKey(c, { lk, password: p.password, accountKey: p.accountKey, gen: p.gen, kdf: p.kdf, wv: 1, hint: p.hint });
  return { lk, wrap };
}

/** Change Password: same LK, new salt and wrap. No entry is touched. */
export async function rewrapLockedKey(
  c: LockedCryptoLike, p: { lk: Buffer; password: string; accountKey: Buffer; gen: number; kdf: LockedKdf; wv: number; now?: number; hint?: string | null },
): Promise<LockedKeyWrap> {
  if (!Number.isInteger(p.wv) || p.wv < 1) throw new Error('bad wrap version');
  checkGen(p.gen);
  if (p.lk.length !== KEY_BYTES) throw new Error('bad locked key');
  const salt = buf(c.randomBytes(SALT_BYTES));
  const kek = await deriveLockedKek(c, { password: p.password, salt, kdf: p.kdf, accountKey: p.accountKey, gen: p.gen });
  try {
    return {
      v: 1, gen: p.gen, salt: salt.toString('base64'), kdf: { ...p.kdf }, wv: p.wv, at: p.now ?? Date.now(),
      hint: p.kdf.alg === 'account' ? null : cleanHint(p.hint),
      wrapped: sealWrap(c, kek, p.lk, p.gen),
      verifier: verifierOf(c, p.lk, p.gen).toString('base64'),
    };
  } finally { kek.fill(0); }
}

export function isLockedKeyWrap(x: any): x is LockedKeyWrap {
  return !!x && x.v === 1 && Number.isInteger(x.gen) && x.gen >= 1 && typeof x.salt === 'string'
    && !!x.kdf && typeof x.kdf.alg === 'string' && Number.isInteger(x.wv) && x.wv >= 1
    && typeof x.at === 'number' && typeof x.wrapped === 'string' && typeof x.verifier === 'string';
}

/** Opens the wrap with the password. Returns null for a wrong password (never throws for that). */
export async function openLockedKey(
  c: LockedCryptoLike, p: { wrap: LockedKeyWrap; password: string; accountKey: Buffer },
): Promise<Buffer | null> {
  if (!isLockedKeyWrap(p.wrap)) throw new Error('bad wrap');
  const w = p.wrap;
  const kek = await deriveLockedKek(c, { password: p.password, salt: Buffer.from(w.salt, 'base64'), kdf: w.kdf, accountKey: p.accountKey, gen: w.gen });
  try {
    const raw = Buffer.from(w.wrapped, 'base64');
    if (raw.length !== IV_BYTES + KEY_BYTES + TAG_BYTES) throw new Error('bad wrap');
    const d = c.createDecipheriv('aes-256-gcm', kek, raw.subarray(0, IV_BYTES));
    d.setAAD(utf8(`wispday-locked|wrap|v1|${w.gen}`));
    d.setAuthTag(raw.subarray(raw.length - TAG_BYTES));
    let lk: Buffer;
    try {
      lk = Buffer.concat([buf(d.update(raw.subarray(IV_BYTES, raw.length - TAG_BYTES))), buf(d.final())]);
    } catch { return null; } // wrong password
    if (!verifierOf(c, lk, w.gen).equals(Buffer.from(w.verifier, 'base64'))) { lk.fill(0); return null; }
    return lk;
  } finally { kek.fill(0); }
}

/** True when `lk` is the key this wrap protects (used for keys read back from the Face ID item). */
export function lockedKeyMatches(c: LockedCryptoLike, lk: Buffer, wrap: LockedKeyWrap): boolean {
  if (!isLockedKeyWrap(wrap) || !lk || lk.length !== KEY_BYTES) return false;
  return verifierOf(c, lk, wrap.gen).equals(Buffer.from(wrap.verifier, 'base64'));
}

// ── Field format ──────────────────────────────────────────────────────────────

export function isLockedField(value: unknown): value is string {
  return typeof value === 'string' && value.startsWith(LOCKED_FIELD_PREFIX);
}

/** The generation a locked field needs, or null when it isn't a locked field. */
export function lockedFieldGen(value: unknown): number | null {
  if (!isLockedField(value)) return null;
  const m = /^WLC1~(\d{1,7})~/.exec(value);
  const g = m ? Number(m[1]) : NaN;
  return Number.isInteger(g) && g >= 1 ? g : null;
}

function fieldAad(gen: number, itemId: string, field: string): Buffer {
  return utf8(`wispday-locked|field|v1|${gen}|${itemId}|${field}`);
}

function checkSlot(itemId: string, field: string) {
  if (!itemId || typeof itemId !== 'string' || itemId.length > 200 || itemId.includes('|')) throw new Error('bad item id');
  if (!FIELD_NAME_RE.test(field)) throw new Error('bad field');
}

export function encryptLockedField(
  c: LockedCryptoLike, p: { lk: Buffer; gen: number; itemId: string; field: string; plaintext: string },
): string {
  checkGen(p.gen); checkSlot(p.itemId, p.field);
  const iv = buf(c.randomBytes(IV_BYTES));
  const cipher = c.createCipheriv('aes-256-gcm', fieldKeyOf(c, p.lk, p.gen), iv);
  cipher.setAAD(fieldAad(p.gen, p.itemId, p.field));
  const ct = Buffer.concat([buf(cipher.update(utf8(p.plaintext))), buf(cipher.final())]);
  const tag = buf(cipher.getAuthTag());
  return `${LOCKED_FIELD_PREFIX}${p.gen}~${iv.toString('base64')}:${tag.toString('base64')}:${ct.toString('base64')}`;
}

/** Throws on a wrong key, a moved value or tampering. */
export function decryptLockedField(
  c: LockedCryptoLike, p: { lk: Buffer; itemId: string; field: string; value: string },
): string {
  checkSlot(p.itemId, p.field);
  const gen = lockedFieldGen(p.value);
  if (gen == null) throw new Error('not a locked field');
  const body = p.value.slice(`${LOCKED_FIELD_PREFIX}${gen}~`.length);
  const parts = body.split(':');
  if (parts.length !== 3) throw new Error('corrupted locked field');
  const iv = Buffer.from(parts[0], 'base64');
  const tag = Buffer.from(parts[1], 'base64');
  if (iv.length !== IV_BYTES || tag.length !== TAG_BYTES) throw new Error('corrupted locked field');
  const d = c.createDecipheriv('aes-256-gcm', fieldKeyOf(c, p.lk, gen), iv);
  d.setAAD(fieldAad(gen, p.itemId, p.field));
  d.setAuthTag(tag);
  return Buffer.concat([buf(d.update(Buffer.from(parts[2], 'base64'))), buf(d.final())]).toString('utf8');
}

// ── Media keys (DEKs) ─────────────────────────────────────────────────────────
// A media file keeps its bytes and its own DEK; only the DEK's wrapping changes. Format of
// `encrypted_dek`: "WLC1~<gen>~<ct b64>", `dek_iv`/`dek_tag` base64. EncryptionMiddleware.unwrapDEK
// routes these to the locked-key service (null while the collection is locked).

function dekKeyOf(c: LockedCryptoLike, lk: Buffer, gen: number): Buffer {
  return buf(c.hkdfSync('sha256', lk, utf8(String(gen)), utf8('wispday-locked|dek|v1'), KEY_BYTES));
}

export function wrapDekLocked(c: LockedCryptoLike, p: { lk: Buffer; gen: number; dek: Buffer }): { encrypted_dek: string; dek_iv: string; dek_tag: string } {
  checkGen(p.gen);
  if (!p.dek || p.dek.length < 16 || p.dek.length > 32) throw new Error('bad dek');
  const iv = buf(c.randomBytes(IV_BYTES));
  const cipher = c.createCipheriv('aes-256-gcm', dekKeyOf(c, p.lk, p.gen), iv);
  cipher.setAAD(utf8(`wispday-locked|dek|v1|${p.gen}`));
  const ct = Buffer.concat([buf(cipher.update(p.dek)), buf(cipher.final())]);
  return { encrypted_dek: `${LOCKED_FIELD_PREFIX}${p.gen}~${ct.toString('base64')}`, dek_iv: iv.toString('base64'), dek_tag: buf(cipher.getAuthTag()).toString('base64') };
}

/** Throws on a wrong key or tampering. */
export function unwrapDekLocked(c: LockedCryptoLike, p: { lk: Buffer; encrypted_dek: string; dek_iv: string; dek_tag: string }): Buffer {
  const gen = lockedFieldGen(p.encrypted_dek);
  if (gen == null) throw new Error('not a locked dek');
  const ct = Buffer.from(p.encrypted_dek.slice(`${LOCKED_FIELD_PREFIX}${gen}~`.length), 'base64');
  const iv = Buffer.from(p.dek_iv, 'base64');
  const tag = Buffer.from(p.dek_tag, 'base64');
  if (iv.length !== IV_BYTES || tag.length !== TAG_BYTES) throw new Error('corrupted locked dek');
  const d = c.createDecipheriv('aes-256-gcm', dekKeyOf(c, p.lk, gen), iv);
  d.setAAD(utf8(`wispday-locked|dek|v1|${gen}`));
  d.setAuthTag(tag);
  return Buffer.concat([buf(d.update(ct)), buf(d.final())]);
}

/**
 * Conversion step for one field: encrypt, then prove the result decrypts to the same text before
 * anyone writes it. Returns null when the check fails (the caller leaves the entry untouched).
 */
export function lockFieldVerified(
  c: LockedCryptoLike, p: { lk: Buffer; gen: number; itemId: string; field: string; plaintext: string },
): string | null {
  try {
    const enc = encryptLockedField(c, p);
    return decryptLockedField(c, { lk: p.lk, itemId: p.itemId, field: p.field, value: enc }) === p.plaintext ? enc : null;
  } catch { return null; }
}
