/**
 * Share as Link — encryption (format "WDS1").
 *
 * A shared entry is a SNAPSHOT encrypted on the phone with its own random key; the server only
 * ever stores ciphertext. Nothing here touches the vault keys.
 *
 *   secret S      32 random bytes, lives only in the link after '#' (browsers never send it)
 *                 and, for the owner, inside the vault (encrypted with the account key).
 *   share key K   HKDF-SHA256(ikm: S [‖ PBKDF2(password)], salt: "wispday-share-key|<id>",
 *                             info: "wispday-share|key|v1") → 32 bytes
 *                 With a password, the link alone AND the password alone are both useless.
 *   file key      HKDF-SHA256(ikm: K, salt: <id>, info: "wispday-share|file|v1|<name>") → 32 bytes
 *   file          "WDS1" ‖ 0x01 ‖ kind ‖ nonce(12) ‖ AES-256-GCM ciphertext ‖ tag(16)
 *                 AAD = "wispday-share|v1|<id>|<version>|<name>|<kind>": a file can't be moved to
 *                 another share, another slot or another version without failing to decrypt.
 *
 * The web viewer (diary_backend/shares/viewer/viewer.js) implements the same with WebCrypto;
 * __tests__/shareCrypto.test.ts writes vectors that the backend's viewer test decrypts.
 * Pure and dependency-injected (react-native-quick-crypto in the app, Node's crypto in tests).
 */
import { Buffer } from 'buffer';

export type ShareCryptoLike = {
  hkdfSync: (digest: string, ikm: any, salt: any, info: any, keylen: number) => any;
  createCipheriv: (alg: string, key: any, iv: any) => any;
  createDecipheriv: (alg: string, key: any, iv: any) => any;
  randomBytes: (n: number) => any;
  pbkdf2: (password: any, salt: any, iterations: number, keylen: number, digest: string, cb: (err: any, key: any) => void) => void;
};

export const SHARE_MAGIC = 'WDS1';
export const SHARE_FORMAT_VERSION = 1;
export const SECRET_BYTES = 32;
export const NONCE_BYTES = 12;
export const TAG_BYTES = 16;
export const HEADER_BYTES = 4 + 1 + 1 + NONCE_BYTES; // 18
export const PASSWORD_SALT_BYTES = 16;
/** OWASP 2023 guidance for PBKDF2-HMAC-SHA256. The viewer refuses anything below MIN. */
export const PBKDF2_ITERATIONS = 600_000;
export const PBKDF2_MIN_ITERATIONS = 310_000;
export const PBKDF2_MAX_ITERATIONS = 5_000_000;

export enum ShareFileKind { Snapshot = 0, Jpeg = 1 }

/** Names of the files in a share: the snapshot, and photos p00…p19. */
export const SHARE_FILE_NAME_RE = /^(snapshot|p[0-9]{2})$/;
export const SHARE_ID_RE = /^[A-Za-z0-9_-]{16,32}$/;
export const photoFileName = (index: number) => `p${String(index).padStart(2, '0')}`;

const buf = (b: any) => Buffer.from(b as any);

export function base64UrlEncode(b: Uint8Array): string {
  return Buffer.from(b).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlDecode(s: string): Buffer {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('bad base64url');
  const pad = s.length % 4 === 2 ? '==' : s.length % 4 === 3 ? '=' : s.length % 4 === 0 ? '' : null;
  if (pad === null) throw new Error('bad base64url length');
  return Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/') + pad, 'base64');
}

export function newShareSecret(c: ShareCryptoLike): Buffer {
  return buf(c.randomBytes(SECRET_BYTES));
}

export function newPasswordSalt(c: ShareCryptoLike): Buffer {
  return buf(c.randomBytes(PASSWORD_SALT_BYTES));
}

/** Passwords are compared as typed, after Unicode NFC (so "é" typed two ways is the same). */
export function normalizeSharePassword(password: string): string {
  return String(password ?? '').normalize('NFC');
}

export function derivePasswordKey(
  c: ShareCryptoLike, password: string, salt: Buffer, iterations: number,
): Promise<Buffer> {
  if (iterations < PBKDF2_MIN_ITERATIONS || iterations > PBKDF2_MAX_ITERATIONS) {
    return Promise.reject(new Error('bad iterations'));
  }
  const pwd = Buffer.from(normalizeSharePassword(password), 'utf8');
  return new Promise((resolve, reject) => {
    c.pbkdf2(pwd, salt, iterations, 32, 'sha256', (err, key) => (err ? reject(err) : resolve(buf(key))));
  });
}

export function deriveShareKey(c: ShareCryptoLike, secret: Buffer, shareId: string, passwordKey?: Buffer | null): Buffer {
  if (secret.length !== SECRET_BYTES) throw new Error('bad share secret');
  if (!SHARE_ID_RE.test(shareId)) throw new Error('bad share id');
  const ikm = passwordKey ? Buffer.concat([secret, passwordKey]) : secret;
  return buf(c.hkdfSync('sha256', ikm, Buffer.from(`wispday-share-key|${shareId}`, 'utf8'),
    Buffer.from('wispday-share|key|v1', 'utf8'), 32));
}

function fileKey(c: ShareCryptoLike, shareKey: Buffer, shareId: string, name: string): Buffer {
  return buf(c.hkdfSync('sha256', shareKey, Buffer.from(shareId, 'utf8'),
    Buffer.from(`wispday-share|file|v1|${name}`, 'utf8'), 32));
}

function aad(shareId: string, version: number, name: string, kind: ShareFileKind): Buffer {
  return Buffer.from(`wispday-share|v1|${shareId}|${version}|${name}|${kind}`, 'utf8');
}

function checkSlot(shareId: string, version: number, name: string) {
  if (!SHARE_ID_RE.test(shareId)) throw new Error('bad share id');
  if (!Number.isInteger(version) || version < 1) throw new Error('bad version');
  if (!SHARE_FILE_NAME_RE.test(name)) throw new Error('bad file name');
}

export function encryptShareFile(
  c: ShareCryptoLike,
  p: { shareKey: Buffer; shareId: string; version: number; name: string; kind: ShareFileKind; plaintext: Buffer },
): Buffer {
  checkSlot(p.shareId, p.version, p.name);
  const nonce = buf(c.randomBytes(NONCE_BYTES));
  const cipher = c.createCipheriv('aes-256-gcm', fileKey(c, p.shareKey, p.shareId, p.name), nonce);
  cipher.setAAD(aad(p.shareId, p.version, p.name, p.kind));
  const body = Buffer.concat([buf(cipher.update(p.plaintext)), buf(cipher.final())]);
  const tag = buf(cipher.getAuthTag());
  const header = Buffer.concat([Buffer.from(SHARE_MAGIC, 'ascii'), Buffer.from([SHARE_FORMAT_VERSION, p.kind]), nonce]);
  return Buffer.concat([header, body, tag]);
}

export function decryptShareFile(
  c: ShareCryptoLike,
  p: { shareKey: Buffer; shareId: string; version: number; name: string; data: Buffer },
): { kind: ShareFileKind; plaintext: Buffer } {
  checkSlot(p.shareId, p.version, p.name);
  const d = p.data;
  if (d.length < HEADER_BYTES + TAG_BYTES || d.subarray(0, 4).toString('ascii') !== SHARE_MAGIC || d[4] !== SHARE_FORMAT_VERSION) {
    throw new Error('not a WDS1 file');
  }
  const kind = d[5] as ShareFileKind;
  if (kind !== ShareFileKind.Snapshot && kind !== ShareFileKind.Jpeg) throw new Error('unknown kind');
  const nonce = d.subarray(6, HEADER_BYTES);
  const tag = d.subarray(d.length - TAG_BYTES);
  const body = d.subarray(HEADER_BYTES, d.length - TAG_BYTES);
  const decipher = c.createDecipheriv('aes-256-gcm', fileKey(c, p.shareKey, p.shareId, p.name), nonce);
  decipher.setAAD(aad(p.shareId, p.version, p.name, kind));
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([buf(decipher.update(body)), buf(decipher.final())]);
  return { kind, plaintext };
}

// ── The snapshot (what the web page shows) ────────────────────────────────────

export interface ShareSnapshotPhoto { name: string; w: number; h: number }
export interface ShareSnapshot {
  v: 1;
  /** When the entry was written (ISO), and the writer's UTC offset in minutes at that moment. */
  date: string;
  tzOffset: number;
  /** Markdown, as written (no place, no weather, no app-internal tokens). */
  text: string;
  mood: number | null;
  photos: ShareSnapshotPhoto[];
  /** When this copy was made (ISO). */
  sharedAt: string;
  /** BCP-47 language of the app when shared (the page's own labels follow the reader's browser). */
  lang: string;
}

export const SNAPSHOT_MAX_TEXT = 200_000;
export const SNAPSHOT_MAX_PHOTOS = 20;

export function encodeSnapshot(s: ShareSnapshot): Buffer {
  return Buffer.from(JSON.stringify(s), 'utf8');
}

/** Strict parse: anything unexpected is dropped, nothing is trusted. */
export function parseSnapshot(raw: Buffer | string): ShareSnapshot {
  const o = JSON.parse(typeof raw === 'string' ? raw : raw.toString('utf8'));
  if (!o || typeof o !== 'object' || o.v !== 1) throw new Error('bad snapshot');
  const photos: ShareSnapshotPhoto[] = Array.isArray(o.photos)
    ? o.photos
        .filter((p: any) => p && typeof p.name === 'string' && /^p[0-9]{2}$/.test(p.name))
        .slice(0, SNAPSHOT_MAX_PHOTOS)
        .map((p: any) => ({ name: p.name, w: Math.max(1, Math.floor(Number(p.w) || 1)), h: Math.max(1, Math.floor(Number(p.h) || 1)) }))
    : [];
  const mood = Number.isInteger(o.mood) && o.mood >= 1 && o.mood <= 6 ? o.mood : null;
  return {
    v: 1,
    date: typeof o.date === 'string' ? o.date.slice(0, 40) : '',
    tzOffset: Number.isFinite(o.tzOffset) ? Math.max(-900, Math.min(900, Math.round(o.tzOffset))) : 0,
    text: typeof o.text === 'string' ? o.text.slice(0, SNAPSHOT_MAX_TEXT) : '',
    mood,
    photos,
    sharedAt: typeof o.sharedAt === 'string' ? o.sharedAt.slice(0, 40) : '',
    lang: typeof o.lang === 'string' ? o.lang.slice(0, 16) : 'en',
  };
}

/** The link: https://wispday.com/s/<id>#<secret>. */
export function shareUrl(origin: string, shareId: string, secret: Buffer): string {
  if (!SHARE_ID_RE.test(shareId)) throw new Error('bad share id');
  return `${origin.replace(/\/+$/, '')}/s/${shareId}#${base64UrlEncode(secret)}`;
}
