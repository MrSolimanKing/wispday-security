/**
 * fastDbKeys — open diary.db and the mirror without SQLCipher's 256,000-round key stretching (1.5.0).
 *
 * WHY: the device / mirror keys are random 64-hex strings that op-sqlite hands to SQLCipher as a
 * *passphrase*, so every connection runs PBKDF2-HMAC-SHA512 × 256,000 on it (~100–200 ms each; the
 * launch pays it twice in a row for diary.db plus once for the mirror). The rounds exist to slow down
 * guessing a weak human password; a random 256-bit key gains nothing from them.
 *
 * WHAT: SQLCipher accepts the already-derived key as `x'<64 hex key><32 hex salt>'` and then skips
 * the rounds. The derived key is exactly PBKDF2(passphrase, the file's salt) – the SAME key that
 * encrypts the file today, so nothing is re-encrypted, the file never changes, and the passphrase
 * keeps opening it (verified against the app's own SQLCipher 4.19.0 build, incl. an unclean WAL).
 *
 * SAFETY RULES (every one of them is a reason to simply open the classic way):
 *   1. Standard mode only. Vault / Maximum Security never create, store or read a fast key, and
 *      any stored one is deleted when those modes are switched on (and swept at launch).
 *   2. A fast key is used only if its fingerprint matches the passphrase in hand (a changed device
 *      key ignores it) and the file exists.
 *   3. Before PowerSync / the mirror use it, a separate throw-away connection proves it on the real
 *      file (open + one read). Fails → the classic passphrase is used. A "wrong key" answer also
 *      deletes the stored fast key (it is re-derived later). The fast path can never reach the
 *      "Storage Reset Required" path.
 *   4. A fast key is derived only in the background after Home is up, from the open database's own
 *      salt and KDF settings, proven with a throw-away connection, and stored only if the app is
 *      still in Standard mode and nothing invalidated it meanwhile (generation counter).
 *   5. Stored like the device key: Keychain, this device only, readable only while unlocked.
 *      Deleted on mode switch, sign-out wipe, reinstall purge; dropped from RAM with the keys.
 *   6. iOS only (Android keeps the classic path).
 */
import { Platform } from 'react-native';
import * as SecureStore from 'expo-secure-store';
import QuickCrypto from 'react-native-quick-crypto';
import { Buffer } from 'buffer';
import { open, IOS_LIBRARY_PATH } from '@op-engineering/op-sqlite';
import fs from 'react-native-nitro-file-system';

export const FAST_KEYS_SLOT = 'app_db_fastkeys_v1';

export type FastKeyDb = 'diary' | 'mirror';
type Entry = { fp: string; raw: string };
export type StoredFastKeys = { v: 1; diary?: Entry; mirror?: Entry };

// ── Pure helpers (unit-tested) ──────────────────────────────────────────────────────────────

const RAW_RE = /^x'[0-9a-f]{96}'$/;
const HEX64 = /^[0-9a-f]{64}$/;
const HEX32 = /^[0-9a-f]{32}$/;

/** `x'<key><salt>'` (SQLCipher raw key + salt form), or null when the parts aren't valid hex. */
export function buildRawKeySpec(keyHex: string, saltHex: string): string | null {
  const k = String(keyHex || '').toLowerCase();
  const s = String(saltHex || '').toLowerCase();
  if (!HEX64.test(k) || !HEX32.test(s)) return null;
  return `x'${k}${s}'`;
}

export const isRawKeySpec = (v: unknown): v is string => typeof v === 'string' && RAW_RE.test(v);

/** Never a raw passphrase on disk: a domain-separated SHA-256, first 32 hex chars. */
export function fingerprintPassphrase(passphrase: string): string {
  return QuickCrypto.createHash('sha256').update(`wispday-fastkey-fp-v1\u0000${passphrase}`).digest('hex').slice(0, 32);
}

function validEntry(e: any): e is Entry {
  return !!e && typeof e.fp === 'string' && HEX32.test(e.fp) && isRawKeySpec(e.raw);
}

export function parseStoredFastKeys(json: string | null | undefined): StoredFastKeys | null {
  if (!json) return null;
  try {
    const o = JSON.parse(json);
    if (!o || o.v !== 1) return null;
    const out: StoredFastKeys = { v: 1 };
    if (validEntry(o.diary)) out.diary = { fp: o.diary.fp, raw: o.diary.raw };
    if (validEntry(o.mirror)) out.mirror = { fp: o.mirror.fp, raw: o.mirror.raw };
    return out;
  } catch {
    return null;
  }
}

/** The stored fast key for `db`, only if it belongs to this exact passphrase. */
export function selectFastKey(stored: StoredFastKeys | null, db: FastKeyDb, passphrase: string | null | undefined): string | null {
  if (!stored || !passphrase) return null;
  const e = stored[db];
  if (!e || !isRawKeySpec(e.raw)) return null;
  try {
    return e.fp === fingerprintPassphrase(passphrase) ? e.raw : null;
  } catch {
    return null;
  }
}

/** SQLCipher's KDF label → the digest name PBKDF2 takes. Unknown → null (no fast key). */
export function kdfDigestFor(label: string | null | undefined): 'sha512' | 'sha256' | 'sha1' | null {
  switch (String(label || '').toUpperCase()) {
    case 'PBKDF2_HMAC_SHA512': return 'sha512';
    case 'PBKDF2_HMAC_SHA256': return 'sha256';
    case 'PBKDF2_HMAC_SHA1': return 'sha1';
    default: return null;
  }
}

/** "file is not a database" & co: the key is wrong (as opposed to busy / can't open / I/O). */
export function isWrongKeyError(e: unknown): boolean {
  const m = String((e as any)?.message ?? e ?? '').toLowerCase();
  return m.includes('not a database') || m.includes('notadb') || m.includes('file is encrypted');
}

// ── State (RAM) ─────────────────────────────────────────────────────────────────────────────

let stored: StoredFastKeys | null = null;
/** Bumped by everything that invalidates fast keys; an in-flight derive stores nothing after it. */
let generation = 0;
let deriving = false;

const supported = () => Platform.OS === 'ios' && !!IOS_LIBRARY_PATH;

/** The Keychain value read at launch (Standard mode only), or nothing. */
export function seedFastKeys(json: string | null | undefined): void {
  stored = parseStoredFastKeys(json);
}

/** Drop the fast keys from RAM (keys wiped from memory / locked). */
export function forgetFastKeysInMemory(): void {
  stored = null;
  generation++;
}

/**
 * Delete the stored fast keys everywhere (Keychain + RAM). Used when Vault / Maximum Security is
 * switched on or off, on sign-out wipe, and as the launch sweep in Vault / Max mode. Never throws.
 */
export async function deleteFastKeys(): Promise<void> {
  stored = null;
  generation++;
  try { await SecureStore.deleteItemAsync(FAST_KEYS_SLOT); } catch {}
}

async function deleteOne(db: FastKeyDb): Promise<void> {
  generation++;
  if (!stored?.[db]) return;
  const next: StoredFastKeys = { ...stored };
  delete next[db];
  stored = next;
  try {
    if (!next.diary && !next.mirror) await SecureStore.deleteItemAsync(FAST_KEYS_SLOT);
    else await writeStored(next);
  } catch {}
}

async function writeStored(next: StoredFastKeys): Promise<void> {
  await SecureStore.setItemAsync(FAST_KEYS_SLOT, JSON.stringify(next), {
    keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
    requireAuthentication: false,
  });
}

// ── Files & probing ─────────────────────────────────────────────────────────────────────────

/** Where op-sqlite keeps the file: no location → <Library>/name; 'default' → <Library>/default/name. */
export function dbFilePath(name: string, location?: string): string | null {
  if (!supported()) return null;
  if (!location) return `${IOS_LIBRARY_PATH}/${name}`;
  if (location.startsWith('/')) return `${location}/${name}`;
  return `${IOS_LIBRARY_PATH}/${location}/${name}`;
}

function rowsOf(result: any): any[] {
  if (!result) return [];
  if (Array.isArray(result)) return result;
  if (Array.isArray(result.rows?._array)) return result.rows._array;
  if (Array.isArray(result.rows)) return result.rows;
  return [];
}

/**
 * Prove `key` on the real file with a throw-away read-only connection (never creates a file).
 * 'ok' | 'wrong-key' | 'error' (busy, can't open, anything else – nothing to conclude).
 */
export async function probeKey(name: string, location: string | undefined, key: string): Promise<'ok' | 'wrong-key' | 'error'> {
  let db: any = null;
  try {
    const opts: any = { name, encryptionKey: key, readOnly: true };
    if (location) opts.location = location;
    db = open(opts);
    const r = await db.execute('SELECT count(*) AS n FROM sqlite_master');
    return rowsOf(r).length > 0 ? 'ok' : 'error';
  } catch (e) {
    return isWrongKeyError(e) ? 'wrong-key' : 'error';
  } finally {
    try { db?.close?.(); } catch {}
  }
}

export type FastKeyChoice = { key: string; mode: 'raw' | 'passphrase' | 'raw-fallback' };

/**
 * The key to open `db` with at launch. Standard mode + a matching stored fast key + the file there +
 * a passing probe → the fast key; anything else → the passphrase (exactly today's open).
 */
export async function chooseOpenKey(args: {
  db: FastKeyDb;
  name: string;
  location?: string;
  passphrase: string;
  standardMode: boolean;
}): Promise<FastKeyChoice> {
  const classic: FastKeyChoice = { key: args.passphrase, mode: 'passphrase' };
  try {
    if (!supported() || !args.standardMode) return classic;
    const raw = selectFastKey(stored, args.db, args.passphrase);
    if (!raw) return classic;
    const path = dbFilePath(args.name, args.location);
    if (!path || !fs.existsSync(path)) return classic;
    const res = await probeKey(args.name, args.location, raw);
    if (res === 'ok') return { key: raw, mode: 'raw' };
    if (res === 'wrong-key') await deleteOne(args.db); // stale (file re-created): re-derived later
    return { key: args.passphrase, mode: 'raw-fallback' };
  } catch {
    return classic;
  }
}

// ── Background derive ───────────────────────────────────────────────────────────────────────

function pbkdf2Hex(pass: string, saltHex: string, iterations: number, digest: string): Promise<string> {
  return new Promise((resolve, reject) => {
    try {
      QuickCrypto.pbkdf2(
        Buffer.from(pass, 'utf8') as any,
        Buffer.from(saltHex, 'hex') as any,
        iterations,
        32,
        digest,
        (err: any, key: any) => {
          if (err || !key) { reject(err ?? new Error('pbkdf2 failed')); return; }
          try { resolve(Buffer.from(key).toString('hex')); } catch (e) { reject(e); }
        },
      );
    } catch (e) {
      reject(e);
    }
  });
}

async function firstValue(query: (sql: string) => Promise<any>, sql: string): Promise<string | null> {
  const rows = rowsOf(await query(sql));
  const row = rows[0];
  if (!row || typeof row !== 'object') return null;
  const v = Object.values(row)[0];
  return v === undefined || v === null ? null : String(v);
}

type DeriveTarget = {
  db: FastKeyDb;
  name: string;
  location?: string;
  passphrase: string | null;
  /** Runs a PRAGMA on an already-open connection of this database (opened with the passphrase). */
  query: (sql: string) => Promise<any>;
};

/**
 * Derive, prove and store fast keys for the databases that don't have a valid one yet.
 * Background only; never throws; does nothing outside Standard mode.
 */
export async function deriveFastKeys(targets: DeriveTarget[], isStandardMode: () => boolean): Promise<FastKeyDb[]> {
  if (!supported() || deriving) return [];
  deriving = true;
  const gen = generation;
  const added: FastKeyDb[] = [];
  try {
    if (!isStandardMode()) return [];
    const next: StoredFastKeys = { v: 1, ...(stored ?? {}) } as StoredFastKeys;
    for (const t of targets) {
      if (!t.passphrase) continue;
      if (selectFastKey(stored, t.db, t.passphrase)) continue; // already good
      try {
        const salt = (await firstValue(t.query, 'PRAGMA cipher_salt'))?.toLowerCase() ?? '';
        const iter = parseInt((await firstValue(t.query, 'PRAGMA kdf_iter')) ?? '', 10);
        const digest = kdfDigestFor(await firstValue(t.query, 'PRAGMA cipher_kdf_algorithm'));
        if (!HEX32.test(salt) || !Number.isFinite(iter) || iter < 1 || !digest) continue;
        const keyHex = await pbkdf2Hex(t.passphrase, salt, iter, digest);
        const raw = buildRawKeySpec(keyHex, salt);
        if (!raw) continue;
        if ((await probeKey(t.name, t.location, raw)) !== 'ok') continue; // never store an unproven key
        next[t.db] = { fp: fingerprintPassphrase(t.passphrase), raw };
        added.push(t.db);
      } catch (e) {
        console.warn(`[FastKeys] ${t.db}: not derived`, e);
      }
    }
    if (!added.length) return [];
    // Store only if nothing changed meanwhile (mode switch, wipe, lock) and still Standard mode.
    if (gen !== generation || !isStandardMode()) return [];
    await writeStored(next);
    if (gen !== generation || !isStandardMode()) {
      // Switched mode while writing: the switch's own delete may have run first – delete again.
      await deleteFastKeys();
      return [];
    }
    stored = next;
    return added;
  } catch (e) {
    console.warn('[FastKeys] derive skipped', e);
    return [];
  } finally {
    deriving = false;
  }
}

/** Tests only. */
export function __fastKeysStateForTests() {
  return { stored, generation, deriving };
}
