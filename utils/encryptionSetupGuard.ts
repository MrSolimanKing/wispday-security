import { isDecryptErrorText } from './decryptErrorText';

export const PENDING_SETUP_USER_KEY = 'pending_encryption_setup_user_id';
export const PENDING_SETUP_COPIED_KEY = 'pending_encryption_setup_copied';

export interface SetupStateStore {
  getString(key: string): string | undefined;
  set(key: string, value: string): void;
  delete(key: string): void;
}

const BASE64_SEGMENT = /^[A-Za-z0-9+/]+={0,2}$/;
const BASE64_OPTIONAL_SEGMENT = /^[A-Za-z0-9+/]*={0,2}$/;

/**
 * Strict check for WispDay AES-GCM text bundles (`iv:authTag:ciphertext`).
 * - IV is 12 bytes (16 base64 chars; allow 16–24 for safety).
 * - Auth tag is 16 bytes (24 base64 chars; allow 20–24 for safety).
 * - Ciphertext is valid base64 (may be empty for encrypted empty strings).
 * Avoids false positives on plain text containing colons (e.g. URLs, timestamps, "Key: value").
 */
export function looksLikeEncryptedBundle(value: unknown): value is string {
  if (typeof value !== 'string' || value.length < 38) return false;
  const parts = value.split(':');
  if (parts.length !== 3) return false;
  const [iv, tag, content] = parts;
  if (iv.length < 16 || iv.length > 24 || iv.length % 4 !== 0 || !BASE64_SEGMENT.test(iv)) {
    return false;
  }
  if (tag.length < 20 || tag.length > 24 || tag.length % 4 !== 0 || !BASE64_SEGMENT.test(tag)) {
    return false;
  }
  if (content.length % 4 !== 0 || !BASE64_OPTIONAL_SEGMENT.test(content)) {
    return false;
  }
  return true;
}

export type PreSetupRowKind = 'skip' | 'readable' | 'locked_no_key' | 'foreign_encrypted';

/**
 * Classifies a local SQLite payload during pre-setup safety checks.
 * - `'skip'`: plain text / non-bundle (never treated as foreign vault data).
 * - `'readable'`: decrypts cleanly with active/guest key (safe to migrate).
 * - `'locked_no_key'`: no decryption key loaded in RAM (retryable; NEVER wipe data).
 * - `'foreign_encrypted'`: genuine AES-GCM ciphertext unreadable even with keys loaded.
 */
export function classifyPreSetupRow(
  payload: unknown,
  decrypt: (bundle: string) => string,
): PreSetupRowKind {
  if (!looksLikeEncryptedBundle(payload)) return 'skip';
  const dec = decrypt(payload);
  if (typeof dec === 'string' && dec.trim() === '🔒 Locked') {
    return 'locked_no_key';
  }
  if (isDecryptErrorText(dec)) {
    return 'foreign_encrypted';
  }
  return 'readable';
}

/**
 * Safely migrates a single text field from guest encryption (or plaintext) to the active master key.
 * Guarantees we NEVER encrypt a decrypt error placeholder (e.g. '🔒 Locked' / '🚫 Unreadable')
 * over real ciphertext.
 */
export function safeMigrateField<T extends string | null | undefined>(
  raw: T,
  decrypt: (bundle: string) => string,
  encrypt: (plain: string) => string | null,
): T {
  if (typeof raw !== 'string' || raw.length === 0) return raw;

  if (looksLikeEncryptedBundle(raw)) {
    const dec = decrypt(raw);
    if (isDecryptErrorText(dec)) {
      return raw;
    }
    if (dec.length === 0) {
      return '' as T;
    }
    return (encrypt(dec) || raw) as T;
  }

  return (encrypt(raw) || raw) as T;
}

function normalizeUserId(userId: string | number | null | undefined): string | null {
  if (userId === null || userId === undefined) return null;
  const str = String(userId).trim();
  return str.length > 0 ? str : null;
}

export function markPendingEncryptionSetup(
  store: SetupStateStore,
  userId: string | number | null | undefined,
): void {
  const uid = normalizeUserId(userId);
  if (!uid) return;
  store.set(PENDING_SETUP_USER_KEY, uid);
  store.delete(PENDING_SETUP_COPIED_KEY);
}

export function markPendingSetupCopied(
  store: SetupStateStore,
  userId: string | number | null | undefined,
): void {
  const uid = normalizeUserId(userId);
  if (!uid) return;
  if (store.getString(PENDING_SETUP_USER_KEY) === uid) {
    store.set(PENDING_SETUP_COPIED_KEY, '1');
  }
}

export function isPendingSetupForUser(
  store: SetupStateStore,
  userId: string | number | null | undefined,
): boolean {
  const uid = normalizeUserId(userId);
  if (!uid) return false;
  return store.getString(PENDING_SETUP_USER_KEY) === uid;
}

export function wasPendingSetupCopiedForUser(
  store: SetupStateStore,
  userId: string | number | null | undefined,
): boolean {
  if (!isPendingSetupForUser(store, userId)) return false;
  return store.getString(PENDING_SETUP_COPIED_KEY) === '1';
}

export function clearPendingEncryptionSetup(store: SetupStateStore): void {
  try {
    store.delete(PENDING_SETUP_USER_KEY);
    store.delete(PENDING_SETUP_COPIED_KEY);
  } catch {}
}

export function clearPendingSetupIfDifferentUser(
  store: SetupStateStore,
  userId: string | number | null | undefined,
): void {
  const uid = normalizeUserId(userId);
  const stored = store.getString(PENDING_SETUP_USER_KEY);
  if (stored && (!uid || stored !== uid)) {
    clearPendingEncryptionSetup(store);
  }
}
