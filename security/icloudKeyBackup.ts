/**
 * Optional iCloud Keychain backup for WispDay's 12-word Master Key.
 *
 * Strict invariants:
 *  - Separate from runtime `expo-secure-store` slots (never writes or deletes them).
 *  - Per-user account key (`String(userId)`), verified against `encryption_verifier` in RAM
 *    before trusting or surfacing on UnlockVaultScreen.
 *  - Every save performs an immediate read-back verification so the app NEVER tells the user
 *    a key was backed up unless `securityd` confirmed persistence.
 *  - Never logs key material. Never stores a "backup on" boolean in MMKV (live Keychain is truth).
 *  - Safe no-op on Android and pre-rebuild iOS binaries (`isSupported() === false`).
 */
import {
  icloudKeyExistsNative,
  icloudKeyReadNative,
  icloudKeyRemoveNative,
  icloudKeySaveNative,
  isICloudKeychainNativeSupported,
} from '../../modules/wispday-secure-media';
import { encryptionService } from '../middleware/EncryptionMiddleware';
import { appStorage } from '../storage/AppStorage';

export const ICLOUD_KEY_PAYLOAD_VERSION = 1;
export const DEFAULT_READ_TIMEOUT_MS = 2000;
const INTRO_SEEN_PREFIX = 'icloud_key_intro_seen_v1:';
const MAX_SECURITY_KEY = 'max_security_enabled';

export type ICloudKeyPayload = {
  v: 1;
  userId: string;
  mnemonic: string;
  verifier: string;
  updatedAt: number;
};

export type ICloudKeySaveResult =
  | { ok: true }
  | { ok: false; code: string };

export type ICloudKeyRemoveResult =
  | { ok: true }
  | { ok: false; code: string };

export type ICloudKeyReadResult =
  | { status: 'found'; mnemonic: string; updatedAt: number }
  | { status: 'not_found' }
  | { status: 'mismatch' }
  | { status: 'unsupported' }
  | { status: 'timeout' }
  | { status: 'error'; code: string };

export interface ICloudKeyBackupDeps {
  isSupported: () => boolean;
  saveRaw: (account: string, value: string) => Promise<void>;
  readRaw: (account: string) => Promise<string | null>;
  existsRaw: (account: string) => Promise<boolean>;
  removeRaw: (account: string) => Promise<void>;
  verifyMnemonic: (mnemonic: string, serverVerifier: string) => boolean;
  isMaxSecurityEnabled: () => boolean;
  now?: () => number;
}

export function normalizeMnemonic(raw: string): string {
  return String(raw ?? '').trim().toLowerCase().replace(/\s+/g, ' ');
}

export function extractErrorCode(err: unknown): string {
  const msg = String((err as any)?.message ?? err ?? '');
  const m = /\[([A-Z0-9_-]+)\]/.exec(msg);
  return m ? m[1] : 'KEYCHAIN_ERROR';
}

export function encodeICloudKeyPayload(input: {
  userId: string;
  mnemonic: string;
  verifier: string;
  updatedAt: number;
}): string {
  const payload: ICloudKeyPayload = {
    v: ICLOUD_KEY_PAYLOAD_VERSION,
    userId: String(input.userId).trim(),
    mnemonic: normalizeMnemonic(input.mnemonic),
    verifier: String(input.verifier).trim(),
    updatedAt: input.updatedAt,
  };
  return JSON.stringify(payload);
}

export function decodeICloudKeyPayload(raw: string | null | undefined): ICloudKeyPayload | null {
  if (!raw || typeof raw !== 'string') return null;
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object') return null;
    if (parsed.v !== ICLOUD_KEY_PAYLOAD_VERSION) return null;
    if (typeof parsed.userId !== 'string' || !parsed.userId.trim()) return null;
    if (typeof parsed.mnemonic !== 'string' || !parsed.mnemonic.trim()) return null;
    if (typeof parsed.verifier !== 'string' || !parsed.verifier.trim()) return null;
    const updatedAt = typeof parsed.updatedAt === 'number' && Number.isFinite(parsed.updatedAt)
      ? parsed.updatedAt
      : 0;
    return {
      v: ICLOUD_KEY_PAYLOAD_VERSION,
      userId: parsed.userId.trim(),
      mnemonic: normalizeMnemonic(parsed.mnemonic),
      verifier: parsed.verifier.trim(),
      updatedAt,
    };
  } catch {
    return null;
  }
}

function withTimeout<T>(promise: Promise<T>, ms: number): Promise<{ timedOut: false; value: T } | { timedOut: true }> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      resolve({ timedOut: true });
    }, ms);
    promise.then(
      (value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve({ timedOut: false, value });
      },
      (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(err);
      },
    );
  });
}

export function createICloudKeyBackupService(deps: ICloudKeyBackupDeps) {
  const now = deps.now ?? (() => Date.now());

  const isSupported = (): boolean => {
    try {
      return Boolean(deps.isSupported());
    } catch {
      return false;
    }
  };

  /**
   * Saves the verified 12-word recovery phrase into iCloud Keychain for `userId`, then
   * immediately reads it back and confirms exact match so the UI never reports a false success.
   */
  async function save(
    userId: string | number | null | undefined,
    mnemonic: string | null | undefined,
    serverVerifier: string | null | undefined,
    opts?: { timeoutMs?: number },
  ): Promise<ICloudKeySaveResult> {
    if (!isSupported()) return { ok: false, code: 'UNSUPPORTED' };
    if (deps.isMaxSecurityEnabled()) return { ok: false, code: 'MAX_SECURITY_ACTIVE' };

    const account = String(userId ?? '').trim();
    const cleanMnemonic = normalizeMnemonic(mnemonic ?? '');
    const verifier = String(serverVerifier ?? '').trim();
    if (!account || !cleanMnemonic || !verifier) return { ok: false, code: 'INVALID_INPUT' };
    if (!deps.verifyMnemonic(cleanMnemonic, verifier)) return { ok: false, code: 'VERIFIER_MISMATCH' };

    const encoded = encodeICloudKeyPayload({
      userId: account,
      mnemonic: cleanMnemonic,
      verifier,
      updatedAt: now(),
    });
    const timeoutMs = opts?.timeoutMs ?? 3000;

    try {
      const writeRes = await withTimeout(deps.saveRaw(account, encoded), timeoutMs);
      if (writeRes.timedOut) return { ok: false, code: 'TIMEOUT' };

      // Immediate read-back check: prove `securityd` persisted the exact key before returning ok.
      const readRes = await withTimeout(deps.readRaw(account), timeoutMs);
      if (readRes.timedOut) return { ok: false, code: 'VERIFY_TIMEOUT' };

      const parsed = decodeICloudKeyPayload(readRes.value);
      if (
        !parsed ||
        parsed.userId !== account ||
        parsed.mnemonic !== cleanMnemonic ||
        !deps.verifyMnemonic(parsed.mnemonic, verifier)
      ) {
        return { ok: false, code: 'READBACK_MISMATCH' };
      }
      return { ok: true };
    } catch (err) {
      return { ok: false, code: extractErrorCode(err) };
    }
  }

  /**
   * Non-blocking background read + RAM cryptographic verification against `serverVerifier`.
   * Never mutates runtime Keychain or deletes mismatched items automatically.
   */
  async function readVerified(
    userId: string | number | null | undefined,
    serverVerifier: string | null | undefined,
    opts?: { timeoutMs?: number },
  ): Promise<ICloudKeyReadResult> {
    if (!isSupported()) return { status: 'unsupported' };
    const account = String(userId ?? '').trim();
    const verifier = String(serverVerifier ?? '').trim();
    if (!account || !verifier) return { status: 'not_found' };

    const timeoutMs = opts?.timeoutMs ?? DEFAULT_READ_TIMEOUT_MS;
    try {
      const res = await withTimeout(deps.readRaw(account), timeoutMs);
      if (res.timedOut) return { status: 'timeout' };
      if (!res.value) return { status: 'not_found' };

      const parsed = decodeICloudKeyPayload(res.value);
      if (!parsed || parsed.userId !== account) return { status: 'mismatch' };
      if (!deps.verifyMnemonic(parsed.mnemonic, verifier)) return { status: 'mismatch' };

      return { status: 'found', mnemonic: parsed.mnemonic, updatedAt: parsed.updatedAt };
    } catch (err) {
      return { status: 'error', code: extractErrorCode(err) };
    }
  }

  /** Fast live check against `securityd` (source of truth for Settings & guards). */
  async function exists(userId: string | number | null | undefined): Promise<boolean> {
    if (!isSupported()) return false;
    const account = String(userId ?? '').trim();
    if (!account) return false;
    try {
      const res = await withTimeout(deps.existsRaw(account), DEFAULT_READ_TIMEOUT_MS);
      return !res.timedOut && Boolean(res.value);
    } catch {
      return false;
    }
  }

  /**
   * Removes the synced key from iCloud Keychain across all Apple devices and verifies
   * `exists(userId)` is false afterward (required by Flow E before enabling Maximum Security).
   */
  async function remove(
    userId: string | number | null | undefined,
    opts?: { timeoutMs?: number },
  ): Promise<ICloudKeyRemoveResult> {
    if (!isSupported()) return { ok: true };
    const account = String(userId ?? '').trim();
    if (!account) return { ok: true };

    const timeoutMs = opts?.timeoutMs ?? 3000;
    try {
      const delRes = await withTimeout(deps.removeRaw(account), timeoutMs);
      if (delRes.timedOut) return { ok: false, code: 'TIMEOUT' };

      const checkRes = await withTimeout(deps.existsRaw(account), timeoutMs);
      if (checkRes.timedOut) return { ok: false, code: 'VERIFY_TIMEOUT' };
      if (checkRes.value) return { ok: false, code: 'STILL_PRESENT' };
      return { ok: true };
    } catch (err) {
      return { ok: false, code: extractErrorCode(err) };
    }
  }

  return { isSupported, save, readVerified, exists, remove };
}

const defaultService = createICloudKeyBackupService({
  isSupported: isICloudKeychainNativeSupported,
  saveRaw: icloudKeySaveNative,
  readRaw: icloudKeyReadNative,
  existsRaw: icloudKeyExistsNative,
  removeRaw: icloudKeyRemoveNative,
  verifyMnemonic: (m, v) => encryptionService.verifyMnemonicAgainstVerifier(m, v),
  isMaxSecurityEnabled: () => appStorage.getBoolean(MAX_SECURITY_KEY) ?? false,
});

export const isICloudKeyBackupSupported = defaultService.isSupported;
export const saveICloudKeyBackup = defaultService.save;
export const readVerifiedICloudKeyBackup = defaultService.readVerified;
export const hasICloudKeyBackup = defaultService.exists;
export const removeICloudKeyBackup = defaultService.remove;

// ── One-time intro note flag (per user, no key material) ────────────────────
export function hasSeenICloudKeyIntro(userId: string | number | null | undefined): boolean {
  const id = String(userId ?? '').trim();
  if (!id) return true;
  return appStorage.getBoolean(`${INTRO_SEEN_PREFIX}${id}`) ?? false;
}

export function markICloudKeyIntroSeen(userId: string | number | null | undefined): void {
  const id = String(userId ?? '').trim();
  if (!id) return;
  appStorage.set(`${INTRO_SEEN_PREFIX}${id}`, true);
}
