/**
 * Share to Wispday – the inbox key pair (see SHARE_EXTENSION_SPEC.md §4).
 *
 * The share extension seals each shared item with the inbox PUBLIC key; only the app can open it.
 * The key pair is derived, never stored:
 *   account: HKDF(master key, "wispday-share-inbox-v1/key")
 *   guest:   HKDF(device key, "wispday-share-inbox-v1/key-guest")
 * Separate from the identity key (shared journals) and from every key that protects the journal.
 */
import { Buffer } from 'buffer';
import { encryptionService } from '../middleware/EncryptionMiddleware';
import { appCrypto } from '../crypto/appCrypto';
import { keyPairFromSeed, openKey, aesGcmDecrypt, type X25519KeyPair } from '../crypto/sealedBox';

export const INBOX_KEY_LABEL = 'wispday-share-inbox-v1/key';
export const INBOX_GUEST_KEY_LABEL = 'wispday-share-inbox-v1/key-guest';
export const INBOX_ITEM_LABEL = 'wispday-share-inbox-v1/item';

export type InboxKeyKind = 'account' | 'guest';
export type InboxKey = { kind: InboxKeyKind; pair: X25519KeyPair };

function derive(kind: InboxKeyKind): InboxKey | null {
  const secret = kind === 'account'
    ? encryptionService.deriveSecret(INBOX_KEY_LABEL)
    : encryptionService.deriveDeviceSecret(INBOX_GUEST_KEY_LABEL);
  if (!secret) return null;
  try {
    // seed = HKDF(master or device key, label) – exactly the reference in sealedBoxVectors.json.
    return { kind, pair: keyPairFromSeed(appCrypto, secret) };
  } finally {
    secret.fill(0);
  }
}

/** The key the extension should seal for right now: the account's when unlocked, else the guest's. */
export function currentInboxKey(): InboxKey | null {
  try {
    if (encryptionService.hasUnlockedMasterKey) return derive('account');
    return derive('guest');
  } catch (e) {
    console.warn('[ShareInbox] inbox key unavailable', e);
    return null;
  }
}

/** Every key this device can open with right now (an item names the public key it was sealed for). */
export function availableInboxKeys(): InboxKey[] {
  const out: InboxKey[] = [];
  try { const a = derive('account'); if (a) out.push(a); } catch {}
  try { const g = derive('guest'); if (g) out.push(g); } catch {}
  return out;
}

/**
 * Opens one sealed blob. `recipientPublic` (from the item's header) picks the matching key, so an
 * item sealed while the user was a guest still opens after they sign in (until it's imported).
 * Returns null when no available key matches (keep the item; never delete it silently).
 */
export function openSealed(
  recipientPublic: Buffer,
  ephemeralPublic: Buffer,
  nonce: Buffer,
  ciphertext: Buffer,
  tag: Buffer,
): Buffer | null {
  const match = availableInboxKeys().find((k) => k.pair.publicKeyRaw.equals(recipientPublic));
  if (!match) return null;
  const key = openKey(appCrypto, match.pair, ephemeralPublic, INBOX_ITEM_LABEL);
  try {
    return aesGcmDecrypt(appCrypto, key, nonce, ciphertext, tag);
  } finally {
    key.fill(0);
  }
}

/**
 * The symmetric key of one item (all its files use it, each with its own nonce), or null when no
 * key available here matches the public key the item was sealed for. Zero it after use.
 */
export function openItemKey(recipientPublic: Buffer, ephemeralPublic: Buffer): Buffer | null {
  const match = availableInboxKeys().find((k) => k.pair.publicKeyRaw.equals(recipientPublic));
  if (!match) return null;
  return openKey(appCrypto, match.pair, ephemeralPublic, INBOX_ITEM_LABEL);
}
