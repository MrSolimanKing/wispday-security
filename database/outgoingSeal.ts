/**
 * The last check before anything goes to the server: every private field must be encrypted with the ACCOUNT's key.
 *
 * Why it is needed although every save encrypts: PowerSync's upload list keeps each change as it was written at the
 * time. What a guest wrote before signing up is in it in the guest form: habits, goals and collections in plain
 * text, entries with this phone's own key. Re-encrypting the rows later doesn't change what is already in the list.
 *
 * Plain text is encrypted here; text with this phone's key gets the account's key; everything else goes as it is.
 * No key: it throws, the change stays in the list and is sent later. What is stored on the phone is never changed.
 */
import { looksLikeEncryptedBundle } from '../utils/encryptionSetupGuard';
import { isDecryptErrorText } from '../utils/decryptErrorText';

export type OutgoingKeys = {
  /** Encrypts with the account's key. Throws without it. */
  sealForAccount(text: string): string;
  /** null = this key doesn't open it (or isn't here). */
  openWithAccount(bundle: string): string | null;
  openWithPhone(bundle: string): string | null;
  hasAccountKey(): boolean;
};

const LOCKED_COLLECTION = 'WLC1~';

const TEXT: Record<string, string[]> = {
  items: ['content', 'notes', 'categories', 'location'],
  item_replies: ['content'],
  habits: ['title', 'description'],
  goals: ['title', 'description', 'why_statement'],
  collections: ['name', 'description'],
};
/** Lists and objects stored as JSON: the private words inside them. */
const INSIDE: Record<string, Record<string, string[]>> = {
  items: { media_items: ['cardData', 'placeData', 'encName'], extra_media: ['cardData', 'placeData', 'encName'] },
  goals: { milestones: ['title'] },
  daily_habit_logs: { snapshot: ['note'] },
};

export function sealText(value: unknown, keys: OutgoingKeys): unknown {
  if (typeof value !== 'string' || value === '') return value;
  if (value.startsWith(LOCKED_COLLECTION) || isDecryptErrorText(value)) return value;
  if (!looksLikeEncryptedBundle(value)) return keys.sealForAccount(value);
  if (!keys.hasAccountKey() || keys.openWithAccount(value) !== null) return value;
  const words = keys.openWithPhone(value);
  return words === null ? value : keys.sealForAccount(words);
}

function sealInside(json: unknown, fields: string[], keys: OutgoingKeys): unknown {
  if (typeof json !== 'string' || json === '' || json === '[]') return json;
  let parsed: any;
  try { parsed = JSON.parse(json); } catch { return json; }
  let changed = false;
  const one = (x: any) => {
    if (!x || typeof x !== 'object') return x;
    let out = x;
    for (const f of fields) {
      const next = sealText(x[f], keys);
      if (next !== x[f]) { if (out === x) out = { ...x }; out[f] = next; changed = true; }
    }
    return out;
  };
  const next = Array.isArray(parsed) ? parsed.map(one) : one(parsed);
  return changed ? JSON.stringify(next) : json;
}

/** "🔒 Locked", "🚫 Unreadable" …, plain or encrypted: what a screen shows instead of words, never words. */
function isPlaceholder(value: unknown, keys: OutgoingKeys): boolean {
  if (typeof value !== 'string' || value === '' || value.startsWith(LOCKED_COLLECTION)) return false;
  if (isDecryptErrorText(value)) return true;
  if (!looksLikeEncryptedBundle(value)) return false;
  return isDecryptErrorText(keys.openWithAccount(value) ?? keys.openWithPhone(value));
}

/**
 * The last net for a change of something the server already has: a field that holds a placeholder isn't sent. The server
 * keeps the real words, and the next sync brings them back to this phone.
 */
function withoutPlaceholders(table: string, data: Record<string, any>, keys: OutgoingKeys): Record<string, any> {
  let out = data;
  const drop = (k: string) => { if (out === data) out = { ...data }; delete out[k]; };
  for (const k of TEXT[table] ?? []) if (k in data && isPlaceholder(data[k], keys)) drop(k);
  if (table === 'goals' && typeof data.milestones === 'string') {
    try {
      const steps = JSON.parse(data.milestones);
      if (Array.isArray(steps) && steps.some((s: any) => isPlaceholder(s?.title, keys))) drop('milestones');
    } catch { /* not a list: as it is */ }
  }
  return out;
}

/** The same object when there was nothing to do. `isChange`: an update of a row, not a new one. */
export function sealOutgoing<T extends Record<string, any> | undefined>(table: string, input: T, keys: OutgoingKeys, isChange = false): T {
  if (!input) return input;
  const data: Record<string, any> = isChange ? withoutPlaceholders(table, input, keys) : input;
  let out: Record<string, any> = data;
  const put = (k: string, v: unknown) => { if (v !== out[k]) { if (out === data) out = { ...data }; out[k] = v; } };
  for (const k of TEXT[table] ?? []) if (k in data) put(k, sealText(data[k], keys));
  for (const [k, fields] of Object.entries(INSIDE[table] ?? {})) if (k in data) put(k, sealInside(data[k], fields, keys));
  return out as T;
}
