/**
 * The texts EncryptionMiddleware.decrypt (and the native mirror fill) return instead of the entry's
 * words when a text can't be decrypted right now. They are display placeholders, never entry text:
 * nothing may ever save one as an entry's content, or it would replace the real (still encrypted,
 * still readable) words with the placeholder.
 */
/**
 * Shown (and stored in the local mirror) for a field of an entry in a LOCKED collection (really
 * encrypted with the collection key, "WLC1~…"). Not an error: the text is fine, it just needs the
 * collection's password / Face ID. Never retried by the mirror, never saved as entry text.
 */
export const LOCKED_COLLECTION_TEXT = '🔐 Locked';

export const DECRYPT_ERROR_TEXTS: readonly string[] = ['🔒 Locked', '⚠️ Invalid Data', '⚠️ Corrupted', '🚫 Unreadable', LOCKED_COLLECTION_TEXT];

/** True when `text` is exactly one of the placeholders (surrounding spaces ignored). */
export function isDecryptErrorText(text: unknown): boolean {
  return typeof text === 'string' && DECRYPT_ERROR_TEXTS.includes(text.trim());
}

/**
 * The same patch without any text field that holds a placeholder (content, notes, voice_content).
 * `removed` lists what was dropped, so the caller can log it.
 */
export function withoutDecryptErrorTexts<T extends Record<string, any>>(patch: T): { patch: T; removed: string[] } {
  const removed: string[] = [];
  const out: Record<string, any> = { ...patch };
  for (const field of ['content', 'notes', 'voice_content']) {
    if (field in out && isDecryptErrorText(out[field])) {
      delete out[field];
      removed.push(field);
    }
  }
  return { patch: out as T, removed };
}

/** The placeholder, also with something typed around it: what a form holds that was opened while a name couldn't be read. */
export const hasDecryptErrorText = (text: unknown): boolean =>
  typeof text === 'string' && DECRYPT_ERROR_TEXTS.some((t) => text.includes(t));

/**
 * For names and short texts from a form (goals, habits, collections): the same updates without a field that holds a
 * placeholder. What is stored stays as it is; everything else in the form is saved.
 */
export function withoutUnread<T extends Record<string, any>>(updates: T, fields: (keyof T)[]): T {
  if (!fields.some((f) => hasDecryptErrorText(updates[f]))) return updates;
  const out = { ...updates };
  for (const f of fields) if (hasDecryptErrorText(out[f])) delete out[f];
  return out;
}

/**
 * A goal's steps are saved as one list. A step whose name couldn't be read keeps its stored (encrypted) name, so ticking
 * another one never writes over it. null: a name isn't in the stored list either, the list must not be saved.
 */
export function keepStoredTitles<T extends { id?: any; title?: any }>(steps: T[], storedJson: unknown): T[] | null {
  if (!steps.some((s) => hasDecryptErrorText(s?.title))) return steps;
  let stored: any;
  try { stored = JSON.parse(String(storedJson || '[]')); } catch { return null; }
  if (!Array.isArray(stored)) return null;
  const out: T[] = [];
  for (const step of steps) {
    if (!hasDecryptErrorText(step?.title)) { out.push(step); continue; }
    const title = step.id == null ? undefined : stored.find((x: any) => x?.id === step.id)?.title;
    if (typeof title !== 'string' || !title || hasDecryptErrorText(title)) return null;
    out.push({ ...step, title });
  }
  return out;
}

const NOT_READ_YET = ['🔒 Locked', '🚫 Unreadable'];

/**
 * Reflections to show: one that couldn't be read just now ("Locked", "Unreadable") keeps the words the screen already
 * has for it. "🔐 Locked" (a locked collection) stays what it is: its words must not come back.
 */
export function keepReadableReplies<T extends { id?: any; content?: any }>(next: T[], known: unknown): T[] {
  if (!Array.isArray(next) || !Array.isArray(known)) return next;
  return next.map((reply) => {
    if (!NOT_READ_YET.includes(String(reply?.content))) return reply;
    const before = known.find((k: any) => k?.id === reply.id)?.content;
    return typeof before === 'string' && before !== '' && !isDecryptErrorText(before) ? { ...reply, content: before } : reply;
  });
}
