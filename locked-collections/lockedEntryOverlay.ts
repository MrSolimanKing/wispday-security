/**
 * Locked collections – the read path (step 3).
 *
 * Entries in a locked collection are stored with "WLC1~…" fields (collection key). The local mirror
 * only ever holds the placeholder LOCKED_COLLECTION_TEXT for them. While the collection's key is
 * unlocked, this module reads the raw encrypted row from PowerSync, decrypts it in RAM and lays the
 * text over the mirror item (`applyLockedOverlay`, called by transformMirrorToItem).
 * Nothing decrypted here is ever written to disk, cached in the mirror or the search index.
 * Everything is dropped the moment any locked key is locked again.
 */
import { LOCKED_COLLECTION_TEXT } from '../utils/decryptErrorText';
import { decryptLockedField, isLockedField, LockedCryptoLike, lockedFieldGen } from './lockedCrypto';
import { subscribeLockedKeys, unlockedKeysForGen } from './lockedKeyService';

/** Item columns that are encrypted with the collection key when an entry is locked. */
export const LOCKED_TEXT_FIELDS = ['content', 'notes', 'voice_content'] as const;
export const LOCKED_JSON_FIELDS = ['location', 'categories'] as const;
/** Retired AI fields: never shown, but locked too so no readable copy stays outside the lock. */
export const LOCKED_AI_FIELDS = ['itemSummery', 'item_coach_content', 'generated_item_coach_content', 'item_content_insight'] as const;
export const LOCKED_REPLY_FIELD = 'reply_content';

export interface RawLockedRow {
  id: string;
  content?: string | null; notes?: string | null; voice_content?: string | null;
  location?: string | null; categories?: string | null;
  replies?: { id: string; content: string | null }[];
}

export interface LockedOverlay {
  content?: string; notes?: string; voice_content?: string;
  location?: any | null; categories?: any[];
  replies?: Record<string, string>;
}

type Reader = (ids: string[]) => Promise<RawLockedRow[]>;
type Notifier = (ids: string[]) => void;

let crypto: LockedCryptoLike | null = null;
let reader: Reader | null = null;
let notifier: Notifier | null = null;
const overlay = new Map<string, LockedOverlay>();
const wanted = new Set<string>();
let flushTimer: ReturnType<typeof setTimeout> | null = null;
let epoch = 0; // bumps on every lock, so a load that started before a lock is thrown away

export function configureLockedOverlay(p: { crypto: LockedCryptoLike; reader: Reader; notify: Notifier }): void {
  crypto = p.crypto; reader = p.reader; notifier = p.notify;
}

/** Decrypts one locked value with whichever unlocked key fits. Null when locked / not ours / tampered. */
export function decryptLockedValue(value: unknown, itemId: string, field: string): string | null {
  if (!crypto || !isLockedField(value)) return null;
  const gen = lockedFieldGen(value);
  if (gen == null) return null;
  for (const lk of unlockedKeysForGen(gen)) {
    try { return decryptLockedField(crypto, { lk, itemId, field, value }); } catch { /* next key */ }
  }
  return null;
}

function jsonField(raw: string | null | undefined, itemId: string, field: string): any | undefined {
  if (!raw) return undefined;
  let v: any = raw;
  try { v = JSON.parse(raw); } catch { /* the column may hold the locked string itself */ }
  if (!isLockedField(v)) return undefined;
  const dec = decryptLockedValue(v, itemId, field);
  if (dec == null) return undefined;
  try { return JSON.parse(dec); } catch { return undefined; }
}

/** Pure: builds the overlay for one raw row (only the fields this key could open). */
export function buildOverlay(row: RawLockedRow): LockedOverlay | null {
  const o: LockedOverlay = {};
  let any = false;
  for (const f of LOCKED_TEXT_FIELDS) {
    const d = decryptLockedValue(row[f], row.id, f);
    if (d != null) { o[f] = d; any = true; }
  }
  const loc = jsonField(row.location, row.id, 'location');
  if (loc !== undefined) { o.location = loc; any = true; }
  const cats = jsonField(row.categories, row.id, 'categories');
  if (Array.isArray(cats)) { o.categories = cats; any = true; }
  for (const r of row.replies ?? []) {
    const d = decryptLockedValue(r.content, r.id, LOCKED_REPLY_FIELD);
    if (d != null) { (o.replies ??= {})[r.id] = d; any = true; }
  }
  return any ? o : null;
}

/** Loads (or reloads) these entries into the RAM overlay. Safe to call often. */
export async function loadLockedEntries(ids: string[]): Promise<number> {
  if (!reader || !ids.length) return 0;
  const myEpoch = epoch;
  const rows = await reader(ids);
  if (myEpoch !== epoch) return 0; // locked meanwhile: keep nothing
  const changed: string[] = [];
  for (const row of rows) {
    const o = buildOverlay(row);
    if (o) { overlay.set(row.id, o); changed.push(row.id); }
  }
  if (changed.length) notifier?.(changed);
  return changed.length;
}

/** Asks for an entry that shows the placeholder (batched; only when some locked key is unlocked). */
function want(id: string) {
  if (overlay.has(id) || wanted.has(id) || !reader) return;
  wanted.add(id);
  if (!flushTimer) {
    flushTimer = setTimeout(() => {
      flushTimer = null;
      const ids = [...wanted]; wanted.clear();
      loadLockedEntries(ids).catch(() => {});
    }, 30);
  }
}

let anyUnlocked = false;
export function setAnyLockedKeyUnlocked(v: boolean) { anyUnlocked = v; }

/** Called by transformMirrorToItem. Returns the item with RAM-decrypted text, or unchanged. */
export function applyLockedOverlay<T extends Record<string, any>>(item: T): T {
  const isPlaceholder = item?.content === LOCKED_COLLECTION_TEXT || item?.notes === LOCKED_COLLECTION_TEXT
    || item?.voice_content === LOCKED_COLLECTION_TEXT;
  if (!isPlaceholder) return item;
  const o = overlay.get(item.id);
  if (!o) { if (anyUnlocked) want(item.id); return item; }
  const out: Record<string, any> = { ...item };
  for (const f of LOCKED_TEXT_FIELDS) if (o[f] !== undefined) out[f] = o[f];
  if (o.location !== undefined) out.location = o.location;
  if (o.categories) out.categories = o.categories;
  if (o.replies && Array.isArray(item.item_replies)) {
    out.item_replies = item.item_replies.map((r: any) => (o.replies![r.id] !== undefined ? { ...r, content: o.replies![r.id] } : r));
  }
  return out as T;
}

/** True when this item still shows the locked placeholder (lists must not cache it). */
export function isLockedPlaceholderItem(item: any): boolean {
  return item?.content === LOCKED_COLLECTION_TEXT || item?.notes === LOCKED_COLLECTION_TEXT || item?.voice_content === LOCKED_COLLECTION_TEXT;
}

/** Drops every decrypted text (Lock Now, app lock, sign-out, any key locked). */
export function clearLockedOverlay(): void {
  epoch++;
  const ids = [...overlay.keys()];
  overlay.clear(); wanted.clear();
  if (flushTimer) { clearTimeout(flushTimer); flushTimer = null; }
  if (ids.length) notifier?.(ids);
}

export function hasLockedOverlay(id: string): boolean { return overlay.has(id); }

/** The text the user just typed for a locked entry (RAM only), so the screen doesn't flash "Locked". */
export function primeLockedOverlay(id: string, plain: LockedOverlay): void {
  if (!id || !anyUnlocked) return;
  const cur = overlay.get(id) ?? {};
  const next: LockedOverlay = { ...cur, ...plain, replies: { ...(cur.replies ?? {}), ...(plain.replies ?? {}) } };
  overlay.set(id, next);
}

// Any change to the unlocked keys: a lock drops everything (simplest safe rule).
let lastCount = -1;
export function startLockedOverlayKeyWatch(countUnlocked: () => number): () => void {
  return subscribeLockedKeys(() => {
    const n = countUnlocked();
    setAnyLockedKeyUnlocked(n > 0);
    if (lastCount >= 0 && n < lastCount) clearLockedOverlay();
    lastCount = n;
  });
}

/** Test helper. */
export function __resetLockedOverlayForTests() { clearLockedOverlay(); crypto = null; reader = null; notifier = null; anyUnlocked = false; lastCount = -1; }

/**
 * For exports reading mirror rows: entries of locked collections are decrypted in memory (only
 * while their collection is unlocked) and laid over the rows; rows that still can't be read are
 * dropped, so a placeholder is never exported as text.
 */
export async function openLockedRowsForExport<T extends Record<string, any>>(rows: T[]): Promise<T[]> {
  const need = rows.filter(r => isLockedPlaceholderItem(r) && !overlay.has(r.id)).map(r => r.id);
  if (need.length) { try { await loadLockedEntries(need); } catch { /* left out below */ } }
  const out: T[] = [];
  for (const r of rows) {
    if (!isLockedPlaceholderItem(r)) { out.push(r); continue; }
    const o: Record<string, any> = applyLockedOverlay(r);
    if (isLockedPlaceholderItem(o)) continue;
    const ov = overlay.get(r.id);
    // Raw mirror rows keep replies / location / tags as JSON strings.
    if (ov?.replies && typeof o.replies_json === 'string') {
      try {
        const reps = JSON.parse(o.replies_json);
        if (Array.isArray(reps)) o.replies_json = JSON.stringify(reps.map((x: any) => (ov.replies![x?.id] !== undefined ? { ...x, content: ov.replies![x.id] } : x)));
      } catch {}
    }
    if (ov?.location !== undefined && 'location_json' in o) o.location_json = JSON.stringify(ov.location ?? null);
    if (ov?.categories && 'categories_json' in o) o.categories_json = JSON.stringify(ov.categories);
    out.push(o as T);
  }
  return out;
}


/** RAM-only search over decrypted locked entries (every term must appear). */
export function searchLockedOverlay(terms: string[], normalize: (s: string) => string, limit = 200): string[] {
  if (!terms.length || !overlay.size) return [];
  const out: string[] = [];
  overlay.forEach((o, id) => {
    if (out.length >= limit) return;
    const parts = [o.content, o.notes, o.voice_content, ...(o.replies ? Object.values(o.replies) : [])];
    if (Array.isArray(o.categories)) for (const c of o.categories) parts.push(typeof c === 'string' ? c : (c?.name ?? c?.display_name ?? ''));
    const hay = ' ' + normalize(parts.filter(Boolean).join(' '));
    if (terms.every(t => hay.includes(t))) out.push(id);
  });
  return out;
}
