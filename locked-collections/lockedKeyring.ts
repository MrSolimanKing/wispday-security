/**
 * One password for all locked collections, but the wrapped key is stored in EACH locked collection's
 * encrypted meta (no schema change). This file decides which copy is current and which collections
 * need the current copy written back – without the password, because a wrap is just data.
 *
 * Why this is crash-safe:
 *   - Change Password keeps the same locked key (LK); only the wrap changes. Entries are never touched.
 *   - The new wrap is made ONCE, then copied to every collection. If the app dies after 25 of 50,
 *     every collection still opens the same LK (old wrap with the old password, new wrap with the
 *     new one), and the next launch copies the newest wrap to the other 25 (`planWrapRepair`).
 *   - Generations are separate on purpose: Reset Password (forgotten) starts gen+1 for collections
 *     locked from then on; collections of older generations keep their own wrap and are never touched.
 */
import { isLockedKeyWrap, LockedKeyWrap, LockedMode, lockedModeOf } from './lockedCrypto';

/** Wraps are grouped by mode AND generation: a device-mode key and a password key never mix. */
export const ringKey = (w: LockedKeyWrap): string => `${lockedModeOf(w)}:${w.gen}`;

export interface CollectionWrapRef { collectionId: string; wrap: LockedKeyWrap | null | undefined }

/** Newest-wins order: higher wrap version, then later change time, then the wrap bytes (deterministic). */
export function compareWraps(a: LockedKeyWrap, b: LockedKeyWrap): number {
  if (a.wv !== b.wv) return a.wv - b.wv;
  if (a.at !== b.at) return a.at - b.at;
  return a.wrapped < b.wrapped ? -1 : a.wrapped > b.wrapped ? 1 : 0;
}

export function sameWrap(a: LockedKeyWrap, b: LockedKeyWrap): boolean {
  return ringKey(a) === ringKey(b) && a.wv === b.wv && a.wrapped === b.wrapped && a.salt === b.salt && a.verifier === b.verifier;
}

/** The current wrap of each generation. Invalid wraps are ignored (never chosen, never copied). */
export function currentWraps(refs: CollectionWrapRef[]): Map<string, LockedKeyWrap> {
  const out = new Map<string, LockedKeyWrap>();
  for (const r of refs) {
    if (!isLockedKeyWrap(r.wrap)) continue;
    const k = ringKey(r.wrap);
    const cur = out.get(k);
    if (!cur || compareWraps(r.wrap, cur) > 0) out.set(k, r.wrap);
  }
  return out;
}

/**
 * Collections whose wrap is older than the current wrap of the SAME generation, with the wrap to
 * write. Only copies within a generation. A collection whose wrap is unreadable is reported in
 * `broken` (left as it is; it can still be repaired from the current wrap only if its entries use
 * a known generation, decided by the caller after an unlock).
 */
export function planWrapRepair(refs: CollectionWrapRef[]): { updates: { collectionId: string; wrap: LockedKeyWrap }[]; broken: string[] } {
  const current = currentWraps(refs);
  const updates: { collectionId: string; wrap: LockedKeyWrap }[] = [];
  const broken: string[] = [];
  for (const r of refs) {
    if (!isLockedKeyWrap(r.wrap)) { broken.push(r.collectionId); continue; }
    const cur = current.get(ringKey(r.wrap))!;
    if (!sameWrap(r.wrap, cur)) updates.push({ collectionId: r.collectionId, wrap: cur });
  }
  return { updates, broken };
}

/** The next wrap version for Change Password in a generation (always above every copy seen). */
export function nextWrapVersion(refs: CollectionWrapRef[], gen: number, mode: LockedMode = 'password'): number {
  let max = 0;
  for (const r of refs) if (isLockedKeyWrap(r.wrap) && r.wrap.gen === gen && lockedModeOf(r.wrap) === mode) max = Math.max(max, r.wrap.wv);
  return max + 1;
}

/** The generation new locks use: the highest one seen (Reset Password makes a higher one). */
export function activeGeneration(refs: CollectionWrapRef[], mode: LockedMode = 'password'): number | null {
  let g: number | null = null;
  for (const r of refs) if (isLockedKeyWrap(r.wrap) && lockedModeOf(r.wrap) === mode) g = Math.max(g ?? 0, r.wrap.gen);
  return g;
}
