/**
 * Locked collections – the password / key service (phase 2; screens come in phase 5).
 * Design: WISPDAY_LOCKED_COLLECTIONS_ENCRYPTION.md
 *
 * Two modes, like Apple Notes:
 *   'device'   – "Use Face ID / Passcode": the locked key is protected by the account key and opens on
 *                every device of the account after that device's own Face ID / passcode check (done by
 *                the caller). Can't be forgotten.
 *   'password' – "Separate Password": one password for all password-locked collections; forgetting it
 *                means those entries can't be opened (hint only). Face ID per device is optional and
 *                never offered in Maximum Security mode.
 *
 * The wrapped keys live inside each locked collection's encrypted meta. Writes go through
 * `deps.writeKeyedLock`, which saves locally first (PowerSync uploads later), so a crash, the app
 * closing or the server being down never leaves anything unreadable (see lockedKeyring.ts).
 *
 * Unwrapped keys are kept in RAM only while unlocked and zeroed by `lockAllKeys()`.
 */
import { Buffer } from 'buffer';
import type { CollectionLockMeta } from './collectionMeta';
import {
  checkNewLockedPassword, cleanHint, createLockedKey, hintRevealsPassword, isLockedKeyWrap, LockedCryptoLike, LockedKdf,
  LockedKeyWrap, LockedMode, lockedKeyMatches, lockedModeOf, openLockedKey, rewrapLockedKey,
} from './lockedCrypto';
import { activeGeneration, CollectionWrapRef, compareWraps, currentWraps, nextWrapVersion, planWrapRepair, ringKey } from './lockedKeyring';
import { checkLockedPasswordStrength } from './lockedPasswordStrength';

export interface LockedBiometricStore {
  /** Whether this device has the item (from a local marker; never shows Face ID). */
  has?(slot: string): boolean;
  save(slot: string, keyB64: string): Promise<void>;
  /** Shows Face ID / Touch ID. Null when cancelled, missing or invalidated. */
  load(slot: string): Promise<string | null>;
  remove(slot: string): Promise<void>;
}

export interface LockedKeyDeps {
  crypto: LockedCryptoLike;
  /** Master key (guests: guest key). Null while the app's keys are locked. */
  getAccountKey(): Buffer | null;
  listKeyedCollections(): { collectionId: string; lock: CollectionLockMeta }[];
  /** Saves the collection's lock meta (local first, synced later). Must reject on failure. */
  writeKeyedLock(collectionId: string, lock: CollectionLockMeta): Promise<void>;
  pickKdf(): Promise<LockedKdf>;
  isMaxSecurity(): boolean;
  biometric?: LockedBiometricStore;
  /** Per-device id for the Face ID slot name (e.g. user id), so accounts never share a slot. */
  slotOwner(): string;
  /**
   * Safety net: every wrap this device has ever seen (local copy). If a collection holding the only
   * copy is deleted (or an older app version drops it), entries locked with it can still be opened.
   */
  cachedWraps?(): LockedKeyWrap[];
  now?(): number;
}

export type PasswordSetupResult =
  | 'ok' | 'already_set' | 'no_account_key' | 'weak' | 'hint_reveals'
  | 'empty' | 'too_short' | 'too_long' | 'mismatch';
export type UnlockResult = 'ok' | 'wrong' | 'no_account_key' | 'kdf_unavailable' | 'no_password' | 'cancelled';

let deps: LockedKeyDeps | null = null;
const keys = new Map<string, Buffer>();          // ringKey → LK (RAM only while unlocked)
let pending: { wrap: LockedKeyWrap; lk: Buffer } | null = null; // new password not yet saved in any collection
const listeners = new Set<() => void>();

export function configureLockedKeys(d: LockedKeyDeps): void { deps = d; }
const D = (): LockedKeyDeps => { if (!deps) throw new Error('locked keys not configured'); return deps; };
const now = () => (D().now ? D().now!() : Date.now());
const emit = () => listeners.forEach(fn => { try { fn(); } catch {} });
export function subscribeLockedKeys(fn: () => void): () => void { listeners.add(fn); return () => { listeners.delete(fn); }; }

function refs(): CollectionWrapRef[] {
  return D().listKeyedCollections().map(c => ({ collectionId: c.collectionId, wrap: c.lock?.wrap ?? null }));
}

/** Collection copies + the local safety-net copies (read-only: never written back, never repaired). */
function refsWithCache(): CollectionWrapRef[] {
  const cached = (D().cachedWraps?.() ?? []).map((w, i) => ({ collectionId: `__cache_${i}`, wrap: w }));
  return [...refs(), ...cached];
}

function remember(wrap: LockedKeyWrap, lk: Buffer) {
  const k = ringKey(wrap);
  const old = keys.get(k);
  if (old && old !== lk) old.fill(0);
  keys.set(k, lk);
  emit();
}

/** Zeroes every unlocked key (Lock Now, app background lock, sign-out). */
export function lockAllKeys(): void {
  keys.forEach(k => k.fill(0));
  keys.clear();
  if (pending) { pending.lk.fill(0); pending = null; }
  emit();
}

export function isRingUnlocked(mode: LockedMode, gen: number): boolean { return keys.has(`${mode}:${gen}`); }

/** The unlocked key for a ring, or null. Callers must not keep it beyond the operation. */
export function getUnlockedKey(mode: LockedMode, gen: number): Buffer | null { return keys.get(`${mode}:${gen}`) ?? null; }

/** Every unlocked key of a generation (both modes); field decryption tries them (GCM rejects a wrong key). */
export function unlockedKeysForGen(gen: number): Buffer[] {
  return (['password', 'device'] as LockedMode[]).map(m => keys.get(`${m}:${gen}`)).filter(Boolean) as Buffer[];
}

export interface LockedSetup {
  hasPassword: boolean;
  passwordGen: number | null;
  hint: string | null;
  hasDeviceKey: boolean;
  biometricAllowed: boolean;
}

/** The hint of one generation's password (the collection's own), or of the newest one. */
export function lockedHintFor(gen?: number | null): string | null {
  const g = gen ?? getLockedSetup().passwordGen;
  if (g == null) return null;
  return wrapsOfRing('password', g)[0]?.hint ?? null;
}

export function getLockedSetup(): LockedSetup {
  const r = refsWithCache();
  const pg = pending ? Math.max(pending.wrap.gen, activeGeneration(r, 'password') ?? 0) : activeGeneration(r, 'password');
  const cur = pg != null ? (pending?.wrap.gen === pg ? pending.wrap : currentWraps(r).get(`password:${pg}`)) : null;
  return {
    hasPassword: pg != null,
    passwordGen: pg,
    hint: cur?.hint ?? null,
    hasDeviceKey: activeGeneration(r, 'device') != null,
    biometricAllowed: !D().isMaxSecurity() && !!D().biometric,
  };
}

async function makePassword(password: string, verify: string, hint: string | null | undefined, gen: number): Promise<PasswordSetupResult> {
  const basic = checkNewLockedPassword(password, verify);
  if (basic) return basic;
  if (!checkLockedPasswordStrength(password).acceptable) return 'weak';
  if (hintRevealsPassword(hint, password)) return 'hint_reveals';
  const accountKey = D().getAccountKey();
  if (!accountKey) return 'no_account_key';
  const { lk, wrap } = await createLockedKey(D().crypto, { password, accountKey, gen, kdf: await D().pickKdf(), hint: cleanHint(hint) });
  if (pending) pending.lk.fill(0);
  pending = { wrap, lk };
  remember(wrap, lk);
  return 'ok';
}

/** First password. Held in RAM until the first collection is locked with it (`wrapForNewLock`). */
export async function setupLockedPassword(password: string, verify: string, hint?: string | null): Promise<PasswordSetupResult> {
  if (getLockedSetup().hasPassword) return 'already_set';
  return makePassword(password, verify, hint, 1);
}

/**
 * Forgot the password: a NEW password and key (next generation) for collections locked from now on.
 * Collections locked before keep their old password and are never touched or deleted.
 */
export async function resetLockedPassword(password: string, verify: string, hint?: string | null): Promise<PasswordSetupResult> {
  const g = getLockedSetup().passwordGen ?? 0;
  // Collections that are OPEN right now (their key is in memory) move to the new password too:
  // the key is the same, only its wrapper changes, so no entry is touched. If the newest password's
  // collections are open, that's all a reset needs (no new key). Closed ones can't be moved without
  // the old password; they keep it, and new locks get a new key (forgot-password case).
  if (g > 0 && getUnlockedKey('password', g)) {
    const basic = checkNewLockedPassword(password, verify);
    if (basic) return basic;
    if (!checkLockedPasswordStrength(password).acceptable) return 'weak';
    if (hintRevealsPassword(hint, password)) return 'hint_reveals';
    if (!D().getAccountKey()) return 'no_account_key';
    await moveOpenGenerations(password, hint);
    return 'ok';
  }
  const r = await makePassword(password, verify, hint, g + 1);
  if (r === 'ok') await moveOpenGenerations(password, hint, g + 1);
  return r;
}

/** How many password-locked collections a reset would move (open) or leave on the old password (closed). */
export function lockedResetPreview(): { open: number; closed: number } {
  let open = 0, closed = 0;
  for (const c of D().listKeyedCollections()) {
    const w = c.lock?.wrap;
    if (!isLockedKeyWrap(w) || lockedModeOf(w) !== 'password') continue;
    if (getUnlockedKey('password', w.gen)) open++; else closed++;
  }
  return { open, closed };
}

/** New wrapper (password + hint) for one generation's key, written to its collections. */
async function rewrapGeneration(gen: number, lk: Buffer, password: string, hint: string | null | undefined, kdf: LockedKdf, accountKey: Buffer): Promise<{ updated: number; failed: string[] }> {
  const r = refsWithCache();
  const wrap = await rewrapLockedKey(D().crypto, {
    lk, password, accountKey, gen, kdf,
    wv: Math.max(nextWrapVersion(r, gen, 'password'), pending && pending.wrap.gen === gen ? pending.wrap.wv + 1 : 0),
    now: now(), hint: cleanHint(hint),
  });
  remember(wrap, lk);
  if (pending && pending.wrap.gen === gen) pending = { wrap, lk };
  const failed: string[] = [];
  let updated = 0;
  for (const c of D().listKeyedCollections()) {
    const w = c.lock?.wrap;
    if (!isLockedKeyWrap(w) || lockedModeOf(w) !== 'password' || w.gen !== gen) continue;
    try { await D().writeKeyedLock(c.collectionId, { ...c.lock, wrap, updatedAt: now() }); updated++; }
    catch { failed.push(c.collectionId); }
  }
  return { updated, failed };
}

/** Every password generation whose key is open (except `skip`) gets the new password. */
async function moveOpenGenerations(password: string, hint: string | null | undefined, skip?: number): Promise<void> {
  const accountKey = D().getAccountKey();
  if (!accountKey) return;
  let kdf: LockedKdf | null = null;
  for (const g of passwordGens()) {
    if (g === skip) continue;
    const lk = getUnlockedKey('password', g);
    if (!lk) continue;
    kdf = kdf ?? await D().pickKdf();
    try { await rewrapGeneration(g, lk, password, hint, kdf, accountKey); } catch { /* keeps its old password */ }
  }
}

/**
 * The wrap to store in a collection that is being locked, plus the key to encrypt its entries.
 * 'password' needs the password set and unlocked; 'device' creates its key on first use.
 */
export async function wrapForNewLock(mode: LockedMode): Promise<{ wrap: LockedKeyWrap; lk: Buffer } | 'no_password' | 'needs_unlock' | 'no_account_key'> {
  const r = refsWithCache();
  if (mode === 'password') {
    const setup = getLockedSetup();
    if (!setup.hasPassword || setup.passwordGen == null) return 'no_password';
    const wrap = pending && pending.wrap.gen === setup.passwordGen ? pending.wrap : currentWraps(r).get(`password:${setup.passwordGen}`);
    const lk = getUnlockedKey('password', setup.passwordGen);
    if (!wrap || !lk) return 'needs_unlock';
    return { wrap, lk };
  }
  const g = activeGeneration(r, 'device');
  if (g != null) {
    const wrap = currentWraps(r).get(`device:${g}`)!;
    let lk = getUnlockedKey('device', g);
    if (!lk) {
      const res = await unlockDeviceKeys();
      if (res !== 'ok') return res === 'no_account_key' ? 'no_account_key' : 'needs_unlock';
      lk = getUnlockedKey('device', g);
    }
    return lk ? { wrap, lk } : 'needs_unlock';
  }
  const accountKey = D().getAccountKey();
  if (!accountKey) return 'no_account_key';
  const { lk, wrap } = await createLockedKey(D().crypto, { password: '', accountKey, gen: 1, kdf: { alg: 'account' } });
  remember(wrap, lk);
  return { wrap, lk };
}

/** The first collection saved with the pending password makes it permanent. */
export function notePendingSaved(wrap: LockedKeyWrap): void {
  if (pending && ringKey(pending.wrap) === ringKey(wrap)) pending = null; // the key stays unlocked in `keys`
}

/** Distinct wraps of a ring, newest first (older copies too: a half-finished Change Password). */
function wrapsOfRing(mode: LockedMode, gen?: number): LockedKeyWrap[] {
  const all: LockedKeyWrap[] = [];
  for (const r of refsWithCache()) {
    const w = r.wrap;
    if (!isLockedKeyWrap(w) || lockedModeOf(w) !== mode || (gen != null && w.gen !== gen)) continue;
    if (!all.some(x => ringKey(x) === ringKey(w) && x.wv === w.wv && x.wrapped === w.wrapped)) all.push(w);
  }
  if (pending && lockedModeOf(pending.wrap) === mode && (gen == null || pending.wrap.gen === gen)) all.push(pending.wrap);
  return all.sort((a, b) => (a.gen !== b.gen ? b.gen - a.gen : -compareWraps(a, b)));
}

/** Unlocks password-locked collections. `gen` limits it to one generation (a collection's own). */
export async function unlockWithPassword(password: string, gen?: number): Promise<UnlockResult> {
  const accountKey = D().getAccountKey();
  if (!accountKey) return 'no_account_key';
  const wraps = wrapsOfRing('password', gen);
  if (!wraps.length) return 'no_password';
  let opened = false, kdfMissing = false;
  const done = new Set<number>();
  for (const w of wraps) {
    if (done.has(w.gen)) continue;
    try {
      const lk = await openLockedKey(D().crypto, { wrap: w, password, accountKey });
      if (lk) { remember(w, lk); done.add(w.gen); opened = true; await addBiometricFor(w.gen, lk); }
    } catch (e: any) {
      if (String(e?.message) === 'kdf_unavailable') kdfMissing = true; else throw e;
    }
  }
  if (opened) { repairLockedWraps().catch(() => {}); return 'ok'; }
  return kdfMissing ? 'kdf_unavailable' : 'wrong';
}

/** Device mode: call AFTER the device's own Face ID / passcode check succeeded. */
export async function unlockDeviceKeys(): Promise<UnlockResult> {
  const accountKey = D().getAccountKey();
  if (!accountKey) return 'no_account_key';
  const wraps = wrapsOfRing('device');
  if (!wraps.length) return 'no_password';
  let opened = false;
  const done = new Set<number>();
  for (const w of wraps) {
    if (done.has(w.gen)) continue;
    const lk = await openLockedKey(D().crypto, { wrap: w, password: '', accountKey });
    if (lk) { remember(w, lk); done.add(w.gen); opened = true; }
  }
  return opened ? 'ok' : 'wrong';
}

export type ChangePasswordResult =
  | { result: 'ok'; updated: number; failed: string[] }
  | { result: Exclude<PasswordSetupResult, 'ok' | 'already_set'> | 'wrong' | 'no_password' | 'kdf_unavailable' };

/**
 * Change Password (knows the old one): the same key, a new wrap, copied to every collection of the
 * current generation. Entries are never touched. Interrupted copies are finished by `repairLockedWraps`.
 */
export async function changeLockedPassword(oldPassword: string, newPassword: string, verify: string, hint?: string | null): Promise<ChangePasswordResult> {
  const setup = getLockedSetup();
  if (!setup.hasPassword || setup.passwordGen == null) return { result: 'no_password' };
  const basic = checkNewLockedPassword(newPassword, verify);
  if (basic) return { result: basic };
  if (!checkLockedPasswordStrength(newPassword).acceptable) return { result: 'weak' };
  if (hintRevealsPassword(hint, newPassword)) return { result: 'hint_reveals' };
  const accountKey = D().getAccountKey();
  if (!accountKey) return { result: 'no_account_key' };

  // Every generation the old password opens is changed, not only the newest one. After a Reset
  // Password, older collections keep the old password: typing that one here used to say "Wrong
  // password" although it had just opened the collection. Now it moves those to the new password.
  const all = wrapsOfRing('password');
  const gens = [...new Set(all.map(w => w.gen))];
  const opened = new Map<number, Buffer>();
  let kdfMissing = false;
  for (const g of gens) {
    for (const w of all.filter(x => x.gen === g)) {
      let lk: Buffer | null = null;
      try { lk = await openLockedKey(D().crypto, { wrap: w, password: oldPassword, accountKey }); }
      catch (e: any) { if (String(e?.message) === 'kdf_unavailable') { kdfMissing = true; continue; } throw e; }
      if (lk) { opened.set(g, lk); break; }
    }
  }
  if (typeof __DEV__ !== 'undefined' && __DEV__) console.log('[Locked] change password: generations', gens, 'wraps', all.length, 'opened', [...opened.keys()], kdfMissing ? '(kdf missing)' : '');
  if (!opened.size) return { result: kdfMissing ? 'kdf_unavailable' : 'wrong' };

  const kdf = await D().pickKdf();
  const failed: string[] = [];
  let updated = 0;
  for (const [gen, lk] of opened) {
    const res = await rewrapGeneration(gen, lk, newPassword, hint, kdf, accountKey);
    updated += res.updated; failed.push(...res.failed);
  }
  // The Face ID copy holds the key itself, not the password, so it stays valid.
  return { result: 'ok', updated, failed };
}

/**
 * Copies the newest wrap of each ring into collections that still hold an older copy. Needs no
 * password. Run at launch, after sync, and after an unlock. Never touches entries.
 */
export async function repairLockedWraps(): Promise<{ updated: number; failed: string[]; broken: string[] }> {
  const list = D().listKeyedCollections();
  const plan = planWrapRepair(list.map(c => ({ collectionId: c.collectionId, wrap: c.lock?.wrap ?? null })));
  const failed: string[] = [];
  let updated = 0;
  for (const u of plan.updates) {
    const c = list.find(x => x.collectionId === u.collectionId);
    if (!c) continue;
    try { await D().writeKeyedLock(c.collectionId, { ...c.lock, wrap: u.wrap, updatedAt: now() }); updated++; }
    catch { failed.push(c.collectionId); }
  }
  return { updated, failed, broken: plan.broken };
}

// ── Face ID for the separate password (per device, optional) ───────────────────

const bioSlot = (gen: number) => `wd_locked_bio_v1_${D().slotOwner()}_${gen}`;

/** True when Face ID for the password is turned on on this device (and allowed right now). */
export function isLockedBiometricEnabled(gen: number): boolean {
  try { return !!deps?.biometric?.has?.(bioSlot(gen)) && !D().isMaxSecurity(); } catch { return false; }
}

/** Stores the CURRENT password key behind Face ID on this device. Not allowed in Maximum Security. */
export async function enableLockedBiometric(): Promise<'ok' | 'not_allowed' | 'needs_unlock' | 'no_password'> {
  const setup = getLockedSetup();
  if (!setup.biometricAllowed) return 'not_allowed';
  if (setup.passwordGen == null) return 'no_password';
  const lk = getUnlockedKey('password', setup.passwordGen);
  if (!lk) return 'needs_unlock';
  await D().biometric!.save(bioSlot(setup.passwordGen), lk.toString('base64'));
  // Older passwords (collections locked before a Reset) that are open right now get Face ID too;
  // the others get it the next time they're opened with their password (see unlockWithPassword).
  for (const g of passwordGens()) {
    if (g === setup.passwordGen) continue;
    const k = getUnlockedKey('password', g);
    if (k) await D().biometric!.save(bioSlot(g), k.toString('base64')).catch(() => {});
  }
  return 'ok';
}

function passwordGens(): number[] {
  return [...new Set(wrapsOfRing('password').map(w => w.gen))];
}

/** Face ID is turned on for the password on this device (for any of its generations). */
function biometricOnHere(): boolean {
  try {
    const has = deps?.biometric?.has;
    return !!has && !D().isMaxSecurity() && passwordGens().some(g => !!has(bioSlot(g)));
  } catch { return false; }
}

/** After a password unlock: with Face ID on, a generation that doesn't have it yet gets it now. */
async function addBiometricFor(gen: number, lk: Buffer): Promise<void> {
  try {
    const b = D().biometric;
    if (!b?.has || b.has(bioSlot(gen)) || !biometricOnHere()) return;
    await b.save(bioSlot(gen), lk.toString('base64'));
  } catch { /* Face ID stays off for this one; the password still works */ }
}

export async function disableLockedBiometric(gen?: number): Promise<void> {
  const b = D().biometric;
  if (!b) return;
  // No gen: Face ID off for the password on this device, every generation.
  const gs = gen != null ? [gen] : passwordGens();
  for (const g of gs) await b.remove(bioSlot(g)).catch(() => {});
}

/** Unlocks a password generation with Face ID. The key read back must match the synced wrap. */
export async function unlockWithBiometric(gen?: number): Promise<UnlockResult> {
  const setup = getLockedSetup();
  if (!setup.biometricAllowed) return 'cancelled';
  const g = gen ?? setup.passwordGen;
  if (g == null) return 'no_password';
  const wrap = wrapsOfRing('password', g)[0];
  if (!wrap) return 'no_password';
  if (D().biometric?.has && !D().biometric!.has!(bioSlot(g))) return 'cancelled';
  const raw = await D().biometric!.load(bioSlot(g)).catch(() => null);
  if (!raw) return 'cancelled';
  const lk = Buffer.from(raw, 'base64');
  if (!lockedKeyMatches(D().crypto, lk, wrap)) { lk.fill(0); await disableLockedBiometric(g); return 'wrong'; }
  remember(wrap, lk);
  return 'ok';
}

/** Test helper. */
export function __resetLockedKeysForTests(): void { lockAllKeys(); deps = null; listeners.clear(); }


/** Which kind of lock holds a generation's key (device first), from collections + the local copies. */
export function ringModesForGen(gen: number): LockedMode[] {
  const out: LockedMode[] = [];
  for (const r of refsWithCache()) {
    if (!isLockedKeyWrap(r.wrap) || r.wrap.gen !== gen) continue;
    const m = lockedModeOf(r.wrap);
    if (!out.includes(m)) out.push(m);
  }
  return out.sort((a) => (a === 'device' ? -1 : 1));
}


/** The newest known wrap of a ring (collections, the local copies, or a just-made one). */
export function knownWrapFor(mode: LockedMode, gen: number): LockedKeyWrap | null {
  const all = wrapsOfRing(mode, gen);
  if (all.length) return all[0];
  return null;
}
