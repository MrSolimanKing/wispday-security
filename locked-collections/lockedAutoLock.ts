/**
 * When locked collections lock again (per device, not synced – like iOS Auto-Lock).
 *
 *   'collection' – as soon as you leave the collection (default, most private)
 *   'app'        – stays open while you use WispDay; locks when WispDay goes to the background
 *   'after1' / 'after5' – also survives a short trip to another app (copying something, a call):
 *                  locks 1 / 5 minutes after leaving WispDay
 *
 * Maximum Security and Hardware Vault: a face can be forced and the app's keys leave memory as soon
 * as it goes to the background, so only 'collection' and 'app' exist there ('after…' acts as 'app').
 * "Lock Now" always locks everything at once.
 */
export type AutoLockChoice = 'collection' | 'app' | 'after1' | 'after5';
const KEY = 'collections_autolock_v1';
const CHOICES: AutoLockChoice[] = ['collection', 'app', 'after1', 'after5'];

let mmkv: any | null | undefined;
const prefs = () => {
  if (mmkv === undefined) { try { mmkv = (require('react-native-mmkv') as any).createMMKV({ id: 'wispday-collection-prefs' }); } catch { mmkv = null; } }
  return mmkv;
};

let strictProbe: () => boolean = () => {
  try {
    const { encryptionService } = require('../middleware/EncryptionMiddleware');
    const { appStorage } = require('../storage/AppStorage');
    return encryptionService.isBiometricProtectionEnabled() || !!appStorage.getBoolean('max_security_enabled');
  } catch { return true; }
};
/** Tests only. */
export function __setStrictProbe(fn: () => boolean) { strictProbe = fn; }
export function isStrictSecurity(): boolean { return strictProbe(); }

const listeners = new Set<() => void>();
export function subscribeAutoLock(fn: () => void) { listeners.add(fn); return () => { listeners.delete(fn); }; }

/** What the user picked (stored on this device). */
export function getAutoLockChoice(): AutoLockChoice {
  try { const v = prefs()?.getString(KEY); return CHOICES.includes(v) ? v : 'collection'; } catch { return 'collection'; }
}

export function setAutoLockChoice(c: AutoLockChoice): void {
  if (!CHOICES.includes(c)) return;
  try { prefs()?.set(KEY, c); } catch {}
  listeners.forEach(fn => { try { fn(); } catch {} });
}

/** The rule actually applied now (Maximum Security / Hardware Vault clamp the timed choices). */
export function effectiveAutoLock(): AutoLockChoice {
  const c = getAutoLockChoice();
  if (isStrictSecurity() && (c === 'after1' || c === 'after5')) return 'app';
  return c;
}

export function lockOnLeavingCollection(): boolean { return effectiveAutoLock() === 'collection'; }

/** How long collections may stay open while WispDay is in the background (0 = lock at once). */
export function backgroundGraceMs(): number {
  const c = effectiveAutoLock();
  return c === 'after1' ? 60_000 : c === 'after5' ? 300_000 : 0;
}

// ── Background timing ──────────────────────────────────────────────────────────
// JS doesn't run reliably in the background, so the check happens when WispDay comes back: if the
// grace time is over, everything locks before anything is shown. A key wipe of the app (Standard
// mode wipes its main keys after ~20 s) doesn't lock collections that are still inside their grace.
let backgroundAt: number | null = null;
export function noteWentToBackground(now = Date.now()) { backgroundAt = now; }
export function noteCameBack(now = Date.now()): 'lock' | 'keep' {
  const at = backgroundAt; backgroundAt = null;
  if (at == null) return 'keep';
  return now - at >= backgroundGraceMs() ? 'lock' : 'keep';
}
/** True while WispDay is in the background but still inside the grace time. */
export function withinBackgroundGrace(now = Date.now()): boolean {
  if (backgroundAt == null) return false;
  const g = backgroundGraceMs();
  return g > 0 && now - backgroundAt < g;
}
