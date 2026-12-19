/**
 * Face ID item for the separate locked-collections password (one per generation, this device only).
 * iOS deletes it by itself when Face ID enrolment changes; the password still works then.
 * Never used in Maximum Security mode (lockedKeyService refuses before calling this).
 */
import * as SecureStore from 'expo-secure-store';
import type { LockedBiometricStore } from './lockedKeyService';

const OPTS: SecureStore.SecureStoreOptions = {
  keychainAccessible: SecureStore.WHEN_PASSCODE_SET_THIS_DEVICE_ONLY,
  requireAuthentication: true,
};

// Local marker (slot name only) so the app knows the item exists without showing Face ID.
let mk: any | null | undefined;
const marks = () => {
  if (mk === undefined) { try { mk = (require('react-native-mmkv') as any).createMMKV({ id: 'wispday-collection-prefs' }); } catch { mk = null; } }
  return mk;
};

export const lockedBiometricStore: LockedBiometricStore = {
  has(slot) { try { return !!marks()?.getBoolean(`bio:${slot}`); } catch { return false; } },
  async save(slot, keyB64) {
    await SecureStore.deleteItemAsync(slot).catch(() => {});
    await SecureStore.setItemAsync(slot, keyB64, OPTS);
    try { marks()?.set(`bio:${slot}`, true); } catch {}
  },
  async load(slot) {
    try {
      const v = await SecureStore.getItemAsync(slot, OPTS);
      if (!v) { try { marks()?.remove(`bio:${slot}`); } catch {} } // gone (Face ID changed): forget the marker
      return v;
    } catch { return null; }
  },
  async remove(slot) {
    await SecureStore.deleteItemAsync(slot).catch(() => {});
    try { marks()?.remove(`bio:${slot}`); } catch {}
  },
};

/** Sign-out: delete every local Face ID slot and marker stored for locked collections on this device. */
export async function clearAllLockedBiometrics(): Promise<void> {
  try {
    const m = marks();
    const allKeys: string[] = typeof m?.getAllKeys === 'function' ? m.getAllKeys() : [];
    const bioKeys = allKeys.filter((k) => k.startsWith('bio:'));
    await Promise.allSettled(
      bioKeys.map(async (k) => {
        const slot = k.slice(4);
        await SecureStore.deleteItemAsync(slot).catch(() => {});
        try { m.remove(k); } catch {}
      }),
    );
  } catch {}
}
