/** safeInserts.ts for this app: where the waiting rows are kept, whose they are, and when to try again. */
import { AppState } from 'react-native';
import { encryptionService } from '../middleware/EncryptionMiddleware';
import { appStorage } from '../storage/AppStorage';
import { GUEST, SafeInserts } from './safeInserts';

/** In the app's encrypted storage, like the draft. */
const KEY = 'unsaved_rows_v1';

export const safeInserts = new SafeInserts({
  read: () => appStorage.getString(KEY),
  write: (v) => { if (v === null) appStorage.delete(KEY); else appStorage.set(KEY, v); },
  owner: () => encryptionService.signedInAccount ?? GUEST,
});

// The keys are back, or the app is being left (its timers stop then): at once.
encryptionService.onKeyChange(() => safeInserts.kick());
AppState.addEventListener('change', (state) => { if (state !== 'active') safeInserts.kick(); });
