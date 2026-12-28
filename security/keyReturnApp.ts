/** The app's one KeyReturn (keyReturn.ts): coming back, the launch and a save that waits all use it. */
import { encryptionService } from '../middleware/EncryptionMiddleware';
import { appInFront } from './appInFront';
import { KeyReturn } from './keyReturn';

/** Set by hooks/useAppLockLifecycle (databases and sync), so that this file needs neither. */
export const keyReturnParts: { after: () => Promise<void> } = { after: async () => {} };

export const keyReturn = new KeyReturn({
  needed: () => encryptionService.keysShouldReturn,
  inFront: appInFront,
  unlock: () => encryptionService.autoUnlock(),
  wipes: () => encryptionService.wipeCount,
  wipe: () => encryptionService.lockMemory(),
  after: () => keyReturnParts.after(),
});
encryptionService.setKeyReturn(() => keyReturn.start());
