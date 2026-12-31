import { useEffect, useRef } from 'react';
import { Alert, AppState } from 'react-native';
import { useTranslation } from 'react-i18next';
import {
  setMaxSecurityShieldNative,
  subscribeScreenCaptureChanged,
  subscribeScreenshotTaken,
} from '../../modules/wispday-quick-entry';
import { audioPlayback } from '../audio/audioPlayback';
import { isMaxSecurityActive } from './secureClipboard';
import { hideNamesInPlannedReminders } from './quietReminders';
import { cleanReadableLeftoversAtStart } from './readableLeftovers';
import { onHomeReady } from '../utils/appMilestones';

type Listener = () => void;
const listeners = new Set<Listener>();

/** Call whenever `max_security_enabled` changes (settings toggle, lock reset, sign-out). */
export function notifyMaxSecurityShieldChanged(): void {
  for (const fn of listeners) {
    try { fn(); } catch {}
  }
}

/**
 * Mounted once in Router. Keeps AppDelegate's native Maximum Security Shield in sync
 * (third-party keyboard block, screen recording curtain, opaque app-switcher cover,
 * keyboard-learning suppression) and warns on screenshots while Maximum Security is active.
 */
export function MaxSecurityShieldHost() {
  const { t, i18n } = useTranslation();
  const lastScreenshotAlertAt = useRef(0);

  useEffect(() => {
    const syncNative = () => {
      const enabled = isMaxSecurityActive();
      const title = t('texts:MAX_SECURITY_SHIELD:CAPTURE_TITLE', {
        defaultValue: 'Screen Recording Detected',
      }) as string;
      const subtitle = t('texts:MAX_SECURITY_SHIELD:CAPTURE_SUBTITLE', {
        defaultValue:
          'WispDay is hidden while screen recording or mirroring is active in Maximum Security mode.',
      }) as string;
      setMaxSecurityShieldNative(enabled, title, subtitle);
    };

    syncNative();
    listeners.add(syncNative);
    cleanReadableLeftoversAtStart();
    // Reminders planned before Maximum Security was on, or by an older version, still carry names.
    const quiet = () => { if (isMaxSecurityActive()) void hideNamesInPlannedReminders(); };
    listeners.add(quiet);
    onHomeReady(() => setTimeout(quiet, 8_000));

    const appSub = AppState.addEventListener('change', (state) => {
      if (state === 'active') syncNative();
    });

    const unsubCapture = subscribeScreenCaptureChanged((captured) => {
      if (captured && isMaxSecurityActive()) {
        // Pause any playing voice memo / audio file so spoken content isn't captured either.
        try { audioPlayback.pause(); } catch {}
      }
    });

    const unsubScreenshot = subscribeScreenshotTaken(() => {
      if (!isMaxSecurityActive()) return;
      const now = Date.now();
      if (now - lastScreenshotAlertAt.current < 2500) return;
      lastScreenshotAlertAt.current = now;
      Alert.alert(
        t('texts:MAX_SECURITY_SHIELD:SCREENSHOT_TITLE', {
          defaultValue: 'Screenshot Detected',
        }) as string,
        t('texts:MAX_SECURITY_SHIELD:SCREENSHOT_BODY', {
          defaultValue:
            'Screenshots aren’t encrypted and are saved to Photos outside WispDay’s vault. Delete it from Photos (and Recently Deleted) if you took it by mistake.',
        }) as string,
        [{ text: t('texts:WORDS:OK', { defaultValue: 'OK' }) as string }],
      );
    });

    return () => {
      listeners.delete(syncNative); listeners.delete(quiet);
      appSub.remove();
      unsubCapture();
      unsubScreenshot();
    };
  }, [t, i18n.language]);

  return null;
}
