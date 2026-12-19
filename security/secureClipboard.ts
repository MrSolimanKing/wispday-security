import Clipboard from '@react-native-clipboard/clipboard';
import { appStorage } from '../storage/AppStorage';
import { copySensitiveNative } from '../../modules/wispday-quick-entry';

export const MAX_SECURITY_STORAGE_KEY = 'max_security_enabled';

/** True when Maximum Security mode is active on this device. */
export function isMaxSecurityActive(): boolean {
  try {
    return appStorage.getBoolean(MAX_SECURITY_STORAGE_KEY) ?? false;
  } catch {
    return false;
  }
}

/**
 * Always copies using iOS local-only expiring pasteboard (never syncs via Universal Clipboard
 * to nearby Macs/iPads and auto-expires after `seconds`). Use for recovery phrases and recovery codes.
 */
export function copySensitiveAlways(text: string, seconds = 60): void {
  if (!copySensitiveNative(text, seconds)) {
    Clipboard.setString(text);
  }
}

/**
 * Copies diary text, transcripts, reflections, or links.
 * In Maximum Security mode, routes through iOS local-only expiring pasteboard (60 s) so copied
 * diary content never leaks over Universal Clipboard / Handoff or lingers indefinitely.
 */
export function copyJournalText(text: string, seconds = 60): void {
  if (isMaxSecurityActive() && copySensitiveNative(text, seconds)) {
    return;
  }
  Clipboard.setString(text);
}
