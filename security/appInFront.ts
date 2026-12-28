/**
 * Is the app in front right now? On a Mac the events can come in another order than on an iPhone ("active", then
 * a late "background" for the same return), so there the system itself is asked. Never throws, never waits long.
 */
import { AppState, TurboModuleRegistry } from 'react-native';
import { isRunningOnMac } from '../utils/platform';

const known = () => AppState.currentState === 'active';

export function appInFront(): Promise<boolean> {
  if (!isRunningOnMac) return Promise.resolve(known());
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(known()), 500);
    const answer = (v: boolean) => { clearTimeout(timer); resolve(v); };
    try {
      const native: any = TurboModuleRegistry.get('AppState');
      if (typeof native?.getCurrentAppState !== 'function') { answer(known()); return; }
      native.getCurrentAppState((s: any) => answer(s?.app_state === 'active'), () => answer(known()));
    } catch { answer(known()); }
  });
}
