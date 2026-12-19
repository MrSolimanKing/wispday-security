/** The app's crypto for sealedBox.ts: react-native-quick-crypto (Node-compatible API). */
import QuickCrypto from 'react-native-quick-crypto';
import type { CryptoLike } from './sealedBox';

export const appCrypto = QuickCrypto as unknown as CryptoLike;
