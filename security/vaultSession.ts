/**
 * Maximum Security: may the master key inside the Face ID bundle open this session? Pure; tested in
 * __tests__/vaultSession.test.ts and, with the real key code, __tests__/vaultSignOut.test.ts.
 *
 * Sign-out can't take the master key out of the bundle (that write asks for Face ID, while the app is
 * closing). So sign-outs are counted (plain store, a number only), and every bundle is written with the
 * count at that moment. A master key from before the last sign-out is ignored: Face ID then opens the
 * phone's databases only. Bundles from before this existed have no number and count as 0 = still valid,
 * so nobody signed in when the app updates is asked for anything. If the count is ever lost it reads 0:
 * the key counts as valid, never the other way round.
 */
export const masterKeyStillValid = (bundleEpoch: unknown, signOuts: number): boolean =>
  (typeof bundleEpoch === 'number' && Number.isFinite(bundleEpoch) ? bundleEpoch : 0) >= signOuts;

/**
 * After Face ID, for a signed-in account:
 *   'ready' – open the diary;  'words' – the 12 words are needed on this phone.
 */
export function decideVaultSession(s: {
  /** Signed in, and the 12 words haven't been entered since. */
  fresh: boolean;
  /** A valid master key is in memory. */
  hasMasterKey: boolean;
  /** Does that key open the account's verifier? null = the account data has none to check. */
  opensVerifier: boolean | null;
}): 'ready' | 'words' {
  if (!s.hasMasterKey) return 'words';
  if (!s.fresh) return 'ready';
  // Only possible for someone who got in this way before this fix (a later sign-out makes the old key
  // invalid): their own key stays accepted, another account's never.
  return s.opensVerifier === false ? 'words' : 'ready';
}
