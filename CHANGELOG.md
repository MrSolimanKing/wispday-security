# Changelog

Security-relevant changes to the published WispDay security layer.
Each entry names the WispDay iOS version that contains it.

## v1.7.1 — December 2026

### Security advisory: some text could reach the server without end-to-end encryption

**What:** Two gaps, both found in our own review of the code.

1. *Guests who signed up.* Habits, goals and collections created before signing up are kept as plain text in the
   phone's encrypted database. At sign-up they were re-encrypted there, but the list of changes still to be sent kept
   their first version. So their names and descriptions (also a goal's "why", milestones, and notes on a habit day) were
   sent once as readable text, and replaced by the encrypted version right after for names and descriptions. A goal's
   "why" and habit-day notes stayed readable until they were next edited. Diary entries were not part of this: a guest's
   entries are encrypted with the phone's own key.
2. *Failed encryption.* If encrypting itself failed although the key was there, the text was stored as it was and could
   sync that way. We have never seen this happen.

In both cases the text was protected only by HTTPS and access control on the server.

**Who:** 1: people who used WispDay as a guest, created a habit, goal or collection, and then signed up, on 1.7.0 or
earlier. 2: any signed-in account in theory.

**Fix:** Saving encrypts or stops (`seal()`), and a separate check before every upload makes sure each private field is
encrypted with the account's key (`database/outgoingSeal.ts`). Tests: `test-vectors/neverPlain.test.ts`.

**Action needed:** Update to 1.7.1.

### Also in this release

- **Nothing written is lost on the way:** new entries, replies and edits are kept in the app's encrypted storage until
  they are really in the database, also when the app is closed (`saving/safeInserts.ts`).
- **Signing out** asks first when something on the phone hasn't reached the server yet.
- **App Lock:** setting up a passcode sends nothing any more. Until 1.7.0, people who gave an optional recovery email had
  their App Lock passcode sent to the server, so it could be emailed back. It opens the app's lock screen only, never the
  encryption. Email recovery still works for people who set it up; setting a new passcode on 1.7.1 no longer uses it.
  Accounts can now use their 12 words instead, checked on the phone.
- **Readable copies on the phone:** the quick export (JSON / PDF) stayed in the app's Documents folder after sharing. It
  is now made in a folder iOS doesn't back up and removed after sharing, and older ones are deleted at the next start, with
  any decrypted temporary file left by an interrupted share (`security/readableLeftovers.ts`).
- **Goal reminders** no longer show a goal's name in Maximum Security (`security/quietReminders.ts`), like habits.
- **Error texts never replace real words:** a field that shows "Locked" or "Unreadable" on the phone is left out of every change
  sent to the server, and isn't saved over the stored text (`database/outgoingSeal.ts`, `utils/decryptErrorText.ts`).
- **Specification:** the list of what the server can see now names habit units and habit and goal categories. They were always
  readable there; the list left them out.
- **Newly published:** `database/outgoingSeal.ts`, `database/ServerConnector.ts`, `saving/`, `utils/encryptionSetupGuard.ts`,
  `utils/decryptErrorText.ts`.

## v1.7.0 — December 2026

### Security advisory: a save without the key could be stored without end-to-end encryption

**What:** When WispDay leaves the screen, the encryption key is wiped from memory and read
back from the Keychain on return. If the Keychain refused at that moment (seen on a Mac that
woke behind its login screen), the key was missing while the app was open. Something saved
in exactly that state could be stored as readable text, or a file's key could be wrapped with the
device's own key instead of the account's. For a signed-in account, such text could then sync to
WispDay's server without end-to-end encryption, protected only by HTTPS and access control.

**Who:** Signed-in accounts on 1.6.0 and earlier, in Standard mode, only for something saved during such a
moment. Everything saved while the key was in memory, which is the normal case, was encrypted.

**Fix:** The app keeps asking for the key until the Keychain answers (`security/keyReturn.ts`), and
nothing private can be saved without it: `encrypt()` throws, `wrapDEK()` refuses the device's key for an
account's file, and every save waits first (`accountKeyMissing`, `waitForWriteKey` in
`middleware/EncryptionMiddleware.ts`).

**Action needed:** Update to 1.7.0.

It was found during our own testing. We have no reports of it affecting anyone.

### Also in this release

- **Habit reminders** no longer show the habit's name on the lock screen in Maximum Security.
- **Lock screen:** people entering their 12 words, and guests, are no longer sent back to the lock
  screen by a glance at Control Center.
- **Newly published:** `security/keyReturn.ts`, `security/keyReturnApp.ts`, `security/appInFront.ts`.
- **Updated to the shipping code:** `EncryptionMiddleware.ts`, `useAppLockLifecycle.ts`,
  `wipeLocalData.ts`, `MigrateLocalDataToEncrypted.ts`, `backup/format.ts`,
  `WispdayEncryptedImageView.tsx`, audio, video and PDF encryption.

## v1.6.0 — December 2026

### Security advisory: Face ID could reopen the diary after signing out in Maximum Security

**What:** Signing out deleted the local data, but in Maximum Security the old master key stayed inside
the Face ID item. After signing in again with the same account, Face ID alone could open the
diary without the 12 words. That weakened "sign out before travelling and keep the words at home".

**Who:** People who signed out with Maximum Security on. The key was never readable without a Face ID
match, and useless without signing in to the account.

**Fix:** Sign-outs are counted, and a master key saved before the last one is ignored until the 12
words are entered (`security/vaultSession.ts`, `retireVaultMasterKey`).

**Action needed:** Update, and check that you have your 12 words before you sign out. A sign-out made on an
older version isn't counted: sign out once more on 1.6.0 or later.

It was found through an external review of this repository. Thank you.

### New formats

- **Live Photos:** the short video is a second encrypted file with its own key.
- **Cards** (songs, podcasts, workouts, steps, moods, people): content encrypted like entry text, pictures
  like photos.
- **Handwriting search:** words are read on the device and stored encrypted with the drawing's key.

## v1.5.0 — December 2026

Published with WispDay 1.5.0 (iOS). Repository versions now match the app.

- **Maximum Security:** one Face ID–bound Keychain item for all keys (no
  passcode fallback, one prompt per unlock); immediate key wipe on background
  before any other code runs; runtime shield (screen recording/mirroring,
  third-party keyboards, app switcher, clipboard, screenshots).
- **New, published:** Locked Collections (`locked-collections/`), Share as
  Link (`share-links/`), the Siri / Share sealed inbox (`crypto/`,
  `share-inbox/`), optional iCloud Keychain backup (`security/`), audio file
  encryption, Standard-mode fast database keys (`database/fastDbKeys.ts`).
- **Updated to the shipping code:** `EncryptionMiddleware.ts`,
  `useAppLockLifecycle.ts`, `SecurityLockScreen.tsx`, `SharedMirrorConnection.ts`,
  `wipeLocalData.ts`, `MigrateLocalDataToEncrypted.ts`, `FreshInstallGuard.ts`,
  `locationCodec.ts`, `videoEncryption.ts`, `backup/format.ts`.
- **Verification:** `SPEC.md`, `VERIFY.md`, `test-vectors/` with an
  independent checker, and the WDC2 format with its reference implementation.
- **Removed from the app in 1.4.0:** Cloud Intelligence. Its code moved to
  `archive/cloud-intelligence-removed/`.

## v1.0.1 — November 2026

### Security advisory: Maximum Security kept a readable copy of the recovery phrase

**What:** In Maximum Security mode, the encryption key was correctly protected
by Face ID, but a readable copy of the 12-word recovery phrase was also kept in
the iOS Keychain without Face ID protection, so Settings could display it.
Because the phrase *is* the key, someone able to read the Keychain of an
**unlocked** phone (for example with forensic tools) could have rebuilt the key
without Face ID.

**Who:** Users with Maximum Security turned on. Standard mode works as
documented — there, the key is available while the phone is unlocked by design.

**Fix:** In Maximum Security, the readable copy is now removed once the key has
been loaded with Face ID and verified to match exactly
(`removePlainMnemonicIfVaulted` in `middleware/EncryptionMiddleware.ts`).
Settings rebuilds the phrase from the unlocked key. Turning Maximum Security
off restores the copy. Nothing is re-encrypted and nobody is locked out.

**Action needed:** None — update to 1.0.1 and unlock once.

We have no reports of this being used. It was found during our own review of
the Maximum Security design.

### Other security improvements

- **No Face ID prompts behind the lock screen.** In Maximum Security, a
  background database read could request the keys by itself when the app
  returned; now only the lock screen can (`lockForBackground`).
- **Background work waits for unlock.** Notifications and "On this day" no
  longer try to open the journal while the keys are wiped.
- **App passcode:** PBKDF2-SHA256 with a random salt replaces salted SHA-256
  (old passcodes still work and are upgraded on the next unlock); the passcode
  recovery code now uses the system CSPRNG instead of `Math.random`.
- **Recovery key copy:** local-only clipboard item that expires after 60 seconds.

### Newly published

Search mirror, guest mode and its migration, Cloud Intelligence boundary and
sanitizer, reinstall key cleanup, backup password encryption, the JavaScript
side of video and PDF encryption, and `SECURITY.md`. See the README.
