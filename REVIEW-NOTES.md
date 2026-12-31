# Review notes

Answers to questions that come up in reviews of this repository, by people and by AI
tools. Each answer says where to check it in the code. If something here doesn't match
the code, that's a bug in this file or in the app: please report it (see
[SECURITY.md](SECURITY.md)).

For the design itself, read [SPEC.md](SPEC.md) first.

---

### Why AES-128 and not AES-256?

The master key is the 128-bit entropy of a 12-word BIP-39 phrase, and AES-128-GCM uses it
directly. 128-bit keys are far beyond brute force, and 12 words are much easier for people
to keep safe than 24, and losing the words, not the cipher, is the realistic risk. Formats
that start from a password or a link secret (Locked Collections, Share as Link, the inbox)
use AES-256-GCM. See the constants at the top of `middleware/EncryptionMiddleware.ts`.

### The master key goes into AES without a KDF. Isn't that weak?

No. A KDF slows down guessing of *human-chosen* secrets. The 12 words encode 128 bits from
the system CSPRNG (`bip39.generateMnemonic(128)`), so there is nothing to slow down.
WispDay doesn't use the BIP-39 "seed" (PBKDF2) step, which exists for wallet passphrases.
Passwords, where a KDF does matter, get one: Argon2id or PBKDF2 (Locked Collections),
PBKDF2 600,000 (share passwords), PBKDF2 310,000 (backups), PBKDF2 100,000 (App Lock).

### Doesn't the server verifier allow offline guessing?

The verifier is the fixed phrase `DIARY_VERIFICATION_v1` encrypted under the master key.
Checking a guess means guessing a 128-bit random key, which is infeasible. It's there so
the app can tell the user "those words are wrong" instead of showing unreadable entries.

### The main database stays open when the app locks. Is that a leak?

The open handle exposes no diary content: entry text in it is encrypted with the master
key, which is zero-filled on lock. The search mirror, which does hold decrypted copies, is
closed and its key evicted on lock (immediately in Maximum Security). See
`hooks/useAppLockLifecycle.ts` and `database/SharedMirrorConnection.ts`.

### Can a failed encryption end up as plain text in the database or on the server?

Not since 1.7.1. Everything that is stored goes through `seal()` (`middleware/EncryptionMiddleware.ts`): it returns
ciphertext or throws. A missing key makes the save wait, encryption that fails is tried twice, and then the save stops.
The words stay in the editor and its draft.

Before every upload there is a second, independent check (`database/outgoingSeal.ts`): each private field must be
encrypted with the account's key. Plain text is encrypted there; without a key nothing is sent and the change waits.

Up to 1.7.0 this page said that `encrypt()` returns null only where there is no key. That was wrong: it also returned
null when encrypting itself failed, and the caller then stored the plain text. See the advisory in
[CHANGELOG.md](CHANGELOG.md).

What stays plain on purpose: a guest's habits, goals and collection names, on the phone only, inside the SQLCipher
database. They are encrypted when the guest signs up, and again checked before they are sent.

### After signing out in Maximum Security, the Face ID item stays. Isn't that a problem?

It also holds this device's own database keys, and rewriting it needs a Face ID prompt. So sign-outs are
counted, and a master key from before the last one is ignored until the 12 words are entered
(`security/vaultSession.ts`, since 1.6.0). If that count is ever lost, the key counts as valid again; the account
sign-in and a Face ID match are still needed.

### `encryptFile()` doesn't delete the plaintext source. Can unencrypted files stay on disk?

The callers own that, by design, because some sources must never be deleted (the user's
Photos library is only read, never changed). The photo pipeline deletes its working copy
in a `finally` block ("Never leave an unencrypted copy behind"); voice memos, drawings and
recordings delete their temp file after encryption; videos, audio files and PDFs are
streamed natively from the source into the WDC2 container. Short-lived decrypted copies
made for sharing, saving to Photos or transcription are deleted right after use, and all
temporary media files are deleted on sign-out.

### Zero-filling one buffer doesn't remove every copy of the key.

Correct, and documented in [SPEC.md](SPEC.md) under known limitations. Key buffers are
zero-filled and every reference is dropped on lock, but JavaScript strings are immutable,
so text copies (for example a base64 key handed to native code) remain until the runtime
frees them. Reading another app's live memory on iOS requires a serious exploit; for
people facing that level of attacker, the spec recommends Apple's Lockdown Mode.

### `getRawKeyBase64()` returns the key. Where does it go?

Every call site either checks *whether* a key is loaded, or hands the key to WispDay's own
native code (the image decryptor and the book renderer), which uses it for one operation.
It is never logged, sent over the network, stored or included in analytics or crash
reports. Search the code for `getRawKeyBase64` to check.

### Photos are encrypted with the whole file in memory.

Yes, for compressed photos, drawings and voice memos, which are small. Large media
(videos, audio files, PDFs) uses the WDC2 chunked container, encrypted and decrypted
natively in 256 KB chunks without passing through JavaScript (`wdc2/`,
`secure-media/videoEncryption.ts`, `secure-media/audioEncryption.ts`).

### In Standard mode, can forensic tools read the keys of an unlocked phone?

Yes, by design: Standard-mode keys are readable while the phone is unlocked, so the app
opens without a prompt. Maximum Security exists for people who need more: there the keys
can only be released by a Face ID match and are wiped from memory as soon as the app
leaves the screen. See section 3 of [SPEC.md](SPEC.md).

### What can the server see?

Not entry content, media, places or keys, but some metadata: dates, mood number, weather,
habit schedules and similar. The full list is section 4 of [SPEC.md](SPEC.md).

### Guest mode text isn't end-to-end encrypted.

Guests have no account, so nothing leaves the phone. Their entries are protected by the
SQLCipher database and the device key; end-to-end protection starts at sign-up, when
`migration/MigrateLocalDataToEncrypted.ts` re-encrypts everything with the master key.

### `crypto-js` is in the dependencies. Isn't it deprecated?

It is used in one place only: checking an old App Lock passcode hash (salted SHA-256) so it
can be upgraded to PBKDF2 on the next unlock (`app-lock/passcodeUtils.ts`). All encryption
uses `react-native-quick-crypto` (OpenSSL) and CryptoKit.

### Face ID can be forced.

Yes. No app can stop someone from holding the phone up to its owner's face. See the threat
model in [SPEC.md](SPEC.md).

### How do I know the App Store app is built from this code?

You can't prove it byte for byte: iOS builds aren't reproducible. [VERIFY.md](VERIFY.md)
shows how to check the real app's behaviour instead (test vectors, network capture, share
links, Maximum Security), and the WDC2 reference must match the iOS code byte for byte.

### Has WispDay been independently audited?

Not yet. This repository, the spec, the vectors and these notes are meant to make one
straightforward. Until then, good-faith reports are welcome: see [SECURITY.md](SECURITY.md).
