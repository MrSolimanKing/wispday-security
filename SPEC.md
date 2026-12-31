# WispDay Security Specification

**Version:** app 1.7.1 (iOS), December 2026 · **Status:** describes shipped behaviour

This is the short, complete description of how WispDay protects a diary. The code in
this repository implements it, the vectors in [`test-vectors/`](test-vectors/) prove the
formats, and [VERIFY.md](VERIFY.md) shows how to check the real App Store app yourself.

**Design goal:** WispDay's developer and servers must be unable to read a user's diary,
even with full access to the server. With Maximum Security on, the diary must also stay
unreadable on the user's own **unlocked** phone whenever WispDay is not on screen.

---

## 1. Keys

| Key | Size | Where it comes from | What it protects |
| --- | --- | --- | --- |
| **Master key** | 128-bit | The entropy of a BIP-39 12-word phrase, generated on the phone (CSPRNG). The 12 words *are* the key. | Entry text, notes, tags, places, habits/goals text, collection names; wraps every file key |
| **File key (DEK)** | 128-bit | Fresh random key per photo, video, voice memo, audio file, drawing, PDF or file | That one file; stored only wrapped by the master key |
| **Device key** | 256-bit | Random, per install | The local SQLCipher databases and the encrypted key-value store, at rest |
| **Mirror key** | 256-bit | Random, per install, independent of the others | The local search mirror (decrypted copy used for search) |
| **Locked Collection key (LK)** | 256-bit | Random per "generation", stored only wrapped by a KEK | Entries inside Locked Collections |
| **Share link secret** | 256-bit | Random per shared entry, lives only in the link after `#` | One shared snapshot |
| **Inbox key pair** | X25519 | `HKDF-SHA256(master key, "wispday-share-inbox-v1/key")`, never stored | Items saved by Siri / Share to WispDay before the app opens them |
| **Identity key pair** | X25519 | `HKDF-SHA256(master key, "wispday-identity-x25519-v1")`, never stored | Reserved for future shared journals; only the public key is on the server |

Guests (no account) have no master key; a guest key `SHA-256(device key ‖ ":guest_fallback_v1")`
(first 16 bytes) wraps their file keys. At sign-up, everything is re-encrypted / re-wrapped
with the master key in one database transaction (`migration/`).

---

## 2. Formats

All encryption is authenticated (AES-GCM, 96-bit nonce, 128-bit tag): a changed byte is
rejected before any plaintext is returned.

| Data | Format |
| --- | --- |
| **Entry text and other text fields** | `base64(iv) : base64(tag) : base64(ciphertext)`, AES-128-GCM with the master key |
| **Photos, voice memos, drawings** | AES-128-GCM with the file's DEK; iv and tag stored beside the file (hex) |
| **Live Photos** | The photo as above; its short video is a second file (WDC2) with its own DEK |
| **Cards** (songs, podcasts, workouts, steps, moods, people) | The content is JSON encrypted like entry text; the card's pictures are encrypted like photos, each with its own DEK |
| **Handwriting found in drawings** | `WDT1:iv:tag:ciphertext`: the words are read on the device and encrypted with the drawing's own DEK |
| **File key envelope** | `encrypted_dek`, `dek_iv`, `dek_tag` (hex): the DEK encrypted with the master key, AES-128-GCM |
| **Videos, audio files, PDFs** | **WDC2** chunked container: 256 KB chunks, each AES-GCM with its own nonce (`prefix ‖ chunk index ‖ last-chunk flag`) and the 32-byte header as AAD, so chunks can't be swapped, cut or edited. Only the chunks on screen are decrypted, in memory. Spec: [`wdc2/WDC2-FORMAT.md`](wdc2/WDC2-FORMAT.md) |
| **Voice transcripts** | `WVT1:iv:tag:ciphertext`, encrypted with the voice memo's own DEK |
| **Locked Collections** | `WLC1~<gen>~<iv>:<tag>:<ct>`, AES-256-GCM with LK; the AAD binds generation, entry id and field name. `KEK = HKDF-SHA256(Argon2id(password, m=64 MiB, t=3, p=1) ‖ account key)` (PBKDF2-SHA256 600,000 rounds where Argon2id is unavailable), or the account key alone in Face ID / passcode mode |
| **Share as Link** | **WDS1**: `HKDF` from the link secret (plus `PBKDF2-SHA256 600,000` of the password, if set) → per-file AES-256-GCM key; AAD binds share id, version, file name and kind |
| **Siri / Share inbox** | Sealed box: one-time X25519 key, `HKDF-SHA256(shared, E ‖ P, label)` → AES-256-GCM. Write-only: whoever seals can't open it again |
| **Server verifier** | The fixed phrase `DIARY_VERIFICATION_v1` encrypted with the master key, used to check that typed recovery words are right |
| **Password-protected backups** | PBKDF2-SHA256 (310,000 rounds, random salt) → AES-256-GCM per file |
| **App Lock passcode** | PBKDF2-SHA256 (100,000 rounds, random salt), constant-time compare |

---

## 3. Key storage: Standard vs Maximum Security

| | Standard (default) | Maximum Security |
| --- | --- | --- |
| Where keys live | iOS Keychain, `WhenUnlockedThisDeviceOnly` | One Keychain item holding all keys, readable **only after a successful Face ID / Touch ID match** (`requireAuthentication`), `ThisDeviceOnly` |
| Passcode fallback | Not needed (keys readable while the phone is unlocked) | **None**: the phone passcode can't release the key |
| Readable copy of the 12 words | Kept in the Keychain so Settings can show them | Removed once the Face ID item is verified (checked again on every unlock) |
| Key wipe when WispDay leaves the screen | After 20 seconds; silent re-unlock on return | **Immediately**, before any other code runs |
| Face ID enrollment changed or removed | No effect | iOS destroys the key; only the 12 words restore access |
| Optional iCloud Keychain backup of the words | Available (off by default) | Not available; any copy is removed before the mode turns on |
| Screen recording / mirroring, app switcher, keyboards, clipboard | Normal | Diary hidden during recording/mirroring, opaque app-switcher cover, Apple keyboard only with learning off, copied text expires after 60 s and never syncs to other devices, warning on screenshots |
| Weather | On if chosen | Off by default |

**On lock (Maximum Security):** the master key is zero-filled and every in-memory key copy
dropped; the lock screen replaces the app and open sheets close; the search mirror is closed
and its key evicted from SQLCipher; sync stops; decrypted-text caches are cleared. The main
database stays open, but its content is encrypted with the wiped master key.

**On sign-out:** the local databases, caches and decrypted files are deleted, and in Standard mode the
keys. In Maximum Security the Face ID item stays, because it also holds this device's own database keys
and can't be rewritten without a Face ID prompt. Instead, sign-outs are counted: a master key saved before
the last sign-out is ignored, so **the 12 words are needed to open the diary again on that device**; Face ID
alone isn't enough (since 1.6.0, `security/vaultSession.ts`). Someone who signs out can also choose to turn
Maximum Security off; the account key and the 12 words are never written to standard storage on the way.

**Never saved without the key (since 1.7.0):** if a signed-in account's master key isn't in memory at the
moment of saving, the app waits for it, and stops the save if it doesn't come. `encrypt()` throws instead of
letting anything be stored readable, and a file key is never wrapped with the device's guest key instead.

**Checked again before every upload (since 1.7.1):** `database/outgoingSeal.ts` looks at each queued change right before it is
sent. A private field that isn't encrypted with the account's key is encrypted then; without the key nothing is sent and the
change stays queued. An error text such as "Locked" is never sent over the real words. The private fields are listed in that file.

**On reinstall:** iOS keeps Keychain items after an app is deleted, so WispDay detects a reinstall and deletes every stale key before anything opens
(`utils/FreshInstallGuard.ts`).

---

## 4. What the server can and can't see

| The server **can't** read | The server **can** see |
| --- | --- |
| Entry text, notes, tags, voice transcripts | The account email, IP addresses and when the account syncs |
| Photos, videos, Live Photos, voice memos, audio, drawings, PDFs, file names; what's on a card; words read from handwriting | Entry dates and times, starred flag, mood number and intensity, font choice |
| Places (location is encrypted) | Weather on an entry (sky and temperature only, never a position) |
| Habit and goal names, descriptions, "why", milestone titles, daily habit notes | Habit icon, colour, unit (such as "ml"), category, schedule, reminder times and completion dates; goal category, status, deadlines, progress, priority and tags |
| Collection names and descriptions; anything in a Locked Collection | Collection icon and colour; which entries belong to which collection |
| Shared entries (the key stays after `#`, which browsers never send) | That a share exists, its expiry and view count |
| The 12 words, the master key, any key | Media type (also that something is a card or a Live Photo, but not which kind of card), size, dimensions, duration, page count and file ending; where in the entry a photo stands (paragraph and character number); the wrapped (useless) file keys; the verifier |

Weather lookups go through WispDay's server, which rounds the position to about 1 km,
doesn't store or log it, and asks MET Norway, so MET Norway never sees the user's IP.
Apple services (Maps place names, dictation, Siri) follow Apple's own privacy terms.
To draw a music or podcast card from a shared link, the phone looks up that one link with Apple or
Spotify directly; WispDay's server isn't involved, and the entry is never sent. Workouts, steps and
moods are read from Apple Health on the phone, only the ones the user picks, and WispDay never writes to Health.

---

## 5. Threat model

**Protected**

- **The server, a breach of it, or a legal demand to WispDay:** only ciphertext and the
  metadata in section 4 are stored.
- **Network interception:** data is encrypted before it leaves the phone.
- **Someone who knows the phone's passcode** (Maximum Security): no passcode fallback.
- **A lost, stolen or seized phone that's unlocked, with WispDay closed or in the
  background** (Maximum Security): the key is already wiped from memory, and the stored key
  needs a Face ID match.
- **Forensic extraction of files and Keychain** (Maximum Security): the files are
  encrypted and the key item can't be decrypted without a Face ID match.
- **Tampering:** every format is authenticated; changed data is rejected, never shown.

**Not protected**

- **Being forced to look at the phone.** Face ID will release the key.
- **WispDay open on screen** when the phone is taken.
- **Spyware or a compromised iOS** can see the screen while the diary is open. For people
  at risk of this, Apple's Lockdown Mode is the recommended complement.
- **Copies outside WispDay**, such as originals left in Photos or Files.
- **Standard mode against forensic extraction of an unlocked phone:** Standard-mode keys
  are readable while the phone is unlocked. This is the reason Maximum Security exists.
- **Losing the 12 words.** Nobody, including WispDay, can recover the diary without them.

---

## 6. Known limitations

- iOS builds can't be reproduced, so nobody can prove the App Store binary was built from
  this code. The vectors and [VERIFY.md](VERIFY.md) let you check the real app's behaviour
  instead.
- Zero-filling clears byte buffers. Text copies of keys and decrypted text in JavaScript
  memory can remain until the runtime frees them; reading another app's live memory on iOS
  needs a serious exploit.
- The native Swift code (image decryptor, WDC2 reader and player, PDF and book renderer) is
  not published; the WDC2 format and its executable reference (`wdc2/wdc2.py`) are.
- No independent security audit yet. Reports are welcome: see [SECURITY.md](SECURITY.md).
