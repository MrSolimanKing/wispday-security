# Verify WispDay yourself

Reading code proves what the code does. These checks prove what the **real App Store
app** does, without trusting us. Pick any of them.

---

## 1. Check the formats (5 minutes, any computer)

The test vectors in [`test-vectors/`](test-vectors/) are real encrypted data with their
keys. The share-link and inbox vectors are written by the app's own crypto code; the
vault vectors are built from [SPEC.md](SPEC.md) with the public BIP-39 test phrase.

```sh
node test-vectors/verify.mjs      # Node 18+, no packages needed
python3 wdc2/wdc2.py kat          # needs: pip install cryptography
```

`verify.mjs` doesn't import any WispDay code. It re-implements every format from the spec
and decrypts the vectors, so a pass means the spec and the app agree. It also checks that
tampered data and moved files are rejected, and that a password-protected share can't be
opened with the link alone. `wdc2.py kat` must print
`c9a74a58f153ac222801c73523b43042841f1d571cc4d0fbbc96dd03c066b0e8`.

---

## 2. Watch what leaves the phone (30 minutes)

Use an HTTPS proxy such as [mitmproxy](https://mitmproxy.org) (free) or Proxyman / Charles.

1. Install the proxy on a computer, put the iPhone on the same Wi-Fi, set the phone's
   Wi-Fi proxy to the computer, and install and trust the proxy's certificate on the
   phone (Settings → General → About → Certificate Trust Settings).
2. Open WispDay, write an entry with a word you'll recognise (for example
   `purple-elephant-42`), add a photo, and wait for it to sync.
3. Search the captured traffic for your word.

**What you should see:** requests to `wispday.com` whose entry text looks like
`kq3P…==:Zx9…==:Hh2…` (`iv:tag:ciphertext`), and uploaded media that is random bytes,
not a JPEG. Your word, your place names and your photo never appear in readable form.
Section 4 of [SPEC.md](SPEC.md) lists the metadata that does travel in clear (dates,
mood number, weather and so on), so you can confirm nothing else does.

---

## 3. Check the server can't read a share link (2 minutes)

1. In WispDay, share an entry as a link and open it in a desktop browser.
2. Open the browser's developer tools → Network, and reload.

The page downloads only encrypted data (WDS1 format) and decrypts it in your browser. The part of the address after `#` is the key; browsers never send
it to the server, which you can confirm in the request list. Remove it from the address
and the page can't show the entry.

---

## 4. Check Maximum Security on your own phone (5 minutes)

1. Turn on Maximum Security (Settings → Security), then leave WispDay.
2. Come back: Face ID is required, and there is no way to use the phone's passcode instead.
3. Start a screen recording or AirPlay mirroring with WispDay open: the diary is hidden.
4. Open the app switcher: WispDay shows an opaque cover, not your entry.
5. **Only if you have your 12 words at hand:** sign out and sign in again. Face ID alone doesn't open the
   diary; WispDay asks for the 12 words (since 1.6.0).

---

## What these checks can't prove

- That the App Store binary is byte-for-byte this code: iOS builds can't be reproduced.
  Checks 2–4 test the real app's behaviour instead.
- What the server does internally. The client sends it only what section 4 of the spec
  lists, so even a hostile server has nothing readable to work with.

Found something that doesn't match? Please tell us privately: see [SECURITY.md](SECURITY.md).
