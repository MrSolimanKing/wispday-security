// Independent check of WispDay's published formats against the vectors in this folder.
// Uses only Node's built-in crypto (Node 18+). It does NOT import any WispDay code: it
// re-implements each format from SPEC.md, so a pass means the spec and the app agree.
//
//   node test-vectors/verify.mjs
//
// WDC2 (videos, audio, PDFs) has its own reference: python3 wdc2/wdc2.py kat
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const load = (f) => JSON.parse(fs.readFileSync(path.join(here, f), 'utf8'));
const b64 = (s) => Buffer.from(s, 'base64');
const b64url = (s) => Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
const hex = (s) => Buffer.from(s, 'hex');
let failed = 0;
const check = (name, ok) => { console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`); if (!ok) failed++; };
const gcmOpen = (alg, key, iv, ct, tag, aad) => {
  const d = crypto.createDecipheriv(alg, key, iv);
  if (aad) d.setAAD(aad);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]);
};
const hkdf = (ikm, salt, info, len = 32) => Buffer.from(crypto.hkdfSync('sha256', ikm, salt, Buffer.from(info, 'utf8'), len));

// ── 1. Vault: entry text, verifier, media DEK envelope, single-blob media ─────────────────────
{
  const v = load('vaultVectors.json');
  const key = hex(v.masterKeyHex);
  const openBundle = (bundle) => {
    const [iv, tag, ct] = bundle.split(':');
    return gcmOpen('aes-128-gcm', key, b64(iv), b64(ct), b64(tag)).toString('utf8');
  };
  check('vault: master key is the 16-byte BIP-39 entropy of the 12 words', key.length === 16);
  check('vault: entry text "iv:tag:ciphertext" decrypts', openBundle(v.text.bundle) === v.text.plaintext);
  check('vault: server verifier decrypts to DIARY_VERIFICATION_v1', openBundle(v.verifier.bundle) === v.verifier.plaintext);
  const e = v.mediaEnvelope;
  const dek = gcmOpen('aes-128-gcm', key, hex(e.dek_iv), hex(e.encrypted_dek), hex(e.dek_tag));
  check('vault: per-file DEK unwraps with the master key', dek.equals(hex(e.dekHex)));
  const f = v.mediaFile;
  check('vault: photo file decrypts with its own DEK', gcmOpen('aes-128-gcm', dek, hex(f.iv), b64(f.fileBase64), hex(f.tag)).toString('utf8') === f.plaintext);
  let tamperRejected = false;
  try { const c = b64(f.fileBase64); c[0] ^= 1; gcmOpen('aes-128-gcm', dek, hex(f.iv), c, hex(f.tag)); } catch { tamperRejected = true; }
  check('vault: a changed byte is rejected (GCM tag)', tamperRejected);
}

// ── 2. Share as Link (WDS1) ───────────────────────────────────────────────────────────────────
{
  const v = load('shareVectors.json');
  const secret = b64url(v.secret);
  const shareKey = (pwKey) => hkdf(pwKey ? Buffer.concat([secret, pwKey]) : secret,
    Buffer.from(`wispday-share-key|${v.shareId}`, 'utf8'), 'wispday-share|key|v1');
  const openFile = (K, version, name, data) => {
    const d = b64(data);
    if (d.subarray(0, 4).toString('ascii') !== 'WDS1' || d[4] !== 1) throw new Error('not WDS1');
    const kind = d[5];
    const fileKey = hkdf(K, Buffer.from(v.shareId, 'utf8'), `wispday-share|file|v1|${name}`);
    const aad = Buffer.from(`wispday-share|v1|${v.shareId}|${version}|${name}|${kind}`, 'utf8');
    return { kind, plain: gcmOpen('aes-256-gcm', fileKey, d.subarray(6, 18), d.subarray(18, d.length - 16), d.subarray(d.length - 16), aad) };
  };
  const K = shareKey(null);
  const snap = openFile(K, v.plain.version, v.plain.name, v.plain.data);
  const parsed = JSON.parse(snap.plain.toString('utf8'));
  check('share link: snapshot decrypts with the key from the link (#…)', snap.kind === 0 && parsed.v === 1);
  let moved = false;
  try { openFile(K, v.plain.version + 1, v.plain.name, v.plain.data); } catch { moved = true; }
  check('share link: the same file under another version is rejected (AAD)', moved);
  const p = v.password;
  const pwKey = crypto.pbkdf2Sync(Buffer.from(p.password.normalize('NFC'), 'utf8'), b64url(p.salt), p.iterations, 32, 'sha256');
  const photo = openFile(shareKey(pwKey), p.version, p.name, p.data);
  check('share link: password-protected photo needs link secret + password', photo.kind === 1 && photo.plain.toString() === 'JPEGDATA');
  let linkOnly = false;
  try { openFile(K, p.version, p.name, p.data); } catch { linkOnly = true; }
  check('share link: the link alone cannot open a password-protected share', linkOnly);
}

// ── 3. Sealed box (Siri / Share to WispDay write-only inbox) ─────────────────────────────────
{
  const v = load('sealedBoxVectors.json');
  const PKCS8 = hex('302e020100300506032b656e04220420');
  const priv = (seed) => crypto.createPrivateKey({ key: Buffer.concat([PKCS8, seed]), format: 'der', type: 'pkcs8' });
  const pubRaw = (k) => crypto.createPublicKey(k).export({ format: 'der', type: 'spki' }).subarray(-32);
  const seed = hkdf(b64(v.masterKey), Buffer.alloc(0), v.infoKey);
  check('inbox: recipient seed = HKDF(master key, "wispday-share-inbox-v1/key")', seed.equals(b64(v.seed)));
  const P = pubRaw(priv(seed));
  check('inbox: recipient public key matches', P.equals(b64(v.recipientPublic)));
  const e = priv(b64(v.ephemeralSeed));
  const E = pubRaw(e);
  check('inbox: one-time public key matches', E.equals(b64(v.ephemeralPublic)));
  const shared = crypto.diffieHellman({ privateKey: priv(seed), publicKey: crypto.createPublicKey({ key: Buffer.concat([hex('302a300506032b656e032100'), E]), format: 'der', type: 'spki' }) });
  check('inbox: X25519 shared secret matches', shared.equals(b64(v.shared)));
  const itemKey = hkdf(shared, Buffer.concat([E, P]), v.infoItem);
  check('inbox: item key = HKDF(shared, E‖P, label)', itemKey.equals(b64(v.itemKey)));
  const pt = gcmOpen('aes-256-gcm', itemKey, b64(v.nonce), b64(v.ciphertext), b64(v.tag));
  check('inbox: sealed item opens with the recipient key', pt.equals(b64(v.plaintext)));
}

console.log(failed ? `\n${failed} check(s) FAILED` : '\nAll checks passed.');
process.exit(failed ? 1 : 0);
