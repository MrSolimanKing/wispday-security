"""
Independent reference for Wispday's sealed box (src/crypto/sealedBox.ts and
ios/WispdayShare/ShareCrypto.swift), using the Python `cryptography` package.
Both app implementations must reproduce these bytes exactly.

Run:  python3 src/crypto/__tests__/makeSealedBoxVectors.py > src/crypto/sealedBoxVectors.json
"""
import json, base64
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

b64 = lambda b: base64.b64encode(b).decode()
raw = serialization.Encoding.Raw
def pub_raw(k): return k.public_key().public_bytes(raw, serialization.PublicFormat.Raw)
def hkdf(ikm, salt, info, n=32):
    return HKDF(algorithm=hashes.SHA256(), length=n, salt=salt if salt else None, info=info.encode()).derive(ikm)

# 1) Recipient key pair derived from a (test) master key, as the app does.
master = bytes(range(16))                       # 16-byte master key (AES-128), test only
info_key = "wispday-share-inbox-v1/key"
seed = hkdf(master, b"", info_key)
recipient = X25519PrivateKey.from_private_bytes(seed)
P = pub_raw(recipient)

# 2) Seal with a FIXED ephemeral key and nonce (tests only; real code uses random ones).
eph_seed = bytes([7] * 32)
eph = X25519PrivateKey.from_private_bytes(eph_seed)
E = pub_raw(eph)
shared = eph.exchange(recipient.public_key())
info_item = "wispday-share-inbox-v1/item"
k = hkdf(shared, E + P, info_item)
nonce = bytes(range(12))
plaintext = "Mom sent this after the surgery 🙂 — şükran, شكراً".encode("utf-8")
ct_and_tag = AESGCM(k).encrypt(nonce, plaintext, None)

print(json.dumps({
  "masterKey": b64(master),
  "infoKey": info_key,
  "seed": b64(seed),
  "recipientPublic": b64(P),
  "ephemeralSeed": b64(eph_seed),
  "ephemeralPublic": b64(E),
  "shared": b64(shared),
  "infoItem": info_item,
  "itemKey": b64(k),
  "nonce": b64(nonce),
  "plaintext": b64(plaintext),
  "ciphertext": b64(ct_and_tag[:-16]),
  "tag": b64(ct_and_tag[-16:]),
}, indent=2))
