#!/usr/bin/env python3
"""
wdc2.py — reference implementation of the Wispday WDC2 chunked encrypted container.

This is the executable spec. The Swift (iOS) and future Kotlin (Android)
implementations must produce byte-identical files for the same inputs.
See docs/WDC2-FORMAT.md.

Usage:
  python3 wdc2.py encrypt  <in> <out> --key-b64 KEY [--kind mp4|quicktime|binary] [--chunk 262144]
  python3 wdc2.py decrypt  <in> <out> --key-b64 KEY
  python3 wdc2.py verify   <in> --key-b64 KEY
  python3 wdc2.py info     <in>
  python3 wdc2.py kat                       # print the known-answer test vector
  python3 wdc2.py selftest                  # run round-trip + tamper tests

Requires: pip install cryptography
"""
import argparse
import base64
import hashlib
import os
import struct
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

MAGIC = b"WDC2"
HEADER_VERSION = 1
HEADER_SIZE = 32
TAG_SIZE = 16
NONCE_PREFIX_SIZE = 7
DEFAULT_CHUNK = 256 * 1024
MAX_CHUNK = 8 * 1024 * 1024

KINDS = {"binary": 0, "mp4": 1, "quicktime": 2}
KIND_NAMES = {v: k for k, v in KINDS.items()}


class WDC2Error(Exception):
    pass


class Header:
    def __init__(self, kind, chunk_size, plain_size, nonce_prefix):
        if not (0 < chunk_size <= MAX_CHUNK):
            raise WDC2Error("invalid chunk size")
        if len(nonce_prefix) != NONCE_PREFIX_SIZE:
            raise WDC2Error("invalid nonce prefix")
        self.kind = kind
        self.chunk_size = chunk_size
        self.plain_size = plain_size
        self.nonce_prefix = nonce_prefix
        # 0-3 magic | 4 version | 5 kind | 6-7 reserved | 8-11 chunk LE | 12-19 plain LE | 20-26 prefix | 27-31 reserved
        self.bytes = (
            MAGIC
            + bytes([HEADER_VERSION, kind, 0, 0])
            + struct.pack("<I", chunk_size)
            + struct.pack("<Q", plain_size)
            + nonce_prefix
            + b"\x00" * 5
        )
        assert len(self.bytes) == HEADER_SIZE

    @classmethod
    def parse(cls, data):
        if len(data) != HEADER_SIZE or data[0:4] != MAGIC:
            raise WDC2Error("not a WDC2 file")
        if data[4] != HEADER_VERSION:
            raise WDC2Error(f"unsupported header version {data[4]}")
        kind = data[5]
        chunk = struct.unpack("<I", data[8:12])[0]
        plain = struct.unpack("<Q", data[12:20])[0]
        prefix = data[20:27]
        h = cls(kind, chunk, plain, prefix)
        # Keep the exact on-disk bytes as AAD (reserved bytes included).
        h.bytes = bytes(data)
        return h

    @property
    def chunk_count(self):
        if self.plain_size == 0:
            return 1
        return (self.plain_size + self.chunk_size - 1) // self.chunk_size

    def plain_len(self, i):
        n = self.chunk_count
        if i < n - 1:
            return self.chunk_size
        return self.plain_size - (n - 1) * self.chunk_size

    def file_offset(self, i):
        return HEADER_SIZE + i * (self.chunk_size + TAG_SIZE)

    @property
    def expected_file_size(self):
        return HEADER_SIZE + self.plain_size + self.chunk_count * TAG_SIZE

    def nonce(self, i):
        last = 1 if i == self.chunk_count - 1 else 0
        return self.nonce_prefix + struct.pack(">I", i) + bytes([last])


def encrypt_bytes(plain, key, kind=1, chunk_size=DEFAULT_CHUNK, nonce_prefix=None):
    if nonce_prefix is None:
        nonce_prefix = os.urandom(NONCE_PREFIX_SIZE)
    h = Header(kind, chunk_size, len(plain), nonce_prefix)
    aes = AESGCM(key)
    out = bytearray(h.bytes)
    for i in range(h.chunk_count):
        start = i * chunk_size
        chunk = plain[start:start + h.plain_len(i)]
        out += aes.encrypt(h.nonce(i), chunk, h.bytes)  # ciphertext || tag
    assert len(out) == h.expected_file_size
    return bytes(out)


class Reader:
    def __init__(self, data, key):
        self.data = data
        self.header = Header.parse(data[:HEADER_SIZE])
        if len(data) != self.header.expected_file_size:
            raise WDC2Error(
                f"file size mismatch: expected {self.header.expected_file_size}, got {len(data)}"
            )
        self.aes = AESGCM(key)
        self.chunk(0)  # fail fast on wrong key

    def chunk(self, i):
        h = self.header
        if not (0 <= i < h.chunk_count):
            raise WDC2Error("chunk out of range")
        off = h.file_offset(i)
        raw = self.data[off:off + h.plain_len(i) + TAG_SIZE]
        try:
            return self.aes.decrypt(h.nonce(i), raw, h.bytes)
        except InvalidTag:
            raise WDC2Error(f"chunk {i} failed authentication")

    def read(self, offset, length):
        h = self.header
        end = min(offset + length, h.plain_size)
        out = bytearray()
        pos = offset
        while pos < end:
            idx = pos // h.chunk_size
            c = self.chunk(idx)
            cstart = idx * h.chunk_size
            take_to = min(end - cstart, len(c))
            out += c[pos - cstart:take_to]
            pos = cstart + take_to
        return bytes(out)

    def decrypt_all(self):
        return b"".join(self.chunk(i) for i in range(self.header.chunk_count))


# ── Known-answer test (shared with the Swift self-test) ──────────────────────
KAT_KEY = bytes(range(16))                       # 00 01 .. 0f
KAT_PREFIX = bytes(range(0xA0, 0xA7))            # a0 a1 .. a6
KAT_CHUNK = 1024
KAT_PLAIN = bytes(((i * 7) + 3) & 0xFF for i in range(2500))
KAT_KIND = KINDS["mp4"]


def kat():
    enc = encrypt_bytes(KAT_PLAIN, KAT_KEY, KAT_KIND, KAT_CHUNK, KAT_PREFIX)
    return enc, hashlib.sha256(enc).hexdigest()


def selftest():
    import random
    rnd = random.Random(42)
    failures = 0

    def check(name, cond):
        nonlocal failures
        print(("PASS " if cond else "FAIL ") + name)
        if not cond:
            failures += 1

    key = os.urandom(16)
    for size in [0, 1, 1023, 1024, 1025, 3 * 1024 + 123, 50_000]:
        plain = os.urandom(size)
        enc = encrypt_bytes(plain, key, 1, 1024)
        r = Reader(enc, key)
        check(f"roundtrip size={size}", r.decrypt_all() == plain)
        ok = True
        for _ in range(200):
            if size == 0:
                break
            o = rnd.randrange(0, size)
            ln = rnd.randrange(1, 5000)
            if r.read(o, ln) != plain[o:o + ln]:
                ok = False
                break
        check(f"random ranges size={size}", ok)

    plain = os.urandom(10_000)
    enc = encrypt_bytes(plain, key, 1, 1024)

    try:
        Reader(enc, os.urandom(16))
        check("wrong key rejected", False)
    except WDC2Error:
        check("wrong key rejected", True)

    t = bytearray(enc)
    t[Header.parse(enc[:32]).file_offset(5) + 10] ^= 0x01
    r = Reader(bytes(t), key)
    try:
        r.chunk(5)
        check("tampered chunk rejected", False)
    except WDC2Error:
        check("tampered chunk rejected", True)
    check("untampered neighbour still readable", r.chunk(4) == plain[4096:5120])

    try:
        Reader(enc[:-10], key)
        check("truncation rejected", False)
    except WDC2Error:
        check("truncation rejected", True)

    try:
        Reader(enc + b"x", key)
        check("extension rejected", False)
    except WDC2Error:
        check("extension rejected", True)

    # Truncate whole chunks AND rewrite header plainSize to match: AAD must catch it.
    h = Header.parse(enc[:32])
    keep = 4
    new_plain = keep * 1024
    forged = Header(h.kind, h.chunk_size, new_plain, h.nonce_prefix).bytes
    body = enc[32:32 + keep * (1024 + 16)]
    try:
        Reader(forged + body, key)
        check("header-forged truncation rejected", False)
    except WDC2Error:
        check("header-forged truncation rejected", True)

    # Swap two full chunks.
    s = bytearray(enc)
    a, b = h.file_offset(2), h.file_offset(3)
    L = 1024 + 16
    s[a:a + L], s[b:b + L] = enc[b:b + L], enc[a:a + L]
    r = Reader(bytes(s), key)
    try:
        r.chunk(2)
        check("swapped chunks rejected", False)
    except WDC2Error:
        check("swapped chunks rejected", True)

    enc_kat, digest = kat()
    check("KAT decrypts", Reader(enc_kat, KAT_KEY).decrypt_all() == KAT_PLAIN)
    print("KAT sha256:", digest)

    print(f"\n{'ALL PASSED' if failures == 0 else f'{failures} FAILED'}")
    return failures == 0


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("encrypt"); e.add_argument("inp"); e.add_argument("out")
    e.add_argument("--key-b64", required=True); e.add_argument("--kind", default="mp4", choices=KINDS)
    e.add_argument("--chunk", type=int, default=DEFAULT_CHUNK)
    d = sub.add_parser("decrypt"); d.add_argument("inp"); d.add_argument("out"); d.add_argument("--key-b64", required=True)
    v = sub.add_parser("verify"); v.add_argument("inp"); v.add_argument("--key-b64", required=True)
    i = sub.add_parser("info"); i.add_argument("inp")
    sub.add_parser("kat"); sub.add_parser("selftest")
    a = p.parse_args()

    if a.cmd == "encrypt":
        data = open(a.inp, "rb").read()
        open(a.out, "wb").write(encrypt_bytes(data, base64.b64decode(a.key_b64), KINDS[a.kind], a.chunk))
    elif a.cmd == "decrypt":
        open(a.out, "wb").write(Reader(open(a.inp, "rb").read(), base64.b64decode(a.key_b64)).decrypt_all())
    elif a.cmd == "verify":
        r = Reader(open(a.inp, "rb").read(), base64.b64decode(a.key_b64))
        for n in range(r.header.chunk_count):
            r.chunk(n)
        print(f"OK: {r.header.chunk_count} chunks, {r.header.plain_size} bytes")
    elif a.cmd == "info":
        h = Header.parse(open(a.inp, "rb").read(HEADER_SIZE))
        print(f"kind={KIND_NAMES.get(h.kind, h.kind)} chunk={h.chunk_size} plain={h.plain_size} "
              f"chunks={h.chunk_count} expectedFileSize={h.expected_file_size}")
    elif a.cmd == "kat":
        _, digest = kat()
        print(digest)
    elif a.cmd == "selftest":
        sys.exit(0 if selftest() else 1)


if __name__ == "__main__":
    main()
