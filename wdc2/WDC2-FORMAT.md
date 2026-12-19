# WDC2 — Wispday Chunked Encrypted Container

Format for large encrypted media (video now; audio, PDFs and documents later).
Photos keep the existing single-blob AES-GCM format and are not affected.

The executable reference is `tools/wdc2.py`. Any implementation (Swift, Kotlin,
server-side tooling) must produce byte-identical output for the same inputs —
checked by the known-answer test at the bottom.

## Keys

- One random 16-byte **DEK** per file (AES-128-GCM). 24/32-byte keys also decode.
- The DEK is wrapped by the master (or guest) key exactly like photos today:
  `encrypted_dek`, `dek_iv`, `dek_tag` via `encryptionService.wrapDEK()`.
- Never reuse a DEK for two files.

## Layout

All offsets in bytes.

| Offset | Size | Field | Encoding |
|---|---|---|---|
| 0 | 4 | magic `WDC2` | ASCII |
| 4 | 1 | header version = `1` | u8 |
| 5 | 1 | content kind (0 binary, 1 mp4, 2 quicktime) | u8 |
| 6 | 2 | reserved, write `0` | — |
| 8 | 4 | chunk size (plaintext bytes per chunk) | u32 **little-endian** |
| 12 | 8 | plaintext size | u64 **little-endian** |
| 20 | 7 | nonce prefix (random per file) | bytes |
| 27 | 5 | reserved, write `0` | — |
| 32 | … | chunks | see below |

Chunk `i` (0-based) on disk = `ciphertext (plainLen_i bytes) ‖ GCM tag (16 bytes)`.

```
chunkCount   = plainSize == 0 ? 1 : ceil(plainSize / chunkSize)
plainLen_i   = i < chunkCount-1 ? chunkSize : plainSize - (chunkCount-1)*chunkSize
fileOffset_i = 32 + i * (chunkSize + 16)
fileSize     = 32 + plainSize + chunkCount * 16          (must match exactly)
```

A zero-byte plaintext still has exactly one (empty, "last") chunk.

## Nonce and authentication

```
nonce_i (12 bytes) = noncePrefix (7) ‖ u32 big-endian i ‖ lastFlag (0x01 if i == chunkCount-1 else 0x00)
AAD              = the full 32 header bytes, exactly as stored on disk
```

What this protects against:

| Attack | Why it fails |
|---|---|
| Flip a byte in a chunk | That chunk's tag fails |
| Reorder / swap chunks | Chunk is opened with the nonce of its position |
| Cut off the end | File size ≠ header size; or, if header is edited, AAD fails |
| Edit header (size, chunk size, kind) | Every chunk authenticates the header as AAD |
| Append bytes | File size mismatch |
| Wrong key | Chunk 0 is decrypted at open time and fails |

## Reader rules

1. Read 32-byte header, check magic and version.
2. Check `fileSize == 32 + plainSize + chunkCount*16`. Mismatch → reject.
3. Decrypt chunk 0 immediately (fail fast on wrong key).
4. Serve any byte range by decrypting only the chunks it touches.
5. Never return bytes from a chunk whose tag failed.

## Known-answer test

```
key        = 00 01 02 … 0f                 (16 bytes)
noncePrefix= a0 a1 a2 a3 a4 a5 a6
chunkSize  = 1024
kind       = 1 (mp4)
plaintext  = byte[i] = (i*7 + 3) & 0xff,  i = 0..2499
→ sha256(file) = c9a74a58f153ac222801c73523b43042841f1d571cc4d0fbbc96dd03c066b0e8
```

`python3 tools/wdc2.py kat` prints it; the iOS `runSelfTest()` checks the same value.
