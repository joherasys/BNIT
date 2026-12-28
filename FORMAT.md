# The BNIT file format, version 1

All numbers are little-endian. A file is a 96-byte header followed by chunks.

## Header

| Offset | Size | Meaning |
|---|---|---|
| 0 | 8 | `BNITBIN` then byte 0x1A |
| 8 | 4 | Version: 1 |
| 12 | 4 | Flags: 1 if locked, otherwise 0 |
| 16 | 4 | PBKDF2 rounds (600,000), or 0 if not locked. Readers accept 100,000 to 10,000,000 |
| 20 | 4 | Chunk size: 1,048,576 |
| 24 | 32 | Random salt, new for every file |
| 56 | 16 | Passphrase check value |
| 72 | 24 | Zero |

## Key

The passphrase is normalised to Unicode NFC and encoded as UTF-8. PBKDF2-HMAC-SHA512 with the salt gives 64 bytes: the first 32 are the AES-256 key, the next 16 are the check value, and the rest are not used.

## Chunks

Each chunk is a 4-byte length word, the data, then a 16-byte tag. The top bit of the length word marks the last chunk. Every other chunk holds exactly 1,048,576 bytes. Chunks are numbered from 0.

- **Locked:** AES-256-GCM. The nonce is the chunk number (8 bytes) then 4 zero bytes. The additional data is the header then the length word. The key is new for every file, so a nonce never repeats under one key.
- **Not locked:** the data is stored as it is. The tag is the first 16 bytes of SHA-256(header, chunk number as 8 bytes, length word, data). It finds accidental damage, not deliberate changes.

Changed, missing, reordered or cut-off chunks are all refused.

## Contents

The chunk data, joined together, is a list of records. Each starts with 24 bytes:

| Offset | Size | Meaning |
|---|---|---|
| 0 | 1 | 1 file, 2 folder, 0 end |
| 1 | 3 | Zero |
| 4 | 4 | Length of the name in bytes |
| 8 | 8 | File size (0 for folders) |
| 16 | 8 | Time last changed, as a Windows FILETIME (0 for folders) |

Then the name in UTF-8, with `/` between folders, then the file's bytes. A folder comes before anything inside it. The end record closes the last chunk, and nothing may follow it.

Readers must refuse names that are not ordinary relative Windows names, such as `..`, drive letters, `NUL`, or names ending in a dot.
