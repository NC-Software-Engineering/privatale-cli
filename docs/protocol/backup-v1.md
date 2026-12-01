# Backup v1 (PTB1)

PTB1 is a logical backup of one owner's current document snapshots and already
encrypted media. A holder of the recovery code can read and authenticate the
archive independently of a profile. An unlocked profile retains the recipient
public key and the backup PSK, enabling authenticated writes without retaining
the recovery code. Anyone with both writer keys can create a valid archive.
The format does not establish recency or distinguish multiple authorized writers.

## Header and key schedule

Integers are little-endian. Only the creation timestamp is signed. Labels below are the exact ASCII bytes
with no terminator. The clear header is the concatenation of ASCII `PTB1`, one
version byte `01`, a 16-byte code ID and the 32-byte X25519 encapsulated key
`enc`. The stable code ID links archives created with the same code ID. File
length also reveals a padded size bucket. Owner, modules, dates and exact object
sizes belong inside the encrypted stream.

Given the decoded 32-byte recovery code, derive the X25519 private key bytes
and a 32-byte PSK separately with HKDF-SHA256 (IKM = code, salt = code ID,
output length = 32). The respective info labels are
`privatale/backup/v1/recipient` and `privatale/backup/v1/psk`. Compute the
public key by X25519 scalar multiplication by the standard base point. Use
RFC 9180 mode 0x01 (PSK), DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and
ChaCha20Poly1305. Set the HPKE PSK ID to the raw 16 code ID bytes and the
setup info to `privatale/backup/v1/hpke`. Generate fresh KEM randomness for
each archive. Export 32 bytes under `privatale/backup/v1/content` from the
HPKE context to obtain the XChaCha20Poly1305 record key. No separate key
envelope is transmitted.

A deterministic transport vector uses synthetic code bytes `01` × 32,
code ID `02` × 16, HPKE ephemeral derivation input `2a` × 32 and one
logical byte `01`. Rust and the [independent Python encoder](../../tests/oracles/check_backup_frames.py)
check the [SHA-256 digest of the complete output](../../test-vectors/backup-frame-v1.sha256).

## Authenticated records

Each wire record is exactly 65,536 bytes. Byte 0 is a flag (0 for continued, 1
for final). Bytes 1 through 65,519 are ciphertext; the last 16 bytes contain
the Poly1305 tag. The nonce is the first 16 bytes of HKDF-SHA256(IKM = record
key, empty salt, info = `privatale/backup/v1/nonce-prefix`, L = 32) followed
by the zero-based u64 record index. AAD concatenates the full 53-byte header,
the u64 record index and the flag byte.

Record plaintext contains a u32 used length, a 65,507-byte payload slot and
a u64 record count. The used prefix of each slot contributes to the logical
stream. The rest of that slot must contain zeros. Only the final record carries
the total number of records (including itself); preceding count fields are zero.

For logical length L, write floor(L / 65,507) full continued records and one
record with the remaining bytes (possibly zero). Apply Padmé to the byte length
of this record stream, excluding the 53-byte header, and round upward to a
whole 65,536-byte record. Precisely, let B = (floor(L / 65,507) + 1) × 65,536,
E = floor(log2(B)), S = floor(log2(E)) + 1. Round B upward to a multiple of
2^(E−S), then divide by 65,536 rounding upward to obtain the final record
count. Append empty records as needed. Mark only the last record as final and
include its count. A full slot can never carry the final flag. This padding
rule bounds the last partially filled slot and any following empty slots
without disclosing their used lengths.

Decoders authenticate each record before inspecting it, verify the canonical
padding/count and require EOF immediately after the final tag. Any failure
invalidates the entire archive. Stage decoded data privately until final
authentication and logical validation have completed.

## Logical stream

The encrypted manifest precedes all item bodies. Fields are consecutive with
no alignment, terminators, or implicit native types. Integers below give
their exact widths and are little-endian. Identifiers are raw 16-byte strings.

| Field | Encoding |
| --- | --- |
| Owner and archive creation | owner ID, i64 Unix seconds |
| Inventory counts | u16 module count, u32 document count, u32 blob count |
| Each module | u8 label byte length, ASCII label bytes |
| Each document | u16 module index, document ID, u64 current epoch, u64 snapshot byte length |
| Each blob | u32 document index, blob ID, u64 ciphertext byte length (zero denotes explicit omission) |

Indices are zero-based positions in the corresponding manifest list. Labels
match `[a-z][a-z0-9-]{0,63}`, including `journal` for the journal.
Empty modules are representable. The format permits up to 256 modules and a
combined 65,536 document and blob entries. Module labels are unique, document
IDs are unique within each module, owner and document IDs must be nonzero, and blob IDs are unique within each
document. An unknown index, invalid label, zero-length snapshot or duplicate
identity invalidates the archive.

Append the exact current-epoch snapshot bytes for each document in manifest
order, then the unmodified ciphertext of each present blob in manifest order.
An omitted blob has no body. There is no trailer in the logical stream.
Implementations consume each item by its authenticated length, streaming media
without buffering its full contents. The native source reads the logical
documents rather than backing up SQL pages. Device identity, AMK, local queues
and derived indexes are outside this format. Publication and item-specific
restore checks belong to the consumer's transaction.

## History, deletion and older archives

A snapshot includes the history retained within its current document epoch.
An ordinary edit can hide text from the current view while the snapshot
still carries it. Trash status is part of a document snapshot until purge.
After forget-history takes effect, a new archive contains the replacement
epoch and its retained state. After purge takes effect, a new archive omits
the retired document and its attachment inventory. An account profile
refuses to create an archive while a known history removal or purge still
awaits confirmation or local application.

An archive already written continues to contain the state it captured.
Restoring it can bring back text or attachments removed from the live
profile later. Each archive requires the recovery code used to create it.
A replacement recovery code opens archives written with that replacement.
Account encryption-key rotation can leave the recovery code unchanged,
so both sides of that rotation can use the same code. The clear code ID
links archives written with that ID.

## Logical archive test vector

The [synthetic vector](../../test-vectors/backup-v1.csv) contains the recovery
code, complete PTB1 archive and expected logical contents. Binary columns use
hex, integer columns use decimal, and the module labels are separated by
`|`. The snapshot and attachment ciphertext are the exact bytes expected
after backup decryption. The snapshot is a synthetic Loro journal entry with a
reference to an encrypted attachment. The second module, contacts, is empty.
To reproduce the archive from the saved fields, use code bytes `01` × 32,
code ID `02` × 16 and KEM input `2a` × 32. These fixed values are for this
test vector only.

Run `python3 tests/oracles/check_backup_vectors.py` to decrypt the frozen
archive independently in Python. Both implementations compare the manifest and
item bodies with the same row and reject the same one-byte ciphertext change.
