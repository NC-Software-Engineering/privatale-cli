# Sync wire contract v1 (`/sync/v1`)

Status: experimental prototype contract for local, synthetic testing. It is not a
production API, a hosted-service promise or a compatibility guarantee. The
server implementation is private; this document, the synthetic fixtures under
[`test-vectors/sync-v1-wire.json`](../../test-vectors/sync-v1-wire.json) and the conformance scenarios in
`crates/privatale-cli/tests/sync_v1_conformance.rs` are public. Any server claiming
this contract runs the same scenarios.

The server is an ordering and storage service for **opaque encrypted items**. It
never sees plaintext, keys or document structure, and it makes no conflict
decisions. Clients verify every item with the
[sync item AEAD profile](crypto-v1.md#inline-sync-items) before applying it;
server acceptance is not cryptographic verification.

## 1. Conventions

- Transport is HTTPS with JSON bodies (`Content-Type: application/json`, UTF-8).
  Plain HTTP is acceptable only to a loopback test server.
- UUIDs are lowercase hyphenated strings (`8-4-4-4-12`). A UUID maps to the
  16 raw network-order bytes used by the AAD. Any other spelling is rejected
  with `400 invalid_request`.
- Binary values are standard base64 with padding (RFC 4648 §4). Lengths below
  always refer to decoded bytes.
- `seq`, `since`, `epoch` and `coversUpToSeq` are JSON integers in
  `0 ..= 2^53-1`, so that web clients keep exact values. `seq` starts at 1.
- Unknown request fields are rejected (`400 invalid_request`). Clients ignore
  unknown response fields.
- Error responses have the body `{"error": "<code>"}` plus the documented
  extra fields. Error bodies never echo tokens, payloads or request bodies.

## 2. Identity, owner and device

Every request carries `Authorization: Bearer <native access token>` from the
account session flow. The server derives `ownerId` **only** from that session.
No request field names an owner. A client that encrypted items for a different
owner simply produces items that other devices of this owner fail to decrypt.

Every request also names the calling device, as `deviceId` in a POST/PUT body
or as a `deviceId` query parameter for GET. The first sync request of a session
binds that session to the `deviceId` and registers the device as `active` for
the owner. After that:

| Situation | Response |
| --- | --- |
| Missing, malformed, expired or revoked session | `401 unauthenticated` |
| Session bound to another `deviceId` | `403 device_mismatch` |
| Device registered by another session of the same owner | `403 device_mismatch` |
| Device revoked (CONF-14) | `403 device_revoked`; nothing is written |

A `deviceId` is scoped to its owner. The same value used by another owner's
session is an unrelated device of that other owner: it never grants access to,
or affects, this owner's log or devices. A server never looks a device up
outside the authenticated owner's partition.

## 3. Items

An item is one encrypted log entry. Wire form:

```json
{
  "docId": "uuid", "itemId": "uuid",
  "kind": "change | snapshot | epoch | purge | embedding",
  "epoch": 1, "keyVersion": 1, "formatVersion": 1,
  "coversUpToSeq": 7,
  "payload": "base64"
}
```

- `coversUpToSeq` is present exactly for `snapshot` and must be lower than the
  snapshot's own assigned `seq`.
- `payload` is the complete `PTI1` envelope, at most 1,048,576 bytes. An item
  whose envelope would be larger (STO-06) instead carries `"blobRef": "uuid"`
  of a committed blob (§7) and no `payload`; exactly one of the two is present.
  The blob's bytes are the item's class-2 `PTB1` stream
  ([crypto profile](crypto-v1.md#streaming-blobs)): the sync context of the
  item followed by the `blobId`, keyed by the item's document key. A blob is
  referenced by at most one `itemId`.
- `formatVersion` is `1`. `keyVersion` is at least 1.
- In pull responses an item also has `seq` (assigned by the server) and
  `deviceId` (the pushing device). Both are AAD inputs, so the server must
  return them exactly as stored.
- `itemId` is unique per owner. Re-sending an identical item is idempotent; the
  same `itemId` with different content is a client bug (`rejected:item_conflict`).

## 4. Ordering and visibility

The server assigns a strictly increasing `seq` per owner. An item becomes
visible to pull only when every lower `seq` of that owner is written
(“write, then move the head”). Concurrent pushes never let a puller skip an item.
Sequences may have gaps after compaction or purge; a client's cursor is simply the
last `seq` it has processed.

`headSeq` in responses is the exclusive visibility bound: all visible items have
`seq < headSeq`.

## 5. Endpoints

### 5.1 `POST /sync/v1/push`

Request: `{"deviceId": "uuid", "items": [item, ...]}` with 1..=32 items and at
most 4 MiB of decoded payload in total. `snapshot` items are not accepted here
(§5.4).

Response `200`:

```json
{"results": [{"itemId": "uuid", "seq": 12, "status": "stored"}], "headSeq": 13}
```

Items are processed in order. `status` is one of:

| Status | Meaning | `seq` |
| --- | --- | --- |
| `stored` | Newly stored | assigned |
| `duplicate` | Same `itemId` and same content already stored (SYNC-04) | original |
| `rejected:doc_purged` | Document was permanently deleted (CONF-06) | `null` |
| `rejected:stale_epoch` | `epoch` is lower than the document's current epoch (CONF-08) | `null` |
| `rejected:epoch_ahead` | A non-`epoch` item with an epoch higher than the document's current one | `null` |
| `rejected:item_conflict` | Same `itemId`, different content | `null` |
| `rejected:blob_missing` | `blobRef` names no committed blob of this owner, or one another item already references | `null` |
| `rejected:not_processed` | An earlier item in this request was rejected | `null` |

Processing stops at the first rejection; every later item is `not_processed`
and was not written. Clients move each `doc_purged` item's unsent work into a new
record and notify the user (CONF-06), and rebase each `stale_epoch` item onto
the new epoch or turn it into a conflict copy (CONF-08).

Whole-request failures write nothing:
`400 invalid_request`, `413 batch_too_large`, `507 quota_exceeded`
(`{"error": "quota_exceeded", "usedBytes": n, "quotaBytes": n}`).

A document is created by its first item, at that item's epoch. An `epoch` item
with a higher `epoch` than the document's current one becomes the
document's current epoch. The server then deletes every stored item of that
document with a lower epoch. A `purge` item (its payload seals an empty
plaintext: only the `docId` matters) marks the document purged and deletes its
other stored items. The purge item itself stays as the marker. Whenever the
server deletes an item (here, in §5.4 or by compaction), it also deletes the
blob that item references.

### 5.2 `GET /sync/v1/pull?deviceId=&since=&limit=`

`since` is the last processed `seq` (0 for none). `limit` is 1..=256 (default
128). The server also caps a page at 8 MiB of payload; a `blobRef` item counts
as 16 bytes and the client downloads its blob separately (§7).

Response `200`:

```json
{"items": [item_with_seq_and_device, ...], "nextSince": 20, "headSeq": 31, "more": true}
```

Items are in ascending `seq`, all with `since < seq <= nextSince < headSeq`.
The page describes the whole range `(since, nextSince]`: every visible item in
it is returned, so any missing number in the range is empty (removed or never
assigned). When `more` is false, `nextSince` is `headSeq - 1` (or `since` if
that is lower); otherwise it is the `seq` of the last returned item. The client
stores `nextSince` as its cursor only after it has durably received the page.

`410 cursor_expired` (`{"error": "cursor_expired", "minSeq": n}`) is returned when
`since < minSeq`, where `minSeq` is the current checkpoint `covers` (§5.3), or
when the device was inactive for 90 days (SYNC-08). The client then performs a
full sync (§5.3). A cursor at or after `covers` keeps pulling normally: items the
server removed after it are represented by later retained items (a covering
snapshot, the new epoch or the purge marker), and the page range tells the
client that the skipped numbers are empty (SYNC-03).

### 5.3 `GET /sync/v1/checkpoint?deviceId=`

Full-sync starting point after `cursor_expired` (CONF-09).

```json
{"covers": 40, "snapshots": [item, ...], "purged": ["uuid", ...], "headSeq": 61}
```

- `snapshots` holds the latest snapshot of every non-purged document in its
  current epoch, if it has one. Each has `coversUpToSeq >= covers`.
- `purged` lists every purged document.
- Every item with `seq <= covers` that is not listed was removed and is fully
  represented by `snapshots` and `purged`. `covers` is 0 when nothing was ever
  removed. A server computes it as the minimum of: the highest removed `seq`;
  one less than the lowest retained item that is neither a listed snapshot nor
  a purge marker (or `headSeq - 1`); and the listed snapshots' `coversUpToSeq`.

The client installs the checkpoint, sets its cursor to `covers`, pulls from
there, and then sends its unsent local changes. Items it receives again are
harmless (SYNC-06). A document the checkpoint omits has no snapshot in its
current epoch, so all of its retained items are after `covers`: the client
keeps its local state of it. If `covers` is lower than the client's cursor
(`cursor_expired` for inactivity only), nothing after the cursor was removed;
the client keeps its state and pulls again from its cursor.

### 5.4 `POST /sync/v1/snapshot`

Request: `{"deviceId": "uuid", "item": snapshot_item}`.

Response `200`: `{"itemId": "uuid", "seq": 51, "status": "stored|duplicate", "headSeq": 52}`.

`coversUpToSeq` must be lower than the assigned `seq`. The server writes the
snapshot first, and only then deletes the same document's `change`, `epoch` and
older `snapshot` items with `seq <= coversUpToSeq` and the same or lower epoch
(SYNC-07). If a crash interrupts the deletion, it is repeated later and nothing is
lost. Concurrent snapshots are both stored; the one with the larger
`coversUpToSeq` becomes the latest (CONF-17). A snapshot larger than 1 MiB
carries a `blobRef` (STO-06). Errors: as in push, with `409 doc_purged`,
`409 stale_epoch`, `409 blob_missing` and `400 invalid_request` (covers out of
range) returned as the whole response.

### 5.5 `GET /sync/v1/account?deviceId=`

Response `200`: `{"ownerId": "uuid"}`, the owner of the authenticated session.
Clients use it as the `ownerId` input of every item AAD, so all devices of one
account derive the same AAD. It is not a selector: no request ever names an
owner, and the value grants nothing by itself.

### 5.6 `POST /sync/v1/ack`

Request: `{"deviceId": "uuid", "seq": 30}`. Response `204`. Records how far the
device has processed (`ackSeq`). The value never moves backward, and a value of
`headSeq` or higher is `400 invalid_request`.

## 6. Devices and keys

- `GET /devices/v1?deviceId=` returns
  `{"devices": [{"deviceId", "status": "active|revoked", "lastSeenAt", "stale", "publicKey"?, "keyProof"?, "proofKeyVersion"?}]}`.
  `lastSeenAt` is RFC 3339 UTC. `stale` is true after 180 days without use. Stale
  devices are shown to the user and are never removed automatically (SYNC-12).
  The three key fields are present exactly when the device registered a key.
- `PUT /devices/v1/key` with
  `{"deviceId", "publicKey": base64(32), "keyProof": base64(32), "proofKeyVersion": n}`
  registers the **caller's** X25519 public key for device envelopes. Response
  `204`. A device's key is immutable: the same values again are `204`, different
  ones `409 device_key_conflict`. `proofKeyVersion` is at least 1. The server
  stores the values opaquely; it cannot check the proof.
- `POST /devices/v1/{id}/revoke` with `{"deviceId": "<caller>"}` revokes another
  device of the owner. Response `204`, or `404 not_found` for an unknown device.
  A device cannot revoke itself (`400 invalid_request`).
- `PUT /keys/v1/envelopes` with
  `{"deviceId", "envelopes": [{"envelopeId", "keyVersion", "recipientType": "device|recovery", "recipientId", "ciphertext"}]}`
  stores opaque AMK envelopes, idempotently by `envelopeId`. The same id with
  different content is `409 envelope_conflict`; nothing in the request is stored.
- `GET /keys/v1/envelopes?deviceId=&minKeyVersion=` returns the caller device's
  envelopes and the recovery envelopes.
- `PUT` stores the whole request or nothing, also under concurrency: two
  requests that overlap in an `envelopeId` with different content never both
  partially succeed.
- An item with an older `keyVersion` from a non-revoked device is accepted
  (CONF-13).

### 6.1 Device keys and AMK rotation (client rules, KEY-07, CONF-13)

The server is not trusted with keys. These rules let every client of the
account interoperate:

- **Key proof.** `keyProof` is HKDF-SHA256 with IKM = the AMK of version
  `proofKeyVersion`, no salt, info = `privatale/device-key-proof/v1\0 ||
  ownerId || deviceId || publicKey || proofKeyVersion:LE32`, 32 bytes. A client
  seals an envelope only for a device whose proof it verified with an AMK it
  holds, and compares proofs in constant time. A device registers its key when
  it joins and proves it with the newest AMK version it holds.
- **Recovery key.** For AMK version 1 the recovery envelope is the symmetric
  `PTR1` wrapper. Later versions are device (`PTK1`) envelopes whose recipient
  key pair is derived from the recovery secret: private key = HKDF-SHA256(IKM =
  recovery secret, no salt, info = `privatale/recovery-device-key/v1\0 ||
  ownerId || recoveryId`), with `recipientType` `recovery` and `recipientId` =
  `recoveryId`, the `envelopeId` of the version-1 recovery envelope. Every
  device of the account learns the recovery public key when it is created or
  joins with the recovery code, so any device can rotate without the code.
- **Envelope ids** for versions 2 and later are deterministic:
  the first 16 bytes of SHA-256(`privatale/envelope-id/v1\0 || ownerId ||
  keyVersion:LE32 || recipientType:u8 (1 device, 2 recovery) || recipientId`),
  with the UUID version nibble set to 8 and the variant bits to `10`.
- **Rotation.** After revoking a device, a client picks version `v` = highest
  version it holds + 1 and a fresh random AMK. In one `PUT` it uploads an
  envelope for every active device with a verified key (itself included) and
  the recovery envelope. On `409 envelope_conflict` another device rotated to
  `v` first. In either case the client then fetches its own envelope for `v`
  and adopts the AMK in it, so concurrent rotations converge on the stored one.
  Afterwards it seals new items, snapshots and envelopes with `v`.
- **Receiving a version.** A client that meets an item with a `keyVersion` it
  does not hold fetches envelopes with `minKeyVersion` above its highest
  version, opens its own device envelope and keeps every older version, so it
  can still open older items. It then seals with the newest version.
- A revoked device gets no envelope for `v` and is refused by the server. It
  can still read what it downloaded before; rotation protects only later data.

## 7. Blobs (STO-06, STO-09, STO-12)

Blobs hold large encrypted items (§3); media attachments use the same
endpoints later. All blob bytes are ciphertext. Chunks are 4,194,304 bytes
(4 MiB); every chunk except the last has exactly that size.

- `POST /blobs/v1` with
  `{"deviceId", "blobId", "totalSize", "chunkCount", "ciphertextSha256": base64(32)}`
  starts an upload. Response `204`. `totalSize` is 1..=5,036,236,845 (the
  ciphertext of a 5 GB file, STO-12); a larger value is `413 blob_too_large`.
  `chunkCount` must be `ceil(totalSize / 4 MiB)`, otherwise `400
  invalid_request`. The same `blobId` with the same values again is `204` in
  any state; different values are `409 blob_conflict`. The owner's media quota
  (default 20 GB) is checked here, before any chunk: if the sum of `totalSize`
  over its live uploads, its committed blobs and this one exceeds it, the
  response is `507 quota_exceeded` with `usedBytes` and `quotaBytes`.
- `PUT /blobs/v1/{blobId}/chunks/{n}?deviceId=` with an
  `application/octet-stream` body uploads chunk `n` (zero-based). A wrong size
  or `n >= chunkCount` is `400 invalid_request`, an unknown blob `404
  not_found`. Re-uploading a chunk before commit replaces it; after commit the
  identical bytes are `204` and other bytes `409 blob_committed`.
- `POST /blobs/v1/{blobId}/commit` with `{"deviceId"}` checks that every chunk
  is present and that the SHA-256 of their concatenation is `ciphertextSha256`.
  Response `204` (also when already committed), `409 blob_mismatch` (nothing
  changes; missing chunks can still be uploaded) or `404 not_found`.
- `GET /blobs/v1/{blobId}/chunks/{n}?deviceId=` returns one chunk of a
  committed blob as `application/octet-stream`. Anything else is `404 not_found`.
- An upload that is not committed within 24 hours of its start expires: it no
  longer counts toward the quota and is `404 not_found` (STO-09).
- Only committed blobs may be referenced by `blobRef`. A referenced blob is
  deleted together with its item (§5.1). Clients verify the blob by decrypting
  it; the server's hash check is only an upload integrity check.

## 8. Limits and retries

| Limit | Value |
| --- | --- |
| Items per push | 32 |
| Decoded payload per push | 4 MiB |
| Inline item payload | 1,048,576 bytes |
| Pull page | 256 items or 8 MiB |
| Blob chunk | exactly 4 MiB, the last one shorter |
| Blob size | 5,036,236,845 bytes; media quota 20 GB (STO-12) |
| Default owner quota (STO-03) | 2 GB; never above 10 GB |

Retries are always safe: push and snapshot are idempotent by `itemId`, ack is
monotonic, and envelope and blob operations are idempotent by their ids. Clients
retry `5xx`, `429` and connection failures with backoff. They never retry `4xx`
other than `429` unchanged.
