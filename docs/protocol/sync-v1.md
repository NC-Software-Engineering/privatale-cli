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
  may instead carry `"blobRef": "uuid"` of a committed blob (§7) and no
  `payload`; exactly one of the two is present.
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
other stored items. The purge item itself stays as the marker.

### 5.2 `GET /sync/v1/pull?deviceId=&since=&limit=`

`since` is the last processed `seq` (0 for none). `limit` is 1..=256 (default
128). The server also caps a page at 8 MiB of payload.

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
`coversUpToSeq` becomes the latest (CONF-17). Errors: as in push, with
`409 doc_purged`, `409 stale_epoch` and `400 invalid_request` (covers out of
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
  `{"devices": [{"deviceId", "status": "active|revoked", "lastSeenAt", "stale"}]}`.
  `lastSeenAt` is RFC 3339 UTC. `stale` is true after 180 days without use. Stale
  devices are shown to the user and are never removed automatically (SYNC-12).
- `POST /devices/v1/{id}/revoke` with `{"deviceId": "<caller>"}` revokes another
  device of the owner. Response `204`, or `404 not_found` for an unknown device.
  A device cannot revoke itself (`400 invalid_request`).
- `PUT /keys/v1/envelopes` with
  `{"deviceId", "envelopes": [{"envelopeId", "keyVersion", "recipientType": "device|recovery", "recipientId", "ciphertext"}]}`
  stores opaque AMK envelopes, idempotently by `envelopeId`. The same id with
  different content is `409 envelope_conflict`; nothing in the request is stored.
- `GET /keys/v1/envelopes?deviceId=&minKeyVersion=` returns the caller device's
  envelopes and the recovery envelopes.
- An item with an older `keyVersion` from a non-revoked device is accepted
  (CONF-13).

## 7. Blobs (large snapshots, STO-06)

The in-memory reference server does not implement this section yet; its
conformance scenarios are added together with the server-side blob path.

- `POST /blobs/v1` with `{"deviceId", "blobId", "chunkCount", "totalSize", "ciphertextSha256"}`
  starts an upload. A single file is at most 5 GiB, and the owner's media quota
  is checked first.
- `PUT /blobs/v1/{blobId}/chunks/{n}` (`application/octet-stream`, at most
  4 MiB) uploads one chunk. `n` is zero-based.
- `POST /blobs/v1/{blobId}/commit` with `{"deviceId"}` checks the chunk count,
  total size and SHA-256 of the concatenated ciphertext. Response `204` or
  `409 blob_mismatch`.
- `GET /blobs/v1/{blobId}/chunks/{n}?deviceId=` downloads one chunk.
- Only committed blobs may be referenced by `blobRef`. Uncommitted uploads expire.

## 8. Limits and retries

| Limit | Value |
| --- | --- |
| Items per push | 32 |
| Decoded payload per push | 4 MiB |
| Inline item payload | 1,048,576 bytes |
| Pull page | 256 items or 8 MiB |
| Blob chunk | 4 MiB |
| Default owner quota (STO-03) | 2 GB; never above 10 GB |

Retries are always safe: push and snapshot are idempotent by `itemId`, ack is
monotonic, and envelope and blob operations are idempotent by their ids. Clients
retry `5xx`, `429` and connection failures with backoff. They never retry `4xx`
other than `429` unchanged.
