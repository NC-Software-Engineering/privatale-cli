# Sync wire contract v1 (`/sync/v1`)

Status: experimental prototype contract for local, synthetic testing. It is not a
production API, a hosted-service promise or a compatibility guarantee. The
server implementation is private; this document, the synthetic fixtures under
[`test-vectors/sync-v1-wire.json`](../../test-vectors/sync-v1-wire.json) and the conformance scenarios in
`crates/privatale-sync/tests/sync_v1_conformance.rs` are public. Any server claiming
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
- Query integers are canonical decimal: ASCII digits only, no sign and no
  leading zero (except `0` itself). Anything else is `400 invalid_request`.
- Unknown request fields are rejected (`400 invalid_request`). Clients ignore
  unknown response fields.
- Error responses have the body `{"error": "<code>"}` plus the documented
  extra fields. Error bodies never echo tokens, payloads or request bodies.

## 2. Identity, owner and device

Every request carries `Authorization: Bearer <access token>`. The token can be
a native access token or a short-lived web token. The browser obtains its
token through its cookie session and keeps it only in memory. Sync endpoints
accept bearer authorization only. On HTTP 401 the client asks
its session provider to renew authorization for the **same session and device**.
If renewal succeeds, it repeats the same method, target and bytes once.
A failed renewal or a second 401 ends the attempt. A 403 never triggers renewal.

The server derives `ownerId` **only** from that session.
No request field names an owner. A client that encrypted items for a different
owner simply produces items that other devices of this owner fail to decrypt.

Every request also names the calling device, as `deviceId` in a POST/PUT body
or as a `deviceId` query parameter for GET and DELETE. The first sync request of a session
binds that session to the `deviceId` and registers the device as `active` for
the owner. After that:

| Situation | Response |
| --- | --- |
| Missing, malformed, expired or revoked session | `401 unauthenticated` |
| Session bound to another `deviceId` | `403 device_mismatch` |
| Device registered by another session of the same owner | `403 device_mismatch` |
| Device revoked (CONF-14) | `403 device_revoked`; nothing is written |

Checks run in this order: the session (`401`); then the request is parsed, and
one whose body or query does not parse is `400 invalid_request`; then the
device is admitted (`403`); only then are the request's values validated. A
revoked device therefore gets `403 device_revoked` for any well-formed request.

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
- In push requests an `epoch` item also carries `"baseSeq": n`, and no other
  item does: the highest `seq` its device had processed when it made the
  epoch (its pull cursor, §5.2). It is a request parameter, not part of the
  item: the server neither stores nor returns it, and it does not take part in
  the duplicate check.

## 4. Ordering and visibility

The server assigns a strictly increasing `seq` per owner. An item becomes
visible to pull only when every lower `seq` of that owner is written
(“write, then move the head”). Concurrent pushes never let a puller skip an item.
Sequences may have gaps after compaction or purge; a client's cursor is simply the
last position durably received and accounted for, including changes parked for later application. A blocked inbox head is not skipped.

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
| `rejected:stale_epoch` | `epoch` is lower than the document's current epoch, or for an `epoch` item not higher (CONF-08) | `null` |
| `rejected:stale_base` | An `epoch` item whose document has a retained item with a `seq` above its `baseSeq`: its device made it without that item (CONF-08) | `null` |
| `rejected:epoch_ahead` | A `change` or `embedding` item with an epoch higher than the document's current one | `null` |
| `rejected:item_conflict` | Same `itemId`, different content | `null` |
| `rejected:blob_missing` | `blobRef` names no committed `item` blob of this owner (§7), or one another item already references | `null` |
| `rejected:not_processed` | An earlier item in this request was rejected | `null` |

Processing stops at the first rejection; every later item is `not_processed`
and was not written. So a response holds stored and duplicate items, then at
most one rejection followed only by `not_processed`; anything else is a broken
server (a client stops instead of sending again). A client sends the
`not_processed` items again in a new request, without the rejected ones and the
later items of their documents, so one refused document never holds back the
others. Clients move each
`doc_purged` item's unsent work into a new record and notify the user
(CONF-06), and rebase each `stale_epoch` item onto the new epoch or turn it
into a conflict copy (CONF-08); both happen when the next pull brings the purge
marker or the epoch. A refused `epoch` item and a refused `purge` item follow
§5.7.

Whole-request failures write nothing:
`400 invalid_request` (including an `epoch` item without `baseSeq`, another
item with one, or a `baseSeq` at or above `headSeq`), `413 batch_too_large`,
`507 quota_exceeded`
(`{"error": "quota_exceeded", "usedBytes": n, "quotaBytes": n}`).

A document is created by its first item, at that item's epoch. An `epoch` item
with a higher `epoch` than the document's current one, and a `baseSeq` at or
above the `seq` of every retained item of that document, becomes the document's
current epoch. The server then deletes every stored item of that document with
a lower epoch: the check guarantees that the epoch's device had seen all of
them, so none is lost unseen (CONF-08). A `purge` item (its payload seals an
empty plaintext: only the `docId` matters) marks the document purged and
deletes its other stored items, whatever the document's current epoch; it is
refused only for an already purged document. The purge item itself stays as
the marker. Whenever the server deletes an item (here, in §5.4 or by
compaction), it also deletes the blob that item references.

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
once after the device was inactive for 90 days (SYNC-08). Inactivity is
tracked per device and stream, on sync or blob requests (account-wide device/key requests do not refresh a stream), and
the device's next pull returns this `410` once. The client then performs a
full sync (§5.3). A cursor at or after `covers` keeps pulling normally: items the
server removed after it are represented by later retained items (a covering
snapshot, the new epoch or the purge marker), and the page range tells the
client that the skipped numbers are empty (SYNC-03).

`since >= headSeq` is `409 cursor_ahead`: the server knows less than this
device (for example it was restored from a backup). Numbers the server assigns
from now on may be at or below the device's cursor, so the client must not keep
pulling; it stops syncing and reports the condition.

### 5.3 `GET /sync/v1/checkpoint?deviceId=&afterDoc=`

Full-sync starting point after `cursor_expired` (CONF-09). It comes in pages
ordered by `docId` (the 16 bytes, which is also the order of the lowercase
UUID strings).

```json
{"covers": 40, "snapshots": [item, ...], "purged": ["uuid", ...], "headSeq": 61, "nextDoc": "uuid"}
```

- A page covers the documents with `docId` above `afterDoc` (all documents when
  it is absent): the latest snapshot of every non-purged document in its
  current epoch that has one, and the id of every purged document. Each
  snapshot has `coversUpToSeq >= covers`.
- A page holds at most 256 documents and 8 MiB of snapshot payload (a
  `blobRef` snapshot counts as 16 bytes), but always at least one document if
  any follows. `nextDoc` is the last `docId` of the page and is present exactly
  when more documents follow; the client asks for the next page with
  `afterDoc=nextDoc`.
- Every page reports `covers` and `headSeq` as of its own request. Every item
  with `seq <= covers` that is not listed was removed and is fully represented
  by `snapshots` and `purged`. `covers` is 0 when nothing was ever removed. A
  server computes it as the minimum of: the highest removed `seq`; one less
  than the lowest retained item that is neither a latest snapshot nor a purge
  marker (or `headSeq - 1`); and every latest snapshot's `coversUpToSeq`.

The client fetches every page and requires the same `covers` on all of them;
if it differs, a compaction ran in between and the client starts over. It
installs the pages' documents (it may do so document by document as the pages
arrive, so it never holds the whole account: installing a document again is
harmless), and only after the last page sets its cursor to `covers`, pulls from
there, and sends its unsent local changes. A snapshot that does not decrypt is
left out of the install; it is after `covers`, so the pull brings it again and
it is put aside (KEY-03). Items it receives again are harmless
(SYNC-06): a document whose page was fetched before a newer snapshot or epoch
of it receives that item by pull, since it is after `covers`. A document the
checkpoint omits has no snapshot in its current epoch, so all of its retained
items are after `covers`: the client keeps its local state of it. If `covers`
is lower than the client's cursor (`cursor_expired` for inactivity only),
nothing after the cursor was removed; the client keeps its state and pulls
again from its cursor.

### 5.4 `POST /sync/v1/snapshot`

Request: `{"deviceId": "uuid", "item": snapshot_item}`.

For the first snapshot of an offline document, the request adds
`"createOnly": true` and the snapshot covers position zero. The server
atomically creates the document and stores the snapshot. An existing document
(including a purged document) returns `409 document_exists`. Repeating the
same successful initial item returns its original sequence.

Response `200`: `{"itemId": "uuid", "seq": 51, "status": "stored|duplicate", "headSeq": 52}`.

`coversUpToSeq` must be lower than the assigned `seq`. The server writes the
snapshot first, and only then deletes the same document's `change`, `epoch` and
older `snapshot` items with `seq <= coversUpToSeq` and the same or lower epoch
(SYNC-07). A client compacts only a document it has fully seen: one with an
item it put aside for a missing key version is not (§5.7). If a crash interrupts the deletion, it is repeated later and nothing is
lost. Concurrent snapshots are both stored; the one with the larger
`coversUpToSeq` becomes the latest (CONF-17). A snapshot larger than 1 MiB
carries a `blobRef` (STO-06). Errors: as in push, with `409 doc_purged`,
`409 stale_epoch`, `409 blob_missing` and `400 invalid_request` (covers out of
range) returned as the whole response.

The enrollment lookup `GET /keys/v1/enrollment` takes an authenticated
session and no device ID. It returns the session's `ownerId` and the
encrypted version-one recovery envelope in `root`, or `null` for an empty
vault. A vault with existing encrypted records or envelopes and no unique
root returns `409 vault_conflict`. Initial registration also checks for an
occupied vault at the common envelope write endpoint.

### 5.5 `GET /sync/v1/account?deviceId=`

Response `200`: `{"ownerId": "uuid"}`, the owner of the authenticated session.
Clients use it as the `ownerId` input of every item AAD, so all devices of one
account derive the same AAD. It is not a selector: no request ever names an
owner, and the value grants nothing by itself.

### 5.6 `POST /sync/v1/ack`

Request: `{"deviceId": "uuid", "seq": 30}`. Response `204`. Records how far the
device has processed (`ackSeq`). The value never moves backward, and a value of
`headSeq` or higher is `400 invalid_request`.

### 5.7 Forgetting history and purging (client rules, CONF-06, CONF-08)

An epoch replaces a document for every device, so its device must have seen
everything the document holds, and nothing of the old history may leave it on
the way:

- **Forget after the pull.** A device that is asked to forget a document's
  history makes the `epoch` item in its next sync round, after it has pulled,
  with `baseSeq` = its cursor. Until the epoch is stored, the device keeps the
  document as it is, history included, and pushes none of its changes: the
  epoch carries their result, so the history of unsent work (text typed and
  deleted offline) never reaches the server. Only when the epoch is stored
  (`stored` or `duplicate`) does the device replace its document with the
  epoch's state. A device with no server forgets at once.
- **Only what the device has seen.** An item the device put aside because it
  lacks the item's AMK version (KEY-03, §6.1) is not seen, although its cursor
  passed it: another device may read it. Changes held for dependencies or behind a transition, even readable ones, also leave the record unseen. While a document holds such an item,
  the device makes no epoch for it (the request waits), no compaction snapshot
  of it (§5.4) and no purge of it (an explicit purge is refused, the 30-day
  purge skips it), so none of them deletes that item for everyone: it may be
  another device's restore and edit of a record that looks trashed here. A
  purge also waits while the document has a received item not yet applied.
  An item that fails to decrypt under a version the device holds is
  unreadable everywhere and does not count.
- **The 30-day purge follows a complete pull.** A device purges a record
  that spent 30 days in its trash only after a pull that received everything
  the server held (`more: false`, without a waiting-limit stop or a
  failed full sync), so a restore made elsewhere meanwhile reaches it first.
  The 30 days count from the last deletion: a record restored and deleted
  again starts over, also across the device's own epoch (below).
- **A refused epoch is made again.** On `stale_base` the device drops the
  epoch item, pulls what it had not seen, merges it as usual and makes a new
  epoch in a later round. On `stale_epoch` another device forgot first: the
  device drops its item and installs that epoch when the pull brings it,
  rebasing its unsent work onto it or moving it into a conflict copy (CONF-08);
  the history is forgotten, so it makes no epoch of its own. On `doc_purged`
  the pull brings the purge marker.
- **Its own epoch is no conflict.** When the answer to the epoch is lost and
  the device edits the document before it sends the epoch again (it gets
  `duplicate`) or pulls it back, it carries those edits onto the epoch as
  ordinary edits (text, metadata, attachments, a deletion repeated after a
  restore with its own time, and a review decided meanwhile as the decision
  itself): the epoch was made from exactly the state they
  follow. A change it cannot replay asks for review, and a pulled epoch then
  stays durably parked for its record; the cursor passes it. Local changes waiting for a transition are held back, and a new forget request is refused. Review can accept the remote state or upload a separate copy of the visible local text and available attachments under new identifiers; it does not upload the old edit history.
- **A refused purge is done.** A `purge` item refused with `doc_purged` means
  another device purged the document first; the purge is complete and the
  device removes its marker. Likewise when it pulls another device's marker for
  a document it already purged.

## 6. Devices and keys

- `GET /devices/v1?deviceId=` returns
  `{"devices": [{"deviceId", "status": "active|revoked", "lastSeenAt", "stale", "pushedSeq", "publicKey"?, "keyProof"?, "proofKeyVersion"?}]}`
  for at most 1000 devices. `lastSeenAt` is RFC 3339 UTC. `stale` is true after
  180 days without use. Stale devices are shown to the user and are never
  removed automatically (SYNC-12). `pushedSeq` is the highest `seq` the server
  assigned to an item from that device (0 for none). A device whose local
  state knows a lower own `seq` than its `pushedSeq`, with nothing left to
  send, was restored from a backup or cloned (CONF-10) and must take a new
  peer identity before it writes again. The three key fields are present
  exactly when the device registered a key.
- `PUT /devices/v1/key` with
  `{"deviceId", "publicKey": base64(32), "keyProof": base64(32), "proofKeyVersion": n}`
  registers the **caller's** X25519 public key for device envelopes. Response
  `204`. A device's key is immutable: the same values again are `204`, different
  ones `409 device_key_conflict`. `proofKeyVersion` is at least 1. The server
  stores the values opaquely; it cannot check the proof.
- `POST /devices/v1/{id}/revoke` with `{"deviceId": "<caller>"}` revokes another
  device of the owner. Response `204`, or `404 not_found` for an unknown device.
  A device cannot revoke itself (`400 invalid_request`). On device listings, an ordinary revocation carries `revokedByOther: true`. Repeating it on a self-revoked device preserves the original receipt and reason.
- `POST /devices/v1/self-revoke` takes
  `{"deviceId":"<caller>","selfRevocation":{"keyVersion":n,"proof":"<base64>"}}`.
  The caller derives 32 proof bytes with HKDF-SHA256 from AMK version n,
  absent salt, and info consisting of ASCII `privatale/self-revoke/v1`, a zero
  byte, owner UUID bytes, caller UUID bytes and n as little-endian uint32.
  The server checks length and version (the latest recovery envelope version,
  initially 1). A stale version returns `409 envelope_conflict`. It atomically
  stores the opaque receipt and revokes the bound device, returning 204.
  Subsequent requests from that session, including enrollment, return
  `403 device_revoked`. Listing devices includes the stored `selfRevocation`.
  On a full device page with further rows the response supplies `nextAfter`,
  the last UUID in the page. Continue with `&after=<nextAfter>`.
  Before a sync upload, including the first after joining, the client checks
  revoked device receipts against authenticated keys. A valid proof at the
  current version requires rotation to n+1 under §6.1. A verified later AMK
  satisfies that receipt, including after restart or concurrent rotation.
  An explicit ordinary revocation without a receipt needs no self-revocation notice. A revoked row with neither the reason nor a receipt (including legacy ambiguous rows), or an unverifiable self-revocation receipt, produces a notice and cannot authorize
  rotation. The local devices view reports pending, completed or unverified.
  A legacy profile missing its recovery recipient reports `E_RECOVERY_KEY`
  before uploading. Use `profile add-recovery --code-stdin` with the account
  recovery code. The client authenticates the code against the existing
  envelope and saves the derived recipient for this and subsequent sessions.
  The next sync can then rotate and include the recovery envelope.
- `PUT /keys/v1/envelopes` with
  `{"deviceId", "envelopes": [{"envelopeId", "keyVersion", "recipientType": "device|recovery", "recipientId", "ciphertext"}]}`
  and 1..=64 envelopes with distinct ids and a decoded `ciphertext` of at most
  4096 bytes stores opaque AMK envelopes, idempotently by `envelopeId`.
  Response `204`. The same id with different content is `409
  envelope_conflict`; nothing in the request is stored. A request that would
  leave the owner with more than 2000 stored envelopes, or more than 1,250,000
  decoded ciphertext bytes in them, is `413 envelope_limit` and stores nothing;
  the limits count only envelopes that are not retired (§6.2), and a request
  that only repeats stored envelopes is `204` even at a limit.
  The initial recovery envelope (version 1) is unique per owner across all
  writers. New registrations use the 300-byte PTR1 frame and the envelope ID
  as recipient ID. Concurrent independent initial registrations return one
  success and one `409 envelope_conflict`. An exact replay succeeds. Existing
  stored envelopes remain readable, including historical registrations.
- `GET /keys/v1/envelopes?deviceId=&minKeyVersion=` returns the caller device's
  envelopes and the recovery envelopes with `keyVersion >= minKeyVersion`, in
  ascending `keyVersion`, at most 1000. A client that receives 1000 asks again
  above the highest version it could use. Fetching changes nothing on the
  server.
- `POST /keys/v1/held` with `{"deviceId", "keyVersion": n}` (n ≥ 1) declares
  that the **caller** device durably holds every AMK version up to `n`.
  Response `204`; a lower value than one declared before is accepted and
  changes nothing. A client sends it only after it has saved those versions
  (§6.2).
- `PUT` stores the whole request or nothing, also under concurrency: two
  requests that overlap in an `envelopeId` with different content never both
  partially succeed.
- An item with an older `keyVersion` from a non-revoked device is accepted
  (CONF-13).

### 6.1 Device keys and AMK rotation (client rules, KEY-01, KEY-07, CONF-13)

The server is not trusted with keys. These rules let every client of the
account interoperate:

- **Key proof.** `keyProof` is HKDF-SHA256 with IKM = the AMK of version
  `proofKeyVersion`, no salt, info = `privatale/device-key-proof/v1\0 ||
  ownerId || deviceId || publicKey || proofKeyVersion:LE32`, 32 bytes. A client
  seals an envelope only for a device whose proof it verified with an AMK it
  holds, and compares proofs in constant time. A device registers its key when
  it joins and proves it with the newest AMK version it holds.
- **Envelopes of version 2 and later are chained.** The envelope of AMK
  version `v` is `PTK2`: the `PTK1` layout (`PTK2 || enc || ciphertext`, 308
  bytes) sealed in HPKE `mode_psk` (RFC 9180) instead of `mode_base`, with
  info and AAD labels `device-psk/hpke` and `device-psk/aad`, PSK =
  HKDF-SHA256(IKM = AMK of version `v - 1`, no salt, info =
  `privatale/amk/device-psk/key/v1\0 || context`) and PSK id =
  `privatale/amk/previous-version/v1\0 || (v - 1):LE32`. Only a holder of the
  previous AMK can produce one, so the server, or anyone with a session of the
  account, cannot plant a version: a client adopts version `v` only from an
  envelope that opens with the AMK of `v - 1` it already holds, and it rejects
  any other as forged. A planted envelope can still block version `v` (the
  ids are immutable), which is a denial of service, never a key the client
  uses. A device without the previous version cannot verify, and so cannot
  take, a later one: it joins again with the recovery code.
- **Recovery key.** For AMK version 1 the recovery envelope is the symmetric
  `PTR1` wrapper. Later versions are chained `PTK2` envelopes whose recipient
  key pair is derived from the recovery secret: private key = HKDF-SHA256(IKM =
  recovery secret, no salt, info = `privatale/recovery-device-key/v1\0 ||
  ownerId || recoveryId`), with `recipientType` `recovery` and `recipientId` =
  `recoveryId`, the `envelopeId` of the version-1 recovery envelope. Every
  device of the account learns the recovery public key when it is created or
  joins with the recovery code, so any device can rotate without the code. A
  joining device opens version 1 with the code and every later version from
  the previous one.
- **Envelope ids** for versions 2 and later are deterministic:
  the first 16 bytes of SHA-256(`privatale/envelope-id/v1\0 || ownerId ||
  keyVersion:LE32 || recipientType:u8 (1 device, 2 recovery) || recipientId`),
  with the UUID version nibble set to 8 and the variant bits to `10`. A client
  only considers the envelope with the id it expects.
- **Rotation.** After revoking a device, a client picks version `v` = highest
  version it holds + 1 and a fresh random AMK. In one `PUT` it uploads an
  envelope for every active device with a verified key (itself included) and
  the recovery envelope, all chained to `v - 1`; an account with more than 63
  such devices cannot rotate in v1. On `409 envelope_conflict` another device
  rotated to `v` first. In either case the client then fetches its own envelope
  for `v` and adopts the AMK in it if it opens, so concurrent rotations
  converge on the stored one. Afterwards it seals new items, snapshots and
  envelopes with `v`.
- **Receiving a version.** A client that meets an item with a `keyVersion` it
  does not hold fetches envelopes with `minKeyVersion` above its highest
  version, opens its own device envelopes one version at a time and keeps
  every older version, so it can still open older items. It then seals with the
  newest version. An item whose version it cannot obtain, because its
  envelope is forged or because there is none for this device, is put aside
  unverified (KEY-03) and the device moves on; so is a checkpoint snapshot
  (§5.3). A version that no envelope delivers is either not genuine or one
  this device was left out of (it registered its key after the rotation): such
  a device joins again with the recovery code. Until then it has not seen the
  documents that hold such items and neither forgets nor compacts them (§5.7).
  A joining device registers its key at once, so a rotation made before its
  first sync still includes it.
- A revoked device gets no envelope for `v` and is refused by the server. It
  can still read what it downloaded before; rotation protects only later data.
  A server that colludes with a device holding the AMK of `v - 1` (one revoked
  by this rotation, for instance) can still race the rotation with its own
  envelopes; closing that needs device approval with signed device keys
  (KEY-06), which v1 does not have.

### 6.2 Envelope retirement and limits (KEY-07)

An owner's envelopes are bounded (§6, §8), so the server keeps only envelopes
a device can still use. A retired envelope is as if it had never been stored:
it is not listed, does not count against the limits, and its id is forgotten
(the same id may be stored again, so a forged replacement is caught only by the
chained-envelope check of §6.1). At the latest when the next
`PUT /keys/v1/envelopes` of the owner stores something, the server retires:

- every `device` envelope whose `recipientId` is not an active device of the
  owner: revoked (a revoked device is refused everywhere, §6) or unknown. Such
  an envelope in a request is not stored either; honest clients seal only for
  the active devices that `GET /devices/v1` lists;
- every `device` envelope with `keyVersion` at or below the highest version
  that its recipient device has declared with `POST /keys/v1/held`.

Recovery envelopes are never retired: a device joining with the recovery code
opens every version from version 1 (§6.1). A client declares a version only
after it has durably saved it (and every lower one), never on fetching: a
device that declared a version it then lost cannot fetch its envelopes again
and joins with the recovery code. A client that never declares keeps all of
its device envelopes.

Each rotation adds one envelope per active keyed device and one recovery
envelope. The device envelopes are retired as devices declare their versions
or are revoked, but recovery envelopes stay. The limit therefore ends rotation
for good after about 2000 rotations in the life of an account, and sooner while
devices stay offline across many rotations without declaring. At a limit a
rotation fails with `413 envelope_limit` and stores nothing. A session of the
account can also fill the limit on purpose (recovery envelopes, or envelopes
for active devices at versions they will never declare), like it can fill the
item quota; that is a denial of service, never a key a client adopts, and
undoing it needs the operator. Device approval with signed device keys (KEY-06)
is the fix, which v1 does not have.

## 7. Blobs (STO-06, STO-09, STO-12, CONF-12)

All blob bytes are ciphertext. Chunks are 4,194,304 bytes (4 MiB); every chunk
except the last has exactly that size. A blob's `purpose` is fixed when its
upload starts:

- `item`: the class-2 stream of one large item (§3). That item's `blobRef`
  references it, and it is deleted together with the item.
- `media`: the class-1 `PTM1` stream of one attachment
  ([crypto profile](crypto-v1.md#streaming-blobs)), keyed by the attachment's
  own random file key. No item references it, so the server never learns
  which record uses which media. It stays until a client deletes it.

Endpoints:

- `POST /blobs/v1` with
  `{"deviceId", "blobId", "purpose": "item" | "media", "totalSize", "chunkCount", "ciphertextSha256": base64(32)}`
  starts an upload. Response `204`. `totalSize` is 1..=5,036,236,845 (the
  ciphertext of a 5 GB file, STO-12); a larger value is `413 blob_too_large`.
  `chunkCount` must be `ceil(totalSize / 4 MiB)`, otherwise `400
  invalid_request`; a missing or other `purpose` is `400 invalid_request` too.
  The same `blobId` with the same values again is `204` in any state but
  deleted; different values (`purpose` included) are `409 blob_conflict`. The
  owner's media quota (default 20 GB) is checked here, before any chunk: if
  the sum of `totalSize` over its live uploads, its committed blobs (both
  purposes) and this one exceeds it, the response is `507 quota_exceeded`
  with `usedBytes` and `quotaBytes`.
- `PUT /blobs/v1/{blobId}/chunks/{n}?deviceId=` with an
  `application/octet-stream` body uploads chunk `n` (zero-based). A wrong size
  or `n >= chunkCount` is `400 invalid_request`, an unknown blob `404
  not_found`. Re-uploading a chunk before commit replaces it; after commit the
  identical bytes are `204` and other bytes `409 blob_committed`.
- `POST /blobs/v1/{blobId}/commit` with `{"deviceId"}` checks that every chunk
  is present and that the SHA-256 of their concatenation is `ciphertextSha256`.
  Response `204` (also when already committed), `409 blob_mismatch` (nothing
  changes; missing chunks can still be uploaded) or `404 not_found`. A commit
  that loses a race with a concurrent chunk upload is `503 contention`, never
  `blob_mismatch`.
- `GET /blobs/v1/{blobId}/chunks/{n}?deviceId=` returns one chunk of a
  committed blob as `application/octet-stream`. Anything else is `404 not_found`.
- `DELETE /blobs/v1/{blobId}?deviceId=` deletes a `media` blob in any state:
  its chunks are removed and it no longer counts toward the quota. Response
  `204`, also when it was already deleted. An unknown `blobId` and an `item`
  blob (it goes only with its item) are `404 not_found`.
- A deleted media blob stays known: starting it again, uploading or reading a
  chunk and committing it are `410 blob_deleted`. Clients treat that as final.

Expiry and references:

- An upload that is not committed within 24 hours of its start expires: it no
  longer counts toward the quota and is `404 not_found` (STO-09).
- A committed `item` blob that no item references 24 hours after its commit is
  deleted the same way (for example the blob of an item that was rejected and
  rebased with a new blob). A client whose push then reports `blob_missing`
  uploads the blob again. Committed `media` blobs never expire.
- Only committed `item` blobs may be referenced by `blobRef`; a `media` blob
  there is `blob_missing`. A referenced blob is deleted together with its item
  (§5.1). Clients verify a blob by decrypting it; the server's hash check is
  only an upload integrity check.

### 7.1 Media attachments (client rules, CONF-12)

A record's attachment metadata (blob id, MIME type, size, creation time and
file key, plus a caption and a `deleted` flag) is part of the encrypted
document; the file itself is a `media` blob. These rules keep every reference
valid: a device either finds the file or knows that the record is gone.

- **Upload first.** A device uploads and commits an attachment's blob before
  it pushes any item that adds the attachment. A blob whose attachment never
  reached the document (an interrupted attach) is not uploaded.
- **Removal is reversible.** Removing an attachment only sets its `deleted`
  flag; its file stays. A removal concurrent with a caption change is shown for
  review ("keep deleted" or "restore") as in CONF-05, and a caption change
  alone follows CONF-03. Restoring therefore never meets a missing file.
- **Files go with the record.** Once a record's purge marker is stored
  (CONF-06), the purging device deletes the blob of every attachment the
  record has there (`DELETE`, repeated safely). A device that learns of the
  purge by pull deletes the blobs it holds, so the device that attached a file
  the purging device never saw still removes it. A blob that only a lost
  device held stays in the quota.
- **Verify before use.** The attachment's `size` fixes the stream length; a
  device decrypts the whole stream (`finish`) before it keeps the file or
  hands out its contents. A `410 blob_deleted` or `404 not_found` for a live
  attachment means its record was purged; the next pull brings the marker.

## 8. Limits and retries

| Limit | Value |
| --- | --- |
| Items per push | 32 |
| Decoded payload per push | 4 MiB |
| Inline item payload | 1,048,576 bytes |
| Pull page | 256 items or 8 MiB |
| Checkpoint page | 256 documents or 8 MiB |
| Envelopes per `PUT` | 64; decoded `ciphertext` at most 4096 bytes |
| Stored envelopes per owner (§6.2) | 2000 and 1,250,000 decoded ciphertext bytes |
| Devices listed, envelopes returned | 1000 |
| Blob chunk | exactly 4 MiB, the last one shorter |
| Blob size | 5,036,236,845 bytes; media quota 20 GB (STO-12) |
| Default owner quota (STO-03) | 2 GB; never above 10 GB |

Retries are always safe: push and snapshot are idempotent by `itemId`, ack is
monotonic, and envelope and blob operations are idempotent by their ids. A
request interrupted at any point (a dropped connection, a timeout, a server
crash) leaves nothing that its retry cannot complete: repeating the same push or
snapshot finishes what the first attempt started (a moved epoch, a purge, the
latest snapshot, the deletions they cause). Clients retry `5xx` (including `503
contention` when concurrent writers collide), `429` and connection failures with
backoff. They never retry `4xx` other than `429` unchanged. A failed TLS
handshake is a configuration error, not a retryable failure.

### Public reference server: stream addressing

`/sync/v2/{streamId}/` and `/blobs/v2/{streamId}/` select a stream within the authenticated owner's namespace; v1 addresses the main stream (`streamId = ownerId`). Device and key operations remain account-wide. `GET /sync/v2/streams?deviceId=…` lists main and durable streams, including committed live media. A deleted media blob still returns `410 blob_deleted`, but its tombstone alone neither lists the stream nor reserves a slot; staging-only uploads reserve slots until expiry. At most 32 slots including main are available. New allocations at the limit return `409 stream_limit`. Item quota and blob quota are shared across the owner's streams. `headSeq` is exclusive; `pushedSeq` is specific to the calling device and stream. `usedBytes` counts live item bytes; `mediaBytes` counts all blob bytes reserved against the blob quota, including staged uploads.

The client syncs main through its v1 alias first. With a locally selected module it probes `/sync/v2/streams`: 404 leaves module changes local and reports unsupported modules. Authentication and malformed responses are not treated as absence of support. Module items retain PTI1 and owner AAD, with a version-specific stream key.

Related experimental contract: [native device takeover (P16)](device-takeover-v1.md).

### Typed document bodies

After authenticated decryption of a change or snapshot, the experimental reader
recognizes the four ASCII bytes `PTT1`, followed by three nonzero, unsigned
16-bit big-endian integers (type, schema version, rules version) and a nonempty
payload. The ten header bytes count towards the existing body size limits.
The registered tuple (1, 1, 1) uses a Loro payload in the `test-record` module
stream derived from the owner's version-one AMK. Tuple (2, 1, 1) is registered
for the finance stream and carries a Loro payload with module-owned posting and
version fields. Finance requires this typed body for each Change and Snapshot.
The tag catalogue (label `tags`) requires tuple (5, 1, 1) on every Change and
Snapshot. Both native and web clients use this header before the Loro payload.
Tuple (4, 1, 1) identifies the journal (label `journal`, stream ID equal to
owner ID). New journal Change and Snapshot bodies use this tuple. Unmarked
legacy journal and test records use the existing decoder. The journal identity's
`kind` defaults to `entry` when absent. Other kinds replicate and back up but
are excluded from journal lists, calendars and search. Purge uses its authenticated outer kind.

An unknown tuple or a tuple outside its registered stream parks the complete
encrypted item in that stream's waiting table (reason 5). Later records for
the same document wait behind it. Other documents can advance within the
existing waiting budget. A received purge can retire the document and remove
its parked rows. Normal retry checks the earliest parked sequence again after
an upgrade. Paged checkpoint snapshots use the same registry and durable
queue. The registered test-record writer prefixes each Change and compaction Snapshot
before encryption, including blob-backed bodies. Local Loro snapshots stay directly
readable. The CLI warns on standard error before adding a test record or syncing a
locally selected test-record stream. Upgrade all readers of that stream before
writing its first typed body. The historical v1 reader at `d9a7b20` stops at an
authenticated typed body delivered on its own stream; older journal bodies remain readable. Reproduce the legacy decoder check with
`bash scripts/check-legacy-typed-body.sh` from a checkout containing that commit.

### Account minimum format

An admitted device reads `GET /sync/v1/account-format?deviceId=<uuid>` before
writing on unlock and at the start of synchronization. The endpoint follows
the usual bearer, device-session binding and revocation rules. It is shared
by all streams of the session owner. A successful response contains
`{"revision":0,"record":null}` for an account without a record. A missing
endpoint, malformed response or authentication error is not this response.

To publish a completed incompatible migration, send
`POST /sync/v1/account-format?deviceId=<uuid>` with
`{"expectedRevision":N,"record":{"keyVersion":K,"ciphertext":"..."}}`.
The server checks the revision atomically, increments it and returns the
updated state with HTTP 200. A stale revision returns 409
`format_conflict`. Revisions are integers in [0, 2^53−1]. There is no
delete operation. The server stores one opaque record per owner.

The plaintext `minFormatVersion` is a little-endian u32. K is the positive
u32 version of the AMK. The context is ASCII `privatale/account-format/v1`,
one NUL byte, the 16 raw owner UUID bytes, and K as four little-endian bytes.
HKDF-SHA-256 of AMK K with no salt and this context as info supplies the
32-byte XChaCha20-Poly1305 key. Use the same context as associated data.
Ciphertext is canonical padded RFC 4648 base64 of the fresh 24-byte nonce,
four encrypted bytes, and the 16-byte tag.

A writer opens the observed record, takes the greater of the remote and
requested minimum, and retries a conflicting CAS from a fresh read. It
rejects an invalid tag, an unknown key after fetching device envelopes,
or a minimum below its durable observation. This prevents a concurrent
compatible writer from replacing a higher floor with a lower one.
