# Linux CLI sync (prototype)

Experimental. Synthetic test servers and data only; no production service,
Google sign-in or hosted account is implied.

## Account model

- The account owner id comes from the authenticated session
  (`GET /sync/v1/account`) and is the `ownerId` of every item AAD, so all
  profiles of one account derive identical AAD.
- `privatale account create` creates the first profile with a fresh AMK and
  prints a one-time recovery code (32 random bytes, 16 groups of four hex
  digits). The account stays inactive until `privatale account confirm`
  re-enters the code (KEY-05); only then is the recovery envelope uploaded and
  the pending secret forgotten.
- `privatale account join` creates another profile from the recovery code: it
  downloads the recovery envelope, opens the AMK and stores it under its own
  local protection (headless password or Secret Service), with a new device id.
  Approval by an existing device (KEY-06 device path) is not implemented yet.
- A failed create/join keeps the not-yet-used device id in `device.pending`, so a
  retry with the same session does not look like a different device.

## Credentials

- The native access token is read from an owner-only file (`--token-file`),
  never from an argument or environment variable.
- The server URL, CA PEM, token and pending recovery secret are kept in
  `account.pte`, sealed (PTE0, XChaCha20-Poly1305) with a key derived from the
  AMK. Only the unlocked agent can read it. HTTPS trusts only that CA; proxy
  variables are ignored and redirects are not followed.

## `privatale sync`

One round inside the unlocked agent: push the durable outbox, pull pages,
durably receive them, apply in sequence (skipping only numbers the pages
attested empty), acknowledge, compact, then push again. The reply is a JSON
summary of counts only.

- **Refused pushes** (`doc_purged`, `stale_epoch`) stay in the outbox until the
  pull brings the purge marker or the new epoch; the store then converts them.
- **Pulled epoch** (CONF-08): the store replaces the document with the new
  epoch's shallow state. A clean unsent edit is rebased and re-sent; anything
  else becomes a new record (conflict copy) with a durable notice. Old-epoch
  queued items are quarantined. If the epoch item was already compacted into a
  later snapshot, a newer-epoch change waits until that snapshot is received.
- **Pulled purge marker** (CONF-06): the record is retired for good; unsent
  edits become a new record with a notice. A later item of it is quarantined.
- **Compaction** (STO-05, SYNC-07): a document with more than 200 applied
  changes or 256 KiB of change ciphertext since its last snapshot or epoch gets
  a snapshot covering the cursor, uploaded through `/sync/v1/snapshot`. Only
  when the local state is exactly the applied log: no unsent or unacknowledged
  own work and every own item pulled back.
- **Large items** (STO-06): an item whose envelope would exceed the 1 MiB
  inline limit is sealed as a class-2 `PTB1` stream with a random blob id
  (bound into every record's AAD) and stored locally as `PTL1 || blobId ||
  stream`. The round uploads and commits the blob before pushing the item with
  a `blobRef`, and downloads a pulled reference before receiving the item. A
  large item's decrypted body is held in memory, so it is capped at 16 MiB; a
  record's encoded state is capped at 8 MiB and its text at 1.5 MiB (below the
  2 MiB IPC frame).
- **AMK versions** (CONF-13): an item sealed with a version this device lacks
  makes the round fetch its device envelope, open it with the device key and
  keep every older version, so earlier items still open. New items use the
  newest version. A version with no envelope for this device stops the round
  with `E_KEY_MISSING` without moving the cursor.
- **`cursor_expired`** (CONF-09, SYNC-08): the client installs the checkpoint
  and pulls from `covers`. Documents the checkpoint omits keep their local
  state (all their retained items follow `covers`). When `covers` is below the
  cursor (inactivity expiry), the local state already is the full-sync result
  and pulling continues from the cursor.

## Record commands

- `privatale forget <id>`: "forget history" (CONF-08). A new epoch whose
  shallow snapshot drops the old history; synced as an `epoch` item.
- `privatale purge <id> --yes`: explicit empty-trash (CONF-06) for a record
  already removed with `privatale rm`. Local data, queued work and quarantined
  copies of it are erased; a `purge` marker with only the record id is sent.
- `privatale notices`: sync notices (conflict copies, purged records) as JSON
  ids, epochs and reason; no record text.

## Devices and keys

- Every profile generates an X25519 device key on its first sync and registers
  it with a key proof under the newest AMK version it holds (contract §6.1).
  The private key is kept in the sealed `account.pte`, together with AMK
  versions 2 and later and the recovery public key.
- `privatale devices`: the account's devices as JSON (id, status, last seen,
  stale after 180 days, whether a key is registered, which one is this
  device). Stale devices are only shown, never removed (SYNC-12).
- `privatale revoke <device-id> --yes`: revokes another device (CONF-14), then
  rotates the AMK (KEY-07): a new version is sealed to every active device
  whose key proof verifies, and to the recovery key. The reply reports the
  version, how many devices got it, how many were skipped (no verifiable key)
  and whether this device's rotation won a concurrent one.
- `privatale rotate-key`: the same rotation without a revoke.
- `privatale account join` after a rotation opens every recovery envelope, so a
  device restored from the recovery code reads all versions.

Limits: rotation protects only data sealed afterwards; a revoked device keeps
what it downloaded. Device keys are trusted on the strength of their AMK proof,
so a server colluding with a revoked device (which knows the older AMK) could
present a forged key for a device this client has never verified; the
QR-fingerprint device approval of KEY-06 is the planned fix. Rotation does not
re-encrypt stored items; the next compaction snapshot uses the new version.

Not yet implemented: device approval (KEY-06 device path), media attachments
over blobs, background or periodic sync, automatic 30-day trash purge,
acknowledging notices from the CLI.

## Checks

`scripts/check-p4.sh` runs the contract against the in-memory reference
server, the core lifecycle tests and the CLI sync engine tests (1000 edits
compacted, CONF-06/08/09, SYNC-08; release mode). `scripts/check-p4-cli-e2e.sh`
runs the end-to-end CLI scenario (create, confirm, join, offline edits, two and
three profiles converging, lock/unlock, purge with an offline edit, forget
history with an offline edit, 91-day inactivity, a 1.2 MiB record through
blobs, devices, revoke with rotation while another device is offline with an
old-key edit, the revoked device refused, a recovery join after rotation, a
second rotation reaching every device, compaction after 230 edits and a cursor
older than it, no secrets or record text in logs or plaintext at rest) against
a real server with a test harness.
