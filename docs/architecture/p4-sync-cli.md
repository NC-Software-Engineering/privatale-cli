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

## Link an existing offline profile

Run `privatale account link --server <https-url> --ca <ca.pem> --token-file <file>`
in the offline profile. For an empty account vault, save the printed recovery
code. For an initialized vault, add `--existing` and enter its recovery code.
Run `privatale account link-confirm` and enter the code to finish. Headless
profiles can read the password with `--password-stdin` and the recovery code
with `--code-stdin`, in that order when both are needed.

The agent builds and verifies a separate encrypted database and file set
before switching the active profile. After the selector is durable, the agent removes the original offline databases, media, vault copy and superseded link generations. Unlock retries interrupted cleanup.
After an interruption, repeat `account link-confirm` with the same code.
Select the journal with `privatale journal-enable` and run `privatale sync`
to send the initial snapshots. An existing remote document with the same ID
causes the create-only request to fail and leaves the local record available.

## Credentials

- The native access token is read from an owner-only file (`--token-file`),
  never from an argument or environment variable.
- The server URL, CA PEM, token and pending recovery secret are kept in
  `account.pte`, sealed (PTE0, XChaCha20-Poly1305) with a key derived from the
  AMK. Only the unlocked agent can read it. HTTPS trusts only that CA; proxy
  variables are ignored and redirects are not followed.

## `privatale sync`

One round inside the unlocked agent: upload attachment files still due, push
the durable outbox in queue order in batches below the 4 MiB request limit,
with nothing queued compare this device's progress with the server's (CONF-10,
before the round's own purge markers or snapshots could hide a lag),
pull pages, durably receive them, apply in sequence (skipping only numbers the
pages attested empty), acknowledge, purge records due after 30 days in the
trash (at most hourly; only after a complete pull, so a restore made elsewhere
arrives first; records with unresolved work are skipped), retry compaction
snapshots whose answer was lost, compact, make the epochs of waiting forget
requests, push again, and with
nothing left that might be stored compare this device's progress with the
server's (CONF-10, unless already done) and delete the files of purged records. The reply is a JSON
summary of counts only (`held`: items still queued; `mediaHeld`: files not
uploaded; `forgets`: epochs made; `forgetsWaiting`: forget requests not yet
stored).

- **Queue order**: items leave in the order they were queued, so a record's
  items reach the server in causal order.
- **Refused pushes**: the server stops a request at the first refusal; the
  round sends the rest again without the refused record, so one record never
  holds back the others (contract §5.1). A refused change (`doc_purged`,
  `stale_epoch`) stays queued until the pull brings the purge marker or the new
  epoch, which converts it. A refused epoch of a forget request is made again
  after the pull; a purge marker refused by an already purged record is done
  (§5.7). Every refusal is counted in `rejected`; what is still queued at the
  end is `held`. An answer whose `not_processed` follows no refusal is
  `E_SYNC_PROTOCOL`, never a reason to send again.
- **Pulled epoch** (CONF-08): the store replaces the document with the new
  epoch's shallow state. A clean unsent edit is rebased and re-sent; anything
  else becomes a new record (conflict copy) with a durable notice. Old-epoch
  queued items are quarantined by routing only: their text is not kept
  (CONF-08). If the epoch item was already compacted into a later snapshot, a
  newer-epoch change waits until that snapshot is received.
- **Pulled purge marker** (CONF-06): the record is retired for good; unsent
  edits become a new record with a notice. A later item of it is quarantined
  by routing only.
- **Unverified items** (KEY-03): an item that does not decrypt or verify, or
  one whose AMK version comes only from a forged envelope, is kept whole in a
  separate unverified quarantine with a notice, and the round moves on. A later
  item of the same record that depends on it is put there too; a later
  snapshot of the record restores it. Nothing in that quarantine is applied or
  deleted by sync (a purge of the record erases it).
- **Waiting items**: a change that depends on one not received yet (or whose
  content is refused) is kept apart, encrypted, and the cursor passes it: the
  other records, and the independent changes of the same record, keep
  syncing. It is applied as soon as what it needs arrives. A snapshot that
  covers it only if it then applies, or a newer epoch of the record
  replaces it, and a purge removes it. A pulled epoch or purge that needs the
  user's review waits the same way: only its record stops, its later items
  queue behind it in order, and each round tries it again. A newer epoch, or
  a later snapshot of it, takes the place of the one that waited. An item
  refused because of this device's own state (its stored record, its
  recovery base) is not kept: the round fails and the item is tried again. While a record has one, this device neither compacts, forgets nor
  purges it. A profile that has ever kept such an item is no longer opened by
  builds from before this behaviour. At most 1024 items and 64 MiB wait; past
  that, such an item stays in the inbox and applying stops until there is
  room.
- **Outgoing transition holds**: while a record waits for review of an epoch
  or purge, or for the start of a newer epoch, its never-sent edits stay in
  the outbox, but a never-sent purge marker is not held. An item already
  sent gets another attempt if no definitive refusal was recorded while
  the transition was waiting. A stale-epoch or purged-record refusal then
  survives restarts: an edit still in the queue stops retrying without
  blocking the device-progress check. A refusal before the transition is
  pulled and one after it are both possible. The attempt count does not
  distinguish earlier refusals from lost replies, so on a repeated attempt
  a definitive hold allows the next progress check to adopt the server's
  value once. Waiting for dependencies alone does not hold outgoing edits.
- **Compaction** (STO-05, SYNC-07): a document with more than 200 applied
  changes or 256 KiB of change ciphertext since its last snapshot or epoch gets
  a snapshot covering the cursor, uploaded through `/sync/v1/snapshot`. Only
  when the local state is exactly the applied log: no unsent or unacknowledged
  own work, every own item pulled back, no waiting forget request and no item
  put aside for a missing key version or kept waiting.
- **Large items** (STO-06): an item whose envelope would exceed the 1 MiB
  inline limit is sealed as a class-2 `PTB1` stream with a random blob id
  (bound into every record's AAD) and stored locally as `PTL1 || blobId ||
  stream`. The round uploads and commits the blob before pushing the item with
  a `blobRef`, and downloads a pulled reference before receiving the item. A
  large item's decrypted body is held in memory, so it is capped at 16 MiB; a
  record's encoded state is capped at 8 MiB and its text at 1.5 MiB (one 10 MiB
  IPC frame holds it even fully escaped). A pulled page whose items exceed the
  64 MiB inbox is applied in parts. Every downloaded chunk must have its exact
  size.
- **AMK versions** (CONF-13, KEY-01): an item sealed with a version this device
  lacks makes the round fetch its device envelopes and open them one version at
  a time; each must open with the previous version's AMK (`PTK2`, contract
  §6.1), so a server cannot plant a version. Every older version is kept, so
  earlier items still open. New items use the newest version. An item whose
  version no envelope delivers (not genuine, or this device was left out of a
  rotation and must join again with the recovery code), or whose envelope is
  forged, is put aside (KEY-03) and the round goes on. Such an item is not
  seen: while a record holds one, this device neither forgets, compacts nor
  purges it (`privatale purge` answers `E_PURGE_UNSEEN`, the 30-day purge
  skips it), so it never deletes for everyone what another device can read,
  such as a restore of a record that looks trashed here (contract §5.7). A
  purge also waits for received items of the record not yet applied. `account join` registers the device key at once, so a rotation made
  before the first sync still includes the new device.
- **`cursor_expired`** (CONF-09, SYNC-08): the client fetches the checkpoint
  page by page (256 documents or 8 MiB each; all must report the same
  `covers`, else it starts over) and installs each document in its own
  transaction as it arrives, downloading a blob-backed snapshot only for its
  document, so memory holds one page and one document however large the
  account is; the cursor moves to `covers` only after the last page. A record
  that needs an epoch or purge decision is kept for review without stopping
  the checkpoint or the subsequent pull. Replayed checkpoint snapshots do not
  apply twice. If the attempt is interrupted or its coverage changes, the next
  attempt discards only provisional reviews and their replay receipts, not
  installed records or work from an earlier completed round. A snapshot
  that does not decrypt, or whose version no envelope delivers, is left out;
  the pull brings it again and puts it aside (KEY-03). Documents the
  checkpoint omits keep their local state (all their retained items follow
  `covers`). When `covers` is below the cursor (inactivity expiry), the local
  state already is the full-sync result and pulling continues from the cursor.
- **`cursor_ahead`**: the server knows less than this device (a server
  restored from a backup); the round stops with `E_SYNC_AHEAD`.
- **Restored database** (CONF-10): the server reports the highest seq it
  assigned to this device's items (`pushedSeq`). When everything still queued
  is known not to be stored (just refused, or never sent: a record held for
  its files) and no compaction snapshot waits for its answer, a higher value
  than the local own-item high-water means this database is an older copy
  (checked once per round: after the first push when nothing at all is queued
  and no forget request waits, otherwise at the end): the store refuses to write (`E_RESTORE_REQUIRED`) until `privatale
  profile restore` gives it a new peer. A synced profile keeps its device id
  there (its session is bound to it); the restored store adopts the server's
  progress once and syncs on. An item sent without a seen answer can leave
  the queue unacknowledged (its record is purged or its history forgotten
  here, another device's epoch or purge supersedes it, or it is refused on a
  second send): the server may hold it with a seq this device never learns,
  so the store notes it and the next check adopts the server's progress once
  instead of reporting an older copy.
- **Errors**: a failed TLS handshake is `E_SYNC_TLS` (configuration), not the
  retryable `E_SYNC_UNAVAILABLE`.

## Attachments (CONF-12)

- `privatale attachment add <record> <file> [--mime type]` seals the file (up to
  5 GB) as a class-1 `PTM1` stream with a fresh random blob id and file key and
  stores that ciphertext under the profile (`media/<record>/<blob>`, LOC-01);
  the record gets the attachment metadata (blob id, MIME type, size, creation
  time, file key; empty caption). The CLI opens the file and passes the
  descriptor to the agent over the socket (`SCM_RIGHTS`), so the agent never
  resolves a user path. Files are processed one 64 KiB record or one 4 MiB
  chunk at a time.
- A sync round uploads and commits every pending file (`purpose: media`)
  before it pushes anything, so no device sees an attachment whose file is
  missing (contract §7.1). A file whose attach was interrupted before the
  record referenced it is dropped, never uploaded. A file over the media quota
  (or unreadable here) holds back only its record's items (`mediaHeld`, `held`);
  the rest of the round, pull included, goes on. Two kinds of the record's
  items still go: one already sent once without a seen answer (its files were
  there then; its outcome must be learnt, CONF-10) and a purge marker, which
  needs no file. Removing the attachment does
  not free the record (a restore must find the file); purging it does.
- `privatale attachment list <record>` shows id, MIME type, size, caption,
  `deleted`, `review` and whether the file is stored here (captions follow
  the same plaintext policy as `show`).
- `privatale attachment get <record> <id> --out <file>` downloads the file if
  it is not stored here, decrypts the whole stream and only then keeps it.
  The agent writes the plaintext into an unlinked `O_TMPFILE` the CLI opened
  next to `--out` (its filesystem must support `O_TMPFILE`, as ext4, xfs,
  btrfs and tmpfs do); the CLI links it only after success, so a failed or
  interrupted export leaves no file. An existing `--out` is never replaced;
  a removed attachment is `E_DELETED`; a file the server no longer has is
  `E_MEDIA_MISSING` (its record was purged elsewhere).
- `caption` (text from stdin), `remove` and `restore` change the record like
  any edit. Removal only sets `deleted`: the file stays, locally and on the
  server. A removal concurrent with a caption change is shown as
  `"review": true` on every device; `privatale attachment review <record>
  <id> --keep-deleted|--restore` resolves it (CONF-05 rules). A caption change
  alone follows CONF-03.
- The files go only with their record. Before a local purge the agent notes
  every attachment's blob; once the purge marker is stored (it is no longer
  queued), the round deletes those blobs on the server (`DELETE /blobs/v1`) and
  the local directory. A device that learns of the purge by pull deletes the
  blobs it holds, then its directory (`mediaReleased` in the summary).

## Record commands

- `privatale forget <id>`: "forget history" (CONF-08). A new epoch whose
  shallow snapshot drops the old history; synced as an `epoch` item. With an
  account the command only records the request (`forget-pending`): the next
  sync makes the epoch after its pull, with `baseSeq` = its cursor, and the
  server refuses it (`stale_base`) if another device stored an item of the
  record meanwhile, so no edit is lost unseen; the round then pulls and makes
  it again. Until the epoch is stored the record keeps its history and its
  changes stay on this device (queued ones are fenced at the request, later
  ones are not queued), so the history of unsent work never reaches the
  server; then the record is replaced, and edits made after the epoch was
  built (an interrupted round: a lost answer, a record held for its files) are
  carried onto it as ordinary edits, metadata and attachments included, a
  deletion repeated after a restore with its own time (its 30 days start
  over), a review decided meanwhile replayed as that decision, and text edits applied
  so the record never passes its budget on the way; also when the epoch comes
  back by pull first. Only a change that cannot be replayed asks for review,
  and a pulled epoch then stays unapplied. If another device's
  epoch comes first, it is installed and the request is done. A record with an
  item put aside for a missing key version keeps its request waiting. Epochs
  are made one record per transaction, so a full queue only postpones the rest.
  Without an account the epoch is made at once. Contract §5.7.
- `privatale purge <id> --yes`: explicit empty-trash (CONF-06) for a record
  already removed with `privatale rm`. Local data, queued work and quarantined
  copies of it are erased; a `purge` marker with only the record id is sent.
  A sync round does the same for records 30 days in the trash. A record with
  an item this device has not seen (put aside for a missing key version, or
  received and not yet applied) is refused with `E_PURGE_UNSEEN`. `privatale forget`
  answers `E_FORGET_UNSEEN` for a record with a received item that is stored
  but not applied yet.
- `privatale notices`: sync notices (conflict copies, purged records) as JSON
  ids, epochs and reason; no record text.

### Resolve a pulled transition

- `E_WAITING_LIMIT` means a received change could not be applied or parked. The round stops before maintenance; the queued item is retained. Check `privatale sync-reviews` for decisions that can free room. `sync-waiting` reports record and reason counts only: dependency (1), review (2), behind a transition (3), missing epoch start (4), unapplied (6), abandoned (7). `abandon-waiting ID --yes` drops waiting changes only and leaves a coverage marker. For a trashed record with only unapplied or abandoned waits, `purge ID --yes --discard-unapplied` is an irreversible, separately confirmed exception; it never bypasses an unseen inbox delivery.
- `privatale sync-reviews` lists records waiting for an epoch or purge decision,
  from incremental pull or a completed full-sync checkpoint.
  Its JSON rows contain `source`, `sequence`, `revision`, and `purge` (the
  alternative is a newer epoch). This is separate from the notice history and
  from attachment-removal review.
- `privatale resolve-sync-review <id> --sequence <seq> --revision <revision>
  --choice accept-remote --yes` discards this record's unsent work and installs
  the selected remote epoch or retires the original on purge. Use the exact
  sequence and revision from `sync-reviews`. For a checkpoint purge with no
  delivered marker, the sequence is an opaque selection value, not a server
  sequence. Values above the JSON safe-integer range are decimal strings. Copy it exactly; the marker may replace it. If either value
  changed, the command returns `E_STALE_REVISION` without making the decision.
- `--choice keep-copy --yes` does the same to the original and creates a new
  record with **all visible local text** and no old edit history. The copy
  syncs normally: it can put text back on the server that another device just
  forgot. It keeps the local date, tags, privacy flags and trash state. Its
  30-day trash timer starts at the decision. Local attachments are decrypted
  and resealed in memory with fresh IDs and keys, with no plaintext file and
  no download of missing blobs. The copies count against storage and sync
  quota. Locally available removed attachments are also copied, still marked
  removed and restorable; the copy does not inherit their edit or conflict
  history. An absent file (active or removed) is omitted and reported.
  A present file that fails stream validation instead fails strict `keep-copy`
  with no decision, copy record or change to the original.
- `--choice keep-copy-without-unreadable --yes` explicitly allows a partial
  copy: it also omits files that fail source stream format, length or
  authentication checks. Read errors (such as permission or device errors),
  invalid file paths, and failures to seal, write or commit still abort;
  this choice does not turn environmental errors into omitted files.

The result is JSON: `copy` (new record ID or `null`), `missingAttachments`
(count of absent files only), `omittedAttachments` (an array of objects with
`id` and `reason`, ordered by original attachment ID), and `followersDeferred`.
The `id` is the original attachment's lowercase hex ID, not its blob ID or a
new copy ID; `reason` is `missing` or `corrupt`. The decision, copy, copy's outbox
work and notice commit together. Any omission produces an `AttachmentsNotCopied`
notice. The individual IDs and reasons are in the command result, not the notice.

If the command times out or the reply is lost, don't assume it rolled back or
blindly retry it. Run `sync-reviews` again after the agent is reachable. If the
review is gone, check `notices` for the decision and copy. Otherwise inspect the
current review and use its current sequence and revision before confirming again.

`followersDeferred: true` means that decision stands
but the immediate, separate follower transaction failed; do not repeat the
choice. A later sync retries durable followers in order, including after an
interruption between transactions. Temporary failures such as a full notice
queue can clear; persistent store errors can still be reported by sync.
Independently, a follower with invalid content can remain marked `Unapplied`
with a notice even when `followersDeferred` is false: false does not promise
that every follower applied. On purge the retired original's followers are
removed, and its files are released on sync. The upload sweep discards any
unreferenced ciphertext left by pre-commit sealing.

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
  whose key proof verifies, and to the recovery key, each envelope chained to
  the previous version. The reply reports the version, how many devices got
  it, how many were skipped (no verifiable key) and whether this device's
  rotation won a concurrent one (whose envelope it adopts only if it opens).
- `privatale rotate-key`: the same rotation without a revoke.
- `privatale account join` after a rotation opens every recovery envelope in
  version order, each from the previous one, so a device restored from the
  recovery code reads all versions.

Limits: rotation protects only data sealed afterwards; a revoked device keeps
what it downloaded. Neither the server nor anyone with a session can impose an
AMK (envelopes are chained to the previous version), but one can block a
version by planting its envelope ids (denial of service). A server colluding
with a device that holds the previous AMK, such as the one just revoked, can
still race a rotation or present a forged device key; closing that needs
device approval with signed device keys (KEY-06), not in v1. A device that
missed a version (no envelope for it) cannot verify later ones and joins again
with the recovery code. Rotation does not re-encrypt stored items; the next
compaction snapshot uses the new version. An account with more than 63 active
keyed devices cannot rotate (64 envelopes per request). The server keeps at most
2000 envelopes per owner and retires device envelopes of devices that are not
active and those up to the version a device declared it holds (sync-v1 §6.2).
The CLI declares its versions (`POST /keys/v1/held`) only after saving them:
after a sync round, a rotation (also a failed one) and a join. Recovery
envelopes stay, so an account can rotate about 2000 times; at the limit a
rotation stops with `E_SYNC_ENVELOPE_LIMIT`. Fetching follows full pages of
1000 envelopes.

Not yet implemented: device approval (KEY-06 device path), background or
periodic sync, acknowledging notices from the CLI, thumbnails or a media cache
limit (D13/LOC-09 are web rules). A removed attachment keeps its file, and
its media quota, until the record is purged.

## Checks

`bash scripts/check-p4.sh` runs the contract (41 scenarios) against the
in-memory reference server (once more with every access token refused after
64 requests: a real server expires tokens after minutes and a slow store must
not turn a long scenario into a `401`, so a long scenario renews its session;
the test counts requests per token, not time since a token was minted, so a
scenario also uses a token soon after it starts the session),
the core lifecycle and AMK tests and the CLI sync
engine tests (1000 edits compacted, a pull page larger than the inbox, a
planted AMK version, an unverified item, a push whose answer was lost, a
restored database, 30-day purge, CONF-06/08/09, SYNC-08, and CONF-12: a file
committed before its change, review of removal against a caption change,
purge deleting files on every device, an interrupted attach, a corrupted
download, the media quota holding back only its record; and the second P4
review's cases: a forget by a device that had not seen an edit or a file, an
edit stored between its pull and its push, edits after a forget request, two
devices forgetting or purging one record, a purge from an older epoch, an
item with an unknown key version, a checkpoint snapshot that does not open, a
lost snapshot answer, a stored epoch whose answer was lost with an edit in
between, a planted recovery envelope at join, the queue order; and the third
review's cases: a device left out of a rotation neither forgets nor compacts
over what it put aside, a metadata edit or a held file after a lost epoch
answer, a push answer that settles nothing, a restored database while a record
is held, more forget requests than the queue holds; and the fourth review's:
a left-out device never purges a restored record, a device back after 30 days
takes the restore first, a review decided and a near-budget replacement made
after a lost epoch answer are carried; and the fifth review's: the 30-day
purge waits for a complete pull, a repeated deletion keeps its 30 days across
the own epoch, the purge of a held record with an unanswered push, a restored
copy is caught before the round's purge marker; and the sixth review's: a
purge refused after an unanswered push is no restored copy; release mode); a test filter that
matches nothing fails. `scripts/check-p4-cli-e2e.sh` runs the
end-to-end CLI scenario (create, confirm, join, offline edits, two and
three profiles converging, lock/unlock, purge with an offline edit, forget
history with an offline edit, 91-day inactivity, a 1.2 MiB record through
blobs, a 9 MiB attachment with a concurrent removal and caption change and
its deletion with the record, the memlock refusal, devices, revoke with
rotation while another device is offline with an
old-key edit, the revoked device refused, a recovery join after rotation, a
second rotation reaching every device, a certificate from another CA refused
as `E_SYNC_TLS`, a database rolled back in place caught by `pushedSeq` and
recovered with `profile restore`, compaction after 230 edits and a cursor older
than it; no secrets or record text, also base64 or hex encoded, in logs, error
output or at rest) against a real server with a test harness. Compressed
plaintext cannot be found by such a search; the stores are encrypted, so no
form of the text belongs there.

`privatale test-record-add YYYY-MM-DD` creates a synthetic test record in the optional `modules/test-record` SQLCipher database and its separate mailbox. `sync` attempts the journal first and then this locally present fixture if enabled. For an existing fixture, `privatale test-record-disable` pauses its network round and `privatale test-record-enable` resumes it on the next sync. The selection persists in the module’s encrypted database on this profile. Its mailbox retains queued edits and the journal continues to sync. Existing module databases default to enabled. No remote name creates a directory. A v1-only server leaves module work queued. This is a compatibility fixture, not general module management.

After syncing and pausing the fixture, run `privatale test-record-check-release` in the unlocked profile. This explicit network check returns `ready` only for the instant of its final exclusive transaction. It checks the remote log tail, own-device progress and both blob start and commit for each attachment. It reads ciphertext locally to calculate the manifest hash. A referenced attachment without a local ciphertext copy returns `E_RELEASE_FILE`. Pending local work returns `E_RELEASE_PENDING` or `E_RELEASE_MEDIA_PENDING`. The check leaves the module paused and retains its files and database. A subsequent release operation needs a fresh check and a durable write fence.

`privatale test-record-begin-release` repeats the server confirmations for a paused fixture. Its final exclusive transaction checks the queues, progress and media inventory, writes a mailbox row authenticated with HMAC-SHA-256, and changes both database layout versions together. The release layouts reserve 0x525301 and 0x525302 for original layouts 1 and 2. They also stop previously opened store and mailbox writers at their next writing transaction. An ordinary module open reports `E_RELEASE_IN_PROGRESS`. Journal sync skips the fenced module.

On unlock the agent checks the database pair, module binding, current readiness, file inventory and marker MAC. A valid marker keeps the module fenced through receipt creation and cleanup. A mismatched MAC or newly pending work cancels the marker and restores the prior layout in one transaction. An unreadable or mismatched database pair requires recovery. Unlock resumes a marked release or pending cleanup locally.

`privatale test-record-release` completes release of a synced, paused fixture in one command. The encrypted journal database commits a receipt containing the stream, cursor, own-device pushed sequence and timestamp. Only after that commit does the agent detach the verified directory, remove media, remove the state database and finally remove the mailbox. It syncs the directory changes and keeps the receipt after completion. While cleanup is pending, the receipt also retains the list of confirmed media IDs. This lets recovery recognize a partial deletion and stop if it encounters an unconfirmed file. Retrying a completed release preserves the original receipt. The released fixture stays off in this profile. Local edits report `E_MODULE_RELEASED` until an explicit `test-record-enable` succeeds.

For a paused fixture, enabling resumes the existing replica locally. For a released fixture, the agent first reads this device’s server progress for this stream. A higher `pushedSeq` returns `E_RELEASE_DEVICE_AHEAD` before creating a database or issuing another request. An exact match allows the agent to create a fresh replica, pull the stream (including its checkpoint when needed), and download and authenticate the referenced media. A failed download leaves the receipt in force. The agent checks progress again before publishing the replacement. If interrupted after publication, a repeated enable verifies the receipt and replacement before allowing edits.

While a module is paused, consecutive never-attempted edits to the same record and epoch share one outgoing Change and one pending recovery snapshot. On the next edit the agent can also fold eligible changes already queued before the pause. The replacement carries the operations from the earliest folded edit, within the existing packet and queue limits. The document, its new outgoing item and its pending snapshot commit together. Once a push has been attempted, its item ID and ciphertext are preserved for retry. Later edits queue behind it, so a lost response can be resolved by the server’s duplicate check.

Run `privatale modules-release` to list paused local module stores in the current unlocked profile. A pending edit is reported as `unsent_changes` before any network request. Pass module names to release a selection or `--all` to process all candidates. Each eligible module runs its own sync and release checks and reports its own result. A skipped module retains its local data. A later explicit retry can finish interrupted cleanup.

## CLI output and calendar pages

Use `--json` for scripts. A successful command writes one JSON value to stdout,
with these exceptions: `doctor --preview` writes the report and then its digest
on a second line; `doctor --export` and `agent run` write nothing; `mcp serve`
writes one JSON-RPC reply per line; `sync --scheduled` writes plain `waiting`
when the agent is not running. `status --json` returns `status` (`locked` or
`unlocked`) and `migrationBackup`; an unlocked profile adds `recoveryMissing`,
`lastBackupAt` and `lastBackupId`. `add` and `new`
return an object with `id` and `saved: "local"`. Other commands either return
their reply under `result` or print the same JSON as without `--json`; the
recorded transcripts show which. A recovery code is sensitive.
[Core operations v1](core-operations-v1.md) lists the operations behind these
commands, and its last section names the recorded transcripts of their output.
`show ID --json` returns metadata. Request Markdown explicitly with
`show ID --json --fields text`; plain `show ID` to a pipe retains its bytes.

`list --json --since 2026-01-01 --until 2026-01-31 --tag sample --limit 50
--fields date,id` returns `items` and `nextCursor`. Dates are inclusive.
The ordering key is the entry date followed by its ID. Pass the returned cursor
to the same query with `--cursor`. A null cursor ends the list. A page has
100 rows by default and at most 1,000. Add a tag with `add --tag sample`.
Allowed list fields are `id,date,revision,deleted,needsReview,copyOf,copyOfRevision`;
`--tree` adds `parent,parentState,storedParent,depth`. Use the
same filter for all pages. Edits during a traversal can change its result.
For compatibility an unformatted, unfiltered list sent to a pipe returns the
complete metadata array. The agent scans the encrypted local documents.

Exit statuses are 0 for success, 1 for other failures, 2 for usage, 3 for a
locked profile, 4 for network unavailability, 5 for a conflict and 6 for a
sync quota refusal. Diagnostics go to stderr. Run `bash scripts/check-b32-host.sh
--calendar` for the two-agent fixture with 10,001 same-day journal entries.

### Recovery, references and diagnostics

Journal JSON can include `backlinks`. Use `show ID --json --fields backlinks`
to request a lookup explicitly. Default metadata can omit the field when the
index is unavailable. Link targets in an exported record carry their local
state. The manifest's `omittedEncryptedOnly` counts excluded records after
filtering and `omittedSensitive` counts redacted field versions. Module list
and show commands accept `--show-sensitive`. Export uses `--include-sensitive`.

The deep doctor report groups results by module. Its local blob counts
distinguish synchronized references awaiting download (`blobsNotCached`)
from missing content, and `queued` counts the items waiting to be sent. The
[local CLI guide](p3-linux-cli.md#deep-doctor-report) lists every field of the
report. A retained migration copy is reported under
`migrationBackup`. A client below the account's minimum format gets
`E_FORMAT_OUTDATED` on gated operations.

In a profile linked to an account, `status --json` reports `recoveryMissing`,
`lastBackupAt` and `lastBackupId` as in an offline profile, and `trash list
--json` adds `purgeEligibleAt` to an entry whose deletion waits for the purge
time: the Unix time in seconds from which a complete sync round may purge it.
Restoring the entry on any device before that sync removes the field. Module
views count hidden sensitive values in `hiddenSensitive`. See the
[field list](p3-linux-cli.md#json-fields-of-status-trash-and-module-views).

After device self-revocation a remaining device checks the receipt and rotates
before pushing. Inspect the devices view for rotation state and the sync
result's `unverifiedRevocations` for receipts lacking verifiable proof.
See the [device and key protocol](../protocol/sync-v1.md).

## Browser interoperability

Run `node scripts/check-browser.mjs --journal` for the
[Worker and CLI fixture](../../platforms/web/README.md). It serves a
temporary origin on IPv4 loopback and relays authenticated requests to the
same in-memory reference server as the isolated CLI. Session tokens are
synthetic. The test compares both clients after concurrent edits, resolves
reviews in both directions and checks recovery after loss of local OPFS data.
The test removes only the journal directory on its throwaway origin under
the journal Web Lock. A new tab verifies empty storage before opening the
Worker. A fresh session must restore IDs, dates, text and the tag lookup.
The test does not model browser quota policy or deletion of cookies.
The Node test uses two independent Wasm instances for the same mutations.
Only the Chrome run exercises the real tab lock, OPFS and browser CSP.
