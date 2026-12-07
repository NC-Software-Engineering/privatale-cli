# Experimental P2 document and local state APIs

The Linux CLI consumes these optional Rust APIs. The on-disk contract and the
alpha policy for numbered migrations from previous fixtures are specified in
[Storage v1](../protocol/storage-v1.md). The shared modules add no FFI surface
or live service requirement.

## Document and Markdown (`documents` feature)

`documents::Entry` owns a Loro document. `DocumentId` and device IDs are 128-bit
values, distinct from the 64-bit Loro peer identity. `random_id` requires a caller
CSPRNG and fails on entropy errors; explicit IDs support synthetic fixtures.
An installation/database identity layer must supply a valid unique `Replica`.
Do not derive peer IDs by truncating device IDs or reuse one peer concurrently.

The implemented subset has a Markdown text container, immutable ID and
creation metadata (canonical decimal `createdAt` and full original `createdBy`
device ID), an epoch changed only through explicit replacement, an editable
calendar date and tag-to-boolean registers. A tag
removal retains `false`; it does not erase history. Registers choose the largest
application Lamport counter, then the **full device ID**, independently of the
Loro numeric peer tie-break. Text edits also advance this application clock;
receiving a document observes all retained clock/rank history before the next
edit. Calendar time is not a conflict-resolution clock.

`splice` positions/counts are Unicode scalar values, not UTF-8 bytes or UTF-16
units. It never repairs Markdown markers. Snapshot/import and delta export retain
unknown root containers and extra identity fields. Known incompatible schema,
wrong document/epoch, malformed data, invalid dates/flags, exhausted clocks and
resource budget failures are typed errors. Missing-dependency imports are rejected
without changing the active entry: the caller retains the packet for inbox retry,
and **must not acknowledge it as applied**. Editing and importing stage a separate
Loro instance, validate it, then publish it in memory. This intentionally copies
state and scans retained register history; it is not a large-journal performance
or bounded-decoder-memory claim.

The embedding application supplies explicit encoded/text budgets; these are not
new product size limits. Encoded limits alone do not bound Loro decoding CPU/RSS.
`Packet` metadata is not proof of authentication: decrypt/authenticate sync-item v1
and perform caller authorization checks before passing remote data to this layer.
No full plaintext-memory-wipe guarantee is made for Loro or snapshot temporaries.

`markdown::Markdown` retains the original source bytes and creates an inert event
AST for CommonMark plus GFM tables, task lists and strikethrough. Raw HTML becomes
**literal text**. There is no HTML serializer; consumers must use native elements
or text nodes, not concatenate events into HTML. Only `https`/`mailto` links can
be confirmation candidates; opening one still requires the user's explicit
confirmation. Other/control-bearing destinations are blocked. Image nodes contain
alt children but **no fetch destination**. The module cannot load tracking images.
Standalone `Markdown::nodes()` materializes the full AST and has no independent
input cap: callers must bound standalone input themselves; an Entry budget does
not automatically apply to this separate wrapper. AST parsing never rewrites the persistence source (including CRLF, trailing spaces,
NULs, front-matter-looking text or unmatched formatting markers).

## In-memory history forgetting and old-epoch recovery

`Entry::forget_history()` stages an incremented epoch, writes a causal clock
barrier after the header, exports a **tip shallow snapshot**, imports it into a
fresh Loro instance, verifies unchanged visible state, then replaces the entry.
Importing/merging shallow bytes into the old instance does **not** remove its old
operations. Ordinary `apply` still rejects old-epoch packets without mutation.
Creation identity, current text, date/tags (including retained false) and unknown
supported fields survive replacement. This trims Loro operation history; it does
not prune application-level retained register versions or unknown current data.

Before going offline, retain `recovery_base()` as the last acknowledged causal
checkpoint. `recover_epoch()` requires a caller-authenticated/authorized newer
shallow snapshot (intermediate epochs may be skipped), with the same document
and immutable creation identity. No old Loro operations enter the replacement.
Actual Loro text deltas recover only local insertions/deletion intent in Unicode
scalar coordinates. This deliberately does **not** use a longest-prefix/suffix
approximation, which could copy unchanged forgotten text between two edits.
Loro 1.17.1 does not implement `fork_at` for shallow documents: retained checkpoints
are reconstructed by checkout on a throwaway snapshot instead. A trimmed checkpoint
cannot be reconstructed and is not guessed.

Recovery is an explicit `#[must_use]` outcome, not an automatic discard:

- `Rebased`: the authoritative visible base is unchanged and the verified text
  delta is applied as new operations; existing remote edits are not overwritten.
- `Installed`: there are no local edits, or the exact local visible result is
  already present in the authoritative snapshot.
- `ConflictCopy`: a **fresh-docId** entry contains only concatenated actual local
  insertions, NOT the whole old visible document. Its mandatory typed notice
  preserves operation boundaries and deletion positions/counts, without deleted
  characters or old base text. A delete-only copy can therefore have an empty
  body; its notice carries the edit intent. Present/persist **both** together.
- `NeedsReview`: missing/trimmed/unusable base, unsupported text changes or locally
  changed metadata cannot be separated safely. The reset is **not complete**;
  the original entry (including offline edits/history) is unchanged and retained
  for explicit resolution. This is not a successful purge of that replica.

This is a conservative strict-purge policy: a full old visible conflict copy could
resurrect a passage deleted while that device was offline. Only proven local text
differences are copied. Unseparable data waits for review; it is not silently lost.
Copy IDs/timestamps come from the caller; use CSPRNG IDs and ensure store uniqueness.
Notifications are typed core results, not an implemented UI delivery mechanism.

**These Entry methods are in-memory only.** Existing legacy Store commits still
reject a changed epoch. The separate `SyncStore` lifecycle below supplies the
atomic durable replacement/copy/notice/quarantine boundary. Callers must not
acknowledge/discard old pending work just because an in-memory recovery returned.
Old externally retained packets, DB/outbox rows, backups and heap pages are not
securely erased. There is still no production server deletion/reset protocol.
Recovery copies retain the restrictive union of old/authoritative `hiddenFromAI`
and `encryptedOnly` flags: isolating text must not silently make it exportable.

## Core tombstones, review and purge response recovery

`mark_deleted(unix_seconds)` creates a tombstone, not physical deletion. Edits and
metadata remain available. Repeating the same tombstone does not restart its
30-day retention. Causal activity witnesses contain only IDs, counters and causal
contexts, never user text or file keys. Each supported mutation emits its witness
as the last operation of the staged logical edit. Observing that anchor therefore
means observing the complete edit/deletion, not just an early clock write.
While the operation graph is retained, witness contexts are checked against real
change dependencies, not merely bounded by the final version vector; regular
anchors must point to the activity container. Below the shallow root the graph
has been forgotten, so preserved witnesses are part of the caller-authorized
trusted snapshot, not an independently verifiable attestation of old history.

`review()` detects genuinely concurrent delete/edit events: edits already observed
by deletion, or edits causally after deletion, are not concurrent conflicts.
Attachment changes and privacy/tag/date changes are document edits too. A typed
`ReviewNotice` includes an opaque version-bound token. `resolve_review` explicitly
keeps the tombstone or restores the entry, preserves all merged data, and confirms
only displayed conflicts. A changed version rejects a stale token. An unseen
concurrent edit arriving later reopens review. Causally superseded deletions do not
create permanent false positives; only maximal deletions matter.

An older/raw Loro writer may preserve unknown witness fields without emitting new
ones. For document-level review, unmarked business-data tails are derived from
actual `ChangeMeta` dependencies and changed containers, including tails following
an existing witness in an auto-merged change. They are not ordered by receipt or
wall time. Before shallow GC, derived witnesses are materialized as metadata
without text payload; pending reviews/acknowledgments survive history removal.
This is an experimental local model, not a negotiated stable cross-version wire
protocol; cooperating clients use the shared mutation APIs for targeted attachment
intent. Upstream decoder CPU/RSS remains unbounded by encoded-byte budgets.

`purge_eligibility(now, force)` produces only a `PurgeIntent { doc_id }` after 30
days, or an explicit empty-trash action. Time is supplied by the caller, in Unix
seconds, solely for retention. Unresolved entry **or attachment** review blocks
both paths, including explicit force. Concurrent
maximal deletion times use the latest deadline conservatively; arithmetic overflow
never produces a timer purge. Untracked legacy tombstones cannot timer-purge.
This call does not delete data, send a request or implement server markers/HTTP.

`recover_purged` handles a caller-trusted/simulated purged indication. With a valid
acknowledged checkpoint, unsent text differences become a fresh-docId insert-only
copy plus a mandatory notice retaining deletion intent, as in strict epoch
recovery. No unsent work means retirement without a copy. Missing/trimmed base or
unseparable metadata means `NeedsReview`, leaving the original unchanged. Successful
retirement clears this in-memory instance and blocks edit/import/snapshot/delta
export; repeating the signal creates no second copy. Existing Store commits also
reject this retired instance. Entry alone does not persist restart protection;
`SyncStore` below atomically persists the retirement/copy/notice before retiring
old queued work. Purged recovery copies retain the original restrictive privacy
flags. There is no secure heap/backup erase.

A newer epoch whose authoritative entry is tombstoned does **not** replay offline
edits as if they were causally after deletion: it returns a notified local-delta
copy with `DeletedTarget`. Immutable known attachment references are checked across
epoch replacement too. This preserves the already approved strict-purge policy.

## Attachment metadata and privacy flags

`add_attachment` stores immutable attachment ID, ciphertext blob ID, MIME, byte
size, creation time and file key in a retained nested map. Captions and removal
markers use the same application-Lamport/full-device LWW registers as other fields.
The logical projection is attachmentId→metadata. The register layout inside the
document is stored data under the alpha rule of [Storage v1](../protocol/storage-v1.md):
a change needs a numbered migration and a test that reads the previous fixtures.
Distinct random IDs merge independently. IDs
must be allocated once and never reused; reparenting/replacing a known immutable
reference/key is rejected atomically, including an independent same-ID collision.
Removal retains metadata. A concurrent caption edit triggers targeted review;
keep-deleted/restore preserves both the caption and valid blob/key reference.
No blob is fetched, uploaded, garbage-collected or rendered by these operations.
MIME is inert ASCII metadata with no control characters, not an opener policy.

`Budget::text_bytes` bounds current Markdown plus current caption bytes (including
tombstoned attachments); encoded snapshots/updates retain their separate budget.
Historical registers/witnesses still accumulate. Witness scans are indexed by
peer/rank to avoid repeated full-history searches, but staging/retained metadata
still have material CPU/memory costs. Large-scale performance is not proved.

`FileKey` requires a caller-supplied CSPRNG-generated 256-bit key; this API does not
generate or verify entropy. Its Debug, and attachment metadata Debug, redact key
and caption contents. Drop wipes the wrapper's own byte array, not plaintext
strings/copies in Loro history, caller buffers, snapshots or heap pages.

`hiddenFromAI` and `encryptedOnly` are retained boolean LWW flags, including false.
`plaintext_export()` enforces encryptedOnly for an explicit user-export seam;
`markdown()` remains an internal plaintext accessor for encrypted processing.
No actual file export or AI integration is implemented, so embedding clients must
route user export through the policy guard and enforce AI consent separately.

## Linux store (`native-store` feature)

`native_store::Store` creates a new private directory under a caller-trusted
absolute parent. It does not overwrite an existing directory or automatically
remove a partial creation. Final directory/file symlinks and group/other
permissions are rejected; this is not protection against a hostile same-UID
process or replacement of trusted ancestor directories.

- `state.db`: SQLCipher, encrypted snapshots, local CAS revisions, owner cursor,
  device/peer and an instance marker.
- `mailbox.db`: a **separate unencrypted SQLite database** with sync-item-v1
  ciphertext and routing headers only. A public random pair ID binds it to the
  main database, preventing accidental same-owner mailbox swaps. This pair ID is
  not the secure-store recovery marker or an encryption key.

A local commit validates the caller entry/replica and CAS revision, seals the Loro
change using the existing sync-item-v1 implementation with fresh OS randomness,
and publishes snapshot + ciphertext outbox row + supplied applied-owner cursor in
one attached-database transaction. Both databases use `journal_mode=DELETE` and
`synchronous=FULL`, not WAL or an in-memory main database. A stale revision, cursor
rewind, wrong identity/epoch, crypto failure or SQL error must not partially
publish. Cursor input is a **caller-verified contiguous applied prefix**: this
module does not establish that a fetched page was fully imported.

There must be a single editing authority per database peer. CAS detects concurrent
writers; after `StaleRevision`, reload and **reapply the user intent**, never merge
a divergent same-peer Loro branch. The plaintext snapshot is not the mailbox body:
outgoing bytes are sealed first, under the document/owner/item/device context.
Only inline changes are supported here; oversized outgoing changes fail without
committing, rather than silently bypassing blob-backed transport requirements.

`LockedMailbox` exposes only a read-only transport view and accepts neither main
key nor AMK. SQLite first gets write access solely to recover a hot mailbox
journal, then `query_only` is enabled. Main-key unlock is not required for that
recovery/read. `outbox()` currently materializes every ciphertext row; callers
must not assume bounded paging or production-scale memory use. A bounded outbox
paging API is still future work. The separate opt-in `SyncStore`/`MailboxTransport`
APIs below add local ack and inbox lifecycle; they are not server endpoints.

Normal open compares the supplied secure-store instance marker/device identity
with encrypted metadata and refuses mismatches. Explicit `restore` requires a new
marker and fresh CSPRNG peer, preserves history/ciphertext, and invalidates already
open stale writers. **The application must actually keep the marker outside the
database in protected storage.** This seam alone cannot detect a clone when the
caller supplies a copied marker, nor does it implement server-sequence or OS
Keychain detection by itself.

## Recovery copies for numbered migrations

The native store runs registered data migrations in an exclusive transaction
over `state.db` and its attached `mailbox.db`. It copies the on-disk files,
syncs them, and checks their identities, pairing, and old schema version after
opening the copy with the original database key. The state file remains
SQLCipher-encrypted. The mailbox retains its existing clear routing headers
and sealed payloads. The copy contains neither key files nor media.

Each affected pair keeps one published copy in `.pre-migration` beside the
live files. The directory uses mode 0700 and the copied databases and version
marker use mode 0600. A failure during copying or verification returns
`E_MIGRATION_BACKUP` before the migration changes either database. Incomplete
copies in `.pre-migration.pending` are cleaned on retry. The next successful
profile unlock checks for copies from completed migrations and removes them.
Applying forget-history or permanent deletion also removes the affected copy.
`doctor` and `status --json` report availability and source versions without
displaying paths. The original mailbox waiting-layout fence predates the
numbered migration registry and uses its existing protocol.

### Recover data from a retained copy

Stop the agent before staging files. Use separate owner-only data, key, and
runtime directories for an isolated scratch profile. Use a CLI supporting the retained schema and backup v1. The current CLI
may migrate the disposable scratch pair during recovery. If that migration
fails, preserve the original pair and report the migration error. Start from the profile's active data
generation. Copy
`profile.json`, `recovery.pte`, the affected database pair from
`.pre-migration`, and the other database pairs and encrypted media needed for
the desired backup. Each pair belongs in its original relative directory.
Use both databases from the same copy. Keep the original profile directory
as it is.

For a profile with an account, leave `account.pte` out of the scratch profile
and keep the scratch environment offline. Use `profile restore --code-stdin`
to rebind the copied databases with the existing recovery code. For a
password-backed profile, also pass `--password-stdin` and provide the
password line before the code line. Unlock the scratch profile and create a
backup v1. If backup reports a pending history transition, stop: the copy
may still contain forgotten material. Resolve the transition on the live
account before making an archive. Restore that archive into a new profile with the same code. Verify
the records and attachments from the new profile. The scratch copy is for
local recovery only.

## Display HLC

`Entry::edit_at(caller_unix_ms, action)` stages a complete user action and a
monotonic `modifiedHlc` display stamp together. It observes imported stamps and
handles backward/future clocks without using physical time to choose register
winners or calculate trash age. Logical overflow carries into physical time;
terminal overflow refuses atomically. `modified_at()` validates imported stamp
encoding. A future clock can make the displayed date inaccurate: HLC is not proof
of real time. Legacy unstamped APIs remain valid; new clients should group user
actions through `edit_at`. Stamp bookkeeping is excluded from strict recovery
business-metadata comparisons and legacy edit-intent detection.

## Durable client lifecycle and local relay

`SyncStore::new(Store)` opts into additive experimental sync schema v1 before
normal client writes. A nonempty legacy pending outbox is refused without changing
it: its historical ack order must not be invented, so that outbox is not migrated.
The numbered layouts of the pair are frozen in [Storage v1](../protocol/storage-v1.md).
During alpha a layout changes only with a numbered migration and a test that reads
the previous fixtures; the long-term compatibility commitment starts when alpha ends.

`MailboxTransport` opens only the paired plaintext mailbox (no main key or AMK).
It persists opaque encrypted inbox items and routing metadata while locked.
Observed duplicate seq/item delivery is idempotent; conflicting routing/ciphertext
refuses. Checkpoint installation retains fingerprints for covered inbox items in
the same transaction as queue removal/cursor advance. A checkpoint-covered seq
never observed here has no equivalence proof and is refused with InvalidSequence,
not reported as a verified duplicate; resume pages after the installed cursor.
Inbox and outbox have 4096-row/64-MiB ciphertext caps. A profile without an
account calls `SyncStore::keep_local` after each open: it then queues no outgoing
item and keeps no recovery base, so the caps do not bound local work, and rows an
earlier version queued are dropped. The mode is refused, and queuing continues,
once the store shows any sign of a server. In that mode `forget_history` and
`purge` queue no Epoch or Purge item either, and `request_forget` is refused. A
later first upload must be built from the stored documents. `apply_next` authenticates
and validates before writing state, receipt, inbox removal and contiguous cursor
in the existing attached DELETE/FULL transaction. Gaps, wrong keys/versions,
malformed payloads and unresolved dependencies do not advance it. Up to 64 later
same-epoch same-document Change or Snapshot ciphertexts may supply causal
dependencies; their inbox records remain queued and unrelated owner-sequence gaps are never skipped.

`acknowledge` consumes a caller-authenticated exact-item append acknowledgment.
Only a contiguous local per-document commit prefix advances its durable recovery
base; out-of-order receipts cannot classify earlier unsent work as acknowledged.
Observed/acknowledged same-epoch bases are unioned rather than regressed. Snapshot
bases are stored inside SQLCipher, never in the plaintext mailbox.

`Checkpoint::open` binds owner/doc/epoch/coverage by decrypting existing P1 Snapshot
frames. Every snapshot must cover at least the complete owner cut. Completeness
and purged markers still require a caller-authenticated account response; known
bases and queued covered docIds must all be accounted for. A single document's
snapshot watermark is not an account cursor. `install_checkpoint` stages the whole
owner transition: epoch adoption/rebase, fresh insert-only copy, privacy policy,
durable structured notice, retirement marker, stale queue quarantine and cursor.
If any document needs review, only notices are persisted: original heads, queues
and cursor remain unchanged. Original same-epoch unacknowledged new local records
absent from the server checkpoint are retained, not inferred purged.

The Linux sync engine uses the paged path instead: `begin_checkpoint`, one
`checkpoint_document` transaction per snapshot delivery or purged ID, then
`finish_checkpoint` after the last consistent page. A review gets a durable
waiting row and, for a snapshot, a replay fingerprint. Those reviews become
selectable when the final cursor transaction commits. An interrupted attempt
rolls back only the provisional waiting rows and their receipts on retry;
already installed snapshots and reviews from a completed checkpoint survive.
A checkpoint does not settle waiting work for a record it omits. Installation
uses the snapshot's own coverage; retirement drops that record's waiting and
unverified items. None of this changes the server wire format.

The user's own `SyncStore::forget_history` publishes an Epoch item atomically with
its shallow replacement and old-queue quarantine; that is the path for a store
without a server. A synced store uses `request_forget` instead (sync-v1 §5.7):
the queue is fenced at the request, the document keeps its history and later
changes stay unqueued, `prepare_forgets` makes the Epoch item after a pull
(`baseSeq` = cursor), and the replacement happens only when its acknowledgement
arrives; a refusal (`refused`) drops the item and keeps the request. Recovery of an already-published
new epoch does **not** publish another Epoch: only new rebased local work/copies
are queued as Change items. Retired IDs cannot be re-created through raw Store
commits or stale inbound packets. Stale inbound data is quarantined with complete
routing metadata and an encrypted notice, never imported across epochs.
`quarantined()` returns opaque ciphertext, not an invitation to reconstruct an
old full visible head. Successful purge notices preserve `reason=None` (retirement or insert-only copy),
distinct from an epoch conflict with `DeletedTarget`. Notice acknowledgments use
immutable, peer-generation-bound tokens and never remove the recovered copy. Duplicate pending-review notices are
deduplicated; notice storage is capped at 4096 outstanding records.

For an epoch or purge review from a pull or completed paged checkpoint,
`SyncStore::sync_reviews` lists the current selections; `resolve_sync_review`
checks the selected record, transition selector and revision in the same
transaction that replaces or retires the original. A checkpoint purge can be
resolved before the marker arrives; if it arrives first, the marker replaces
the itemless review, so the old selector is stale. Accept the remote state or
explicitly keep a new copy of the full
visible local state. For a copy, call `prepare_review_copy` with an adapter that
reseals each locally available blob for the supplied new record ID before
committing. The host must serialize review, editing and media upload/sweep;
the store rechecks the token at commit and does not manage files. The new record
and its outbox and notice commit with the decision. Removed attachments with
local bytes stay removed but restorable in the copy. The adapter reports absent
blobs as `Missing`. It must reject invalid streams unless the user explicitly
allowed an incomplete copy, in which case it reports them as `Corrupt`.
Environmental failures still abort preparation. The successful resolution
reports each omission by the original attachment ID; its durable notice records
that attachments were omitted, not the individual IDs. After an epoch decision
the store tries that record's followers in a separate transaction. Failure
there leaves the decision committed and the followers durable, not necessarily
retryable without intervention. Refused item content is marked `Unapplied`
rather than retried. See [Linux CLI behavior](p4-sync-cli.md#resolve-a-pulled-transition).

`verify_device_progress` accepts a caller-authenticated own-device server sequence.
A sequence ahead of local knowledge durably fences that peer, including raw Store
writers, until explicit new-marker/new-peer restore. The caller must integrate the
real protected marker and server response later; this is not OS/server detection
by itself. Activated raw Store commits cannot bypass contiguous-cursor or retired
ID/suspicion guards. New clients must opt into SyncStore, not the legacy caller-
verified-cursor seam.

`MemoryRelay` is a deterministic, single-owner opaque-item model: stable seq on
itemId retry, conflicting retry refusal, snapshot choice by greatest coverage,
and an expired-cursor retention-floor simulation. It does not implement production
auth, HTTP, server tombstones or actual log/blob deletion. Three durable clients
exercise retry/reorder/restart and offline new-epoch conflict-copy convergence
through this model and the public AEAD-bound checkpoint constructor.

Quarantine/history/receipts can still accumulate; row/encoded limits do not bound
upstream decoder CPU/RSS. Staging and baseline union materialize snapshots.
Trusted parent directories, single editing authority and caller-authenticated
checkpoint/ack/marker signals remain preconditions. None of this proves secure
physical erase, disk-full/fsync-fault behavior or production concurrency/load.

## Observable checks and limits

Run on Linux with the pinned environment:

```sh
bash scripts/check-p2.sh
bash scripts/check-p1.sh
node scripts/check-browser.mjs
.tools/bin/cargo-audit audit
.tools/bin/cargo-deny check
```

The P2 script runs the dependency integrity, public-source/secret, formatting,
clippy and WASM compiler checks, then all-feature workspace tests including actual
document and native-store code, followed by actual document native/WASM Node
runtime parity (install the pinned glue tool as described in CONTRIBUTING). It
does **not** run P1's separate oracles/JS,
browser, cargo-audit or cargo-deny: run those separate commands above as well.
Document tests include three-replica convergence/property cases, duplicate/reverse
delivery, pending dependencies, metadata ordering, unknown-field roundtrips,
byte/Unicode behavior and typed rejection without mutation. Store tests include
locked reads, SQL failure after a state write, CAS conflicts, wrong key/owner/
marker, same-owner mailbox swaps, schema refusal and explicit new-peer restore.

The crash parent test starts **four real child processes**, pauses each after the
state/outbox/cursor writes or after commit, kills it without Rust destructors, then
reopens the locked mailbox **before** main-key unlock. It checks rollback before
commit and durable complete state after commit. The separate `crash_child` test
entry is a subprocess helper, not an additional crash scenario. These checks are
not physical power-loss, disk-full/fsync-fault, arbitrary inside-COMMIT interruption
or hostile-filesystem tests. The new sync crash parent additionally kills twelve
real children at four transaction boundaries each for inbox apply, checkpoint
copy/notice/reset and the user's own forget-history publication. Expected
SQLCipher HMAC diagnostics from wrong-key
negative tests are not test failures or suppressed security checks.

## Still missing

Actual notification/review UI, blob outbox/transport/GC, real authenticated server
reset/410/cursor-expired/clone responses and the full server conformance matrix.
Document native/WASM Node semantic parity and bidirectional snapshot/delta/shallow
packet exchange are now executable checks, not UI rendering proof. The existing
P1 browser suite remains a separate cryptographic regression. CLI, protected
IPC/key agent, sync endpoints, production migration, server storage and operational
acceptance remain future work. These prototypes and tests do not by themselves
close the whole project or certify power-loss/secure-erasure behavior.

### Account format floor

The core supports minimum format **3** for journal parents. Format 2 introduced date intervals and format 1 introduced typed journal bodies. Local journal
layouts 1 and 2 migrate to layout 3 after unlocking the key ring. The paired
database copy is verified before never-sent changes are reframed under the
same exclusive transaction. Previously attempted items retain their exact
ciphertext for idempotent retry. Layout 4 projects the inclusive start and end days, creation time and document ID into an indexed table in the encrypted state database. Migration backfills the index from the authenticated document snapshots. Layout 5 adds the parent ID, trash state and a direct-child index. Local and replicated edits update these projections in the document transaction. New accounts publish the floor after
confirming their recovery envelope. The account floor is separate from the
SQLite schema, the sync envelope version and the backup file version. A
legacy profile with no saved observation starts at zero. A second store-bound
sealed observation in the profile preserves the floor if the optional vault
field is lost. Concurrent crash recovery uses the higher authenticated value. Higher observations are
sealed under the profile root key, bound to the store identity, and saved in
the vault before a write or sync can proceed. Offline profiles retain the
minimum locally. Account linking merges the source minimum into the account
by authenticated compare-and-set before publishing the new profile. Rotation
reseals the remembered minimum with the new key. Once a client holds a later
key, an older key cannot authorize a higher minimum.

On unlock an enrolled device checks the account record. When the connection, authentication or TLS endpoint is unavailable,
local work uses the remembered minimum. A missing endpoint is tolerated only
before the first positive floor. A revoked device, a mismatched account, or an
invalid or rolled-back format record still fences the profile. Sync, key rotation,
device revocation and module release check again before publishing changes. A client below the minimum reports
`E_FORMAT_OUTDATED` with an upgrade hint. Local list and show still work.
A fenced unlock opens the encrypted database read-only and skips migrations.
An actual incompatible migration raises the minimum after it succeeds.
Clients predating this mechanism cannot enforce a floor they do not know.
