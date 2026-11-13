# Experimental P2 document and local state APIs

These optional Rust APIs are implementation increments, **not a production
journal, stable disk schema, complete sync client or completion of P2**. They add
no CLI commands, FFI surface, network access or live service requirements.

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

**In-memory scope only:** no authenticated epoch wire/reset protocol, SQLCipher
epoch installation, durable notice/copy transaction, stale queue quarantine or
server deletion is provided here. Existing Store commits intentionally reject a
changed epoch. Callers must not acknowledge/discard old pending work just because
an in-memory recovery returned. Old externally retained packets, DB/outbox rows,
backups and heap pages are not securely erased. The lifecycle increment must
persist copies/notices and epoch replacement atomically before retiring old work.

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
reject this retired instance. Restart protection and old-queue retirement are NOT
durable here: the lifecycle layer must atomically persist copy/notice/marker before
acknowledging or deleting old pending work. There is no secure heap/backup erase.

A newer epoch whose authoritative entry is tombstoned does **not** replay offline
edits as if they were causally after deletion: it returns a notified local-delta
copy with `DeletedTarget`. Immutable known attachment references are checked across
epoch replacement too. This preserves the already approved strict-purge policy.

## Attachment metadata and privacy flags

`add_attachment` stores immutable attachment ID, ciphertext blob ID, MIME, byte
size, creation time and file key in a retained nested map. Captions and removal
markers use the same application-Lamport/full-device LWW registers as other fields.
The logical projection is attachmentId→metadata; this internal register layout is
not a new stable wire/disk format. Distinct random IDs merge independently. IDs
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
lifecycle/paging API is still future work. No server acknowledgment, deletion or
inbox ingestion API exists yet.

Normal open compares the supplied secure-store instance marker/device identity
with encrypted metadata and refuses mismatches. Explicit `restore` requires a new
marker and fresh CSPRNG peer, preserves history/ciphertext, and invalidates already
open stale writers. **The application must actually keep the marker outside the
database in protected storage.** This seam alone cannot detect a clone when the
caller supplies a copied marker, nor does it implement server-sequence or OS
Keychain detection.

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
document and native-store code. It does **not** run P1's separate oracles/JS,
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
or hostile-filesystem tests. Expected SQLCipher HMAC diagnostics from wrong-key
negative tests are not test failures or suppressed security checks.

## Still missing

Durable review/copy/notice/retirement and actual notification UI; blob transport/GC;
durable inbox and authenticated contiguous page application; full
locked mailbox lifecycle and acknowledgment/retry; durable compaction/shallow
installation; ordered epoch/reset protocol and stale-inbox quarantine; server-driven clone signals,
HLC/backward-clock behavior, blob outbox and the full conformance matrix. WASM
compilation of the shared document API is checked, but native/WASM runtime parity
of this new document model and actual UI rendering/integration are not yet proved.
The existing P1 browser tests exercise P1 cryptographic bridges, not these missing
product features. CLI, IPC/key agent, sync endpoints and server storage remain
future work.
