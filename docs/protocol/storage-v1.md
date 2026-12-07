# Storage v1

During alpha, disk and backup formats may change. A change to a data layout
requires a numbered migration and a test that reads the previous fixtures.
The long-term compatibility commitment starts when alpha ends. Three version
numbers have independent meanings: each database pair's SQLite `user_version`,
each rebuildable index's local version, and the authenticated account-wide
minimum format for writes.

## Linux profile files

Paths below are relative to the effective profile directory unless a different
root is named. Profile directories use mode 0700 and private files use 0600.
The data root and the key vault are separate. The agent serializes writes
with the base profile's `writer.lock`. The transient socket and sync lease
live under the runtime root.

| File | Contents and use |
| --- | --- |
| `profile.json` | Version 1 JSON with 16-byte `owner`, `device`, `store_id`, `credential`, the `headless` flag and `envelope`. Headless profiles store a password-wrapped AMK here. Secret Service profiles use an empty envelope and retrieve protected credentials from the service. |
| Vault root, `<profile>.json` | Binds the credential and instance marker to the canonical path and main database device/inode. A headless profile has a separate password-wrapped marker. Optional sealed values carry recovery state, a pending recovery replacement, the device's last successful backup receipt and the remembered account format. The confirmed recovery state holds the 16-byte code ID, the 32-byte backup recipient public key and 32-byte backup PSK. See [Backup v1](backup-v1.md). |
| `recovery.pte` | Recovery-code envelope for the profile AMK bound to owner and store. The linked-account variant starts with `PTR1` and the 16-byte recovery envelope ID. Vault recovery state distinguishes a pending code from a confirmed code. |
| `account.pte` | Sealed account state including server, CA, token, recovery envelope ID, optional pending enrollment, later AMK versions, device envelope key and registration/proof state, and recovery recipient. Offline profiles can operate without this file. |
| `device.pending` | Hex device ID retained across interrupted create/join requests so retries use the same server identity. |
| `device-binding.pte` | Authenticated takeover binding. The plaintext pairs the 16-byte device ID with the 16-byte binding identifier. |
| `format-floor.pte` | Sealed local copy of the account minimum. Sync authenticates the owner and key version, reconciles the remembered floor with the server by compare-and-set, and fences writes with `E_FORMAT_OUTDATED` if it exceeds the client's supported format. Floors 1–5 introduce typed journal items, date layouts, journal trees, tag references and contact links respectively. See [Sync v1](sync-v1.md). |

During offline-to-account linking the external `<profile>.link-pending` file
names the draft generation. Its data lives under
`<base-profile>/.link-<id>/<profile>` and its vault under
`<vault>/.link-<id>/<profile>.json`. Linking verifies and syncs the staged
files and directories before atomically publishing `{"activeGeneration":"<id>"}`
in the base vault file. Readers follow this selector even if old files or
another draft remain. The base writer lease survives publication. A missing
selected generation requires recovery.

The journal database pair lives in `store/`. Each installed module has a
separate pair in `modules/<label>/`, with its own derived database key and
stream binding. Complete encrypted blobs live in `media/<docId>/<blobId>` for
the journal and in the module's `media/` for module records. Sidecars include
`.up` (queued upload digest), `.del` (pending removal), `.omitted` (backup
omission), `.new` (staged write) and `.part` (partial download). The document
contains the attachment identity and key material. The file name shown to the
user never determines the blob path.

## Paired database layouts

`state.db` uses SQLCipher. Its singleton `identity` contains the owner, device,
instance marker, Loro peer, pair ID and applied cursor. Each `documents` row
contains a 16-byte document ID, 8-byte big-endian epoch, Loro snapshot and
8-byte big-endian local revision. The clear SQLite `mailbox.db` stores its
owner and pair ID, routing headers and sealed payloads. Unlock checks both
identities and versions before allowing a writer. Changes to documents, queue
and applied cursor commit in a transaction across the attached pair.

The [base SQL](../../test-vectors/storage-v1/schemas/1.sql) gives the schema
for journal and module stores including sync. `sync_control`, pending edits,
acknowledged bases, retirements, notices and history/checkpoint requests
belong to state. Mailbox tables track ordered outgoing items, delivery and
deduplication, verification/quarantine, parked items, holds and in-flight
snapshots. These tables preserve protocol decisions across restart. Optional
state includes module binding and selection, compaction counters, retry state,
diagnostic results and release progress. The [optional table DDL](../../test-vectors/storage-v1/schemas/optional.sql) gives their columns and constraints. A module uses the same document table
and its own stream's record codec.

| Paired version | Meaning |
| --- | --- |
| 1 | Original pair, including the additive sync tables a writer creates on first use. |
| 2 | Writing a parked item fences clients predating the waiting queue. Draining the queue retains version 2. |
| 3 | Journal never-sent items acquire typed framing. Previously sent bytes retain their identity for retries. |
| 4 | `journal_dates` materializes the inclusive date bounds and creation-order key. |
| 5 | Adds parent and trash columns and child lookup to the calendar layout. |
| 6 | `pending_tag_names` tracks conversion of legacy tag memberships. Finance uses the same numbered layouts without journal item reframing. |
| 7 | Contacts branch from layout 1 or 2 and gain `pending_contact_links`. This branch is independent of journal layout 6. |
| 8 | Journal advances from layout 6 to add device-local grants, audit records and proposals. |

The storage fixtures provide the [numbered SQL steps](../../test-vectors/storage-v1/schemas).
The calendar, tree and pending migration tables belong to those numbered layouts.
Separately, `derived_versions(name,version,ready)` records local rebuild progress
for `journal-search` (FTS5 and row-ID mapping), `journal-origins` and
`backlinks` (source IDs and qualified targets). Updates invalidate associated
rows. The unlocked reader recreates a missing or obsolete projection and fills
it from documents in transactions of up to 64 sources. Contact backlinks use
version 2 for historical link spelling. These indexes can be discarded,
do not enter logical backup or JSON export, and do not require a migration
copy. A missing source row is pending lazy indexing. Deep diagnostics compare
completed rows and flag damaged structures, stale content and orphaned rows.
For an absent attachment whose blob ID already appears in the synchronized
document base, the report increments `blobsNotCached`. This counter describes
local availability. It does not check the server. An absent blob without that
reference is reported as `blob_missing`. Text indexing applies the document privacy and sensitive-field rules.

Before a registered data migration, each affected pair publishes one verified
copy under `.pre-migration/{state.db,mailbox.db,version}`. Files keep their
original protection. The owner-only copy excludes keys and media.
`.pre-migration.pending` is unpublished. The next successful profile open can
retire the copy, as can applied forgetting or purge. To recover, stop the
agent, stage the matching pair and active-generation profile files in an
isolated offline profile, rebind with the recovery code, then create and verify
a logical backup before restoring into a fresh profile. Follow the
[paired recovery procedure](../architecture/p2-local-state.md#recover-data-from-a-retained-copy).

## Documents, fields and references

A Loro `identity` map records schema `1`, kind (historical journal snapshots
default to `entry`), lowercase 32-hex `docId`, 16-hex epoch, decimal
`createdAt` and 32-hex `createdBy`. A copy also carries the source ID
`copyOf` and decimal `copyOfRevision`. The Markdown source is in `text`.
Ranked keys in `registers` end in a Lamport counter and full device ID;
the greatest rank wins. `clocks`, `activity`, `modifiedHlc` and `reviewAcks`
preserve edit history and review state. `attachments` carries attachment
nodes. `moduleValues` holds immutable module values including finance
headers and versioned field edits. Codec field descriptors have a `sensitive`
flag. The default projection hides sensitive values, including competing
versions, unless the appropriate explicit read/export flag is supplied.

The journal `entryDate` register stores the empty string for undated, a
Gregorian year, month or day (`YYYY`, `YYYY-MM`, `YYYY-MM-DD`), or two such
bounds separated by a slash. A period includes the first day of its left bound
and the last day of its right bound. Reversed intervals are invalid. The
`parent` register stores `journal/<docId>` or the empty string. An absent
parent register also indicates a root. Tag membership uses
`tag/<tagId>` in ranked `tagReferences`; a false winner retains the removal.
Tag documents use `tagName`, `tagParent` and `aliasOf`. Contacts use ranked
`link/contacts/<docId>` boolean registers.

A qualified target names a whole document. Markdown uses
`privatale:<module>/<docId>` with a known module and a nonzero, lowercase
32-hex ID. A fragment or field suffix is invalid. The source keeps its
reference when the target changes state. A local lookup distinguishes active,
trashed, purged (durable retirement), and unknown (no local observation).
The register and link grammars are defined in [References v1](references-v1.md).

## Import, front matter and metadata

The optional immutable identity fields `importedFrom`, `sourceInstance` and `sourceId` are written together. An import keeps its original `createdAt` in Unix seconds. Lookups use the pair (source instance, source ID), include all matching live documents, and report multiple IDs as duplicates. The local SQLCipher index is derived and can be rebuilt from the documents.

A ranked `meta/<key>` register stores one UTF-8 string consisting of the type, a colon, and the complete value. Only the first colon is structural. Before the register write the same CRDT transaction sets `typedMetadataV1[<full ranked register key>]` to true. This distinguishes the encoding from every pre-existing opaque string, including a string starting with a known type and a colon. An unmarked register retains its string value. Copying an extension or carrying it to a new epoch preserves its encoding. Unknown type names and their values round-trip unchanged. Registers in `app/<module>/` are opaque.

The six known types are `string`, `number`, `bool`, `date`, `ref` and `yaml`. A number uses plain decimal notation with no leading plus, unnecessary leading or trailing zeros, exponent, or negative zero. Dates use the nonempty journal date forms. References use the full `privatale:<module>/<id>` spelling. The bool literals are `true` and `false`. A YAML value uses canonical flow notation, sorted mapping keys, double-quoted strings, and a single space after a separator. Null is spelled `null`. YAML numeric tokens outside the canonical decimal grammar retain their spelling. These include signed or unsigned decimal exponents and leading-zero numbers (such as `1e3` and `007`), hexadecimal `0x` and octal `0o` integers, and case-insensitive `.inf` and `.nan` with an optional sign.

A front-matter mapping accepts at most 1024 keys, each nonempty, at most 64 UTF-8 bytes, with no slash or control character. Typed values are bounded to 1 MiB and canonical flow nesting to 32. The output order is `id`, `date`, `tags`, `parent`, followed by metadata in byte order. Undated entries omit `date`. Untagged four-digit integers are numbers in metadata. An explicitly date-typed year uses the date node in the interchange tree. The file adapter must preserve this type when writing YAML. Quoted scalars are strings in metadata.

An attachment node may have an immutable `fileName`. Writers retain only its basename after either slash convention and remove control characters. Empty names and the special components `.` and `..` are omitted. An export destination must supply its own safe path.

Backlinks are derived from Markdown destinations and ranked link registers. A contacts store also recognizes historical contact membership registers; an unlink in either spelling takes precedence over an older link. An ordinary `show --json` reads available links without migrating stores. If a link source cannot be read, it omits the optional backlinks field and returns the requested record. Explicit `--fields backlinks` reports a lookup failure. On a writable profile that request can rebuild an incomplete index for selected stores. A format-fenced profile scans missing rows without writing.

Front matter `id` is the bare journal docId. `date` maps to `entryDate`,
`tags` is a list of names normalized and resolved against the tag catalog,
and `parent` is a full journal Markdown reference. Other keys map to typed
metadata. Duplicate or invalid keys are errors. Unknown stored types survive
document migration; conversion to a front-matter node reports an unknown type.
The [front-matter vectors](../../test-vectors/storage-v1/front-matter) record
input syntax trees, expected fields and canonical output trees. Explicit
scalar style distinguishes quoted strings from typed plain scalars.

## Local grant and proposal state

Journal layout 8 migrates layout 6 through the verified pair-copy procedure.
Finance retains layout 6 and contacts retain layout 7. The encrypted journal
state holds the grant's allowed module, optional tag and day bounds, expiry,
tool set and revocation flag. Each audited call records time, grant, tool,
optional document ID, reason and a fixed result code. The caller supplies the
reason and can repeat text there. Pending proposals store the proposed text
and the revision for an edit. Acceptance changes the document, queues its
change when applicable, clears the proposal payload and marks the proposal
accepted in one transaction. Rejection clears its payload. The grant, audit
and proposal tables stay local across sync, JSON export and logical backup.
Account linking creates a journal for the account owner. Its grant, audit and
proposal tables start empty. Successful link confirmation retires the offline
generation, including those tables. Accepted edits travel with the documents.
The frozen step is the [layout 8 SQL](../../test-vectors/storage-v1/schemas/8.sql). A test
opens a pair built from it without a migration and compares its tables with the pair
that the [migration statements](../../crates/privatale-core/src/native_store/grant-schema.sql)
build from layout 6.
