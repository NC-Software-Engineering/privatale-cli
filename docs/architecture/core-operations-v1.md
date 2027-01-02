# Core operations v1

This document lists the operations that the Linux key agent serves today,
with their inputs, results and error codes. The CLI agent and Worker use shared
domain rules through different request and response formats. For example,
the CLI uses `rm`, `account-create` and `rotate` where the Worker uses
`remove`, `create` and `rotate-key`. Worker revocation returns true.
The CLI carrier is the agent's local socket. See [the Linux CLI
guide](p3-linux-cli.md) and [the sync CLI guide](p4-sync-cli.md) describe the
commands that use these operations.

The CLI agent accepts request `version` 1. The Worker has its own
`coreApiVersion`, currently 6. Earlier Worker sections describe the history
of this separate API.

## Worker session and notifications

The portable Worker session is `operations::account::web::Session`.
A fresh or locked session returns `E_LOCKED` before invoking a data
operation. Password and recovery unlock use the encrypted profile.
A successful unlock needs no transport. A later login with a new session
uses [device takeover](../protocol/device-takeover-v1.md).

Drain `Session::take_events` after each operation, including errors.
Worker replies coalesce changes to the same stream and document. They
deliver sync transitions together at completion. The CLI socket does
not provide a live progress channel.
Events are ordered within one session and carry no document body or key.

| Event | Meaning |
| --- | --- |
| `{"type":"documentChanged","id":"…","stream":"journal"}` | One per stream and changed document in each Worker reply. Stream is journal, tags, finance or contacts. Keeping a conflict copy changes two IDs. Replay, opening existing rows and rejected writes produce none. |
| `{"type":"syncChanged","state":"running"}` | A text sync round started. Its final state is `idle` on success or `interrupted` on failure. |
| `{"type":"unlocked"}`, `{"type":"locked"}` | The session changed state. Repeating lock is a no-op. |

`Markdown::tree()` returns `roots` and a flat `nodes` array. Each root
and child is a zero-based node index. Visit the node, visit its children
in order and emit a close event for an opening node to recover the event
stream. Treat HTML as text. Internal links are canonical document addresses.
An external link requires confirmation. Image nodes contain alt children
only. These notifications and views do not change the Linux socket format.

## Where an operation is implemented

The shared layer is the module `operations` of `privatale-core`. It compiles
for every target, the browser included, and reaches the data only through a
set of store traits implemented by the native and [browser stores](../protocol/storage-web-v1.md). `RecordStore` provides
record access, `ModuleStore` adds ID pagination, and `Store` adds journal
projections and synchronization. A host turns a request into
one call of the layer and serializes the result. The checks of an operation,
their order and the code of each failure are in the layer.

| Operations | Implemented in |
| --- | --- |
| [Journal](#journal), and `sync-reviews` and `resolve-sync-review` | the shared layer, `operations::journal` |
| [Tags](#tags) | catalogue reads and writes, alias reconciliation and conversion of legacy tag names in `operations::tags`; the core decides catalogue dependencies and the host opens stores, checks the profile and updates sync selection |
| `finance` | `operations::finance` reads records, computes balances and commits postings, corrections and conflict resolutions; the agent opens the finance store, supplies access to tags and handles enable/disable |
| `contacts` | `operations::contacts` reads and writes contacts, checks links and resolves competing edits to a field. Restore uses the journal revision checks. |
| `modules-release` | `operations::release` validates selection and builds the group result. The host checks readiness, synchronizes and releases the files. |
| unlock and restore migrations | `operations::migration` orders journal tags, finance and contacts and supplies the required floor. The host opens stores and records or publishes the floor. |
| Password policy and recovery codes | `operations::account` validates new passwords and formats and reads recovery codes. |
| `account-create`, `account-confirm`, `account-join`, `rotate`, `account-takeover` | `operations::account` checks recovery recipients, authenticates the recovery key, orders key adoption and rotation, and validates the device binding before exchange. The agent supplies storage, credentials, the clock and the sync client. |
| every other operation | the agent |

The agent still does these parts of a journal operation, because they need
something outside the journal's own store:

- the [checks before an operation](#checks-before-an-operation);
- opening the tag catalogue store for `add`, the tag filters of `calendar`
  and `trash-list`, and the tag terms of `search`;
- the other modules' stores: the link states of `view` and the backlinks of
  `show-json`;
- the attachment files of `purge` and `resolve-sync-review`. The shared
  operation chooses whether to prepare a copy and register purged files,
  then asks the store to commit the exact selected transition;
- whether the profile has an account, for `forget`.

The layer decides when each of these is needed and what its result means.

### Account operation order

- Creation checks for an existing profile before allocating a device. A recovery recipient on the account prevents provisioning. The code is returned only after saving the pending credential.
- Confirmation parses the code before checking pending state. A retry after a conflicting upload must authenticate the stored envelope and recover the same key before clearing the pending credential.
- Joining selects the first authenticated version-one recovery envelope. Another full page is fetched only if the adopted key version advanced. The host checks the format floor before creating the profile.
- Rotation persists adopted keys before declaring them, including after a failed rotation. A failed save prevents declaration.
- Takeover checks the device in the authenticated binding, exchanges the previous session, saves the new token and writes the replacement binding in that order. Only then does it return `confirmed`.

The recovery code contains 32 bytes printed as 16 lowercase groups of four
hex digits separated by dashes. Parsing accepts either case and ignores
ASCII spaces and dashes. Sealing operations take an `EntropySource` that must
fill each request completely. Linux uses the OS source. A browser host must
supply Web Crypto and propagate failures.

## Versioning

A client sends the version it was built for. The agent refuses any other
version with `E_PROTOCOL`. The version changes when a client built for the
previous version could misread a result or send a request that now means
something else.

These changes keep the version:

- a new operation;
- a new optional request field whose absence keeps the previous behaviour;
- a new key in a JSON result object (clients ignore keys they do not know);
- a new error code for a condition that previously could not occur.

These changes require a new version:

- removing or renaming an operation, a request field, a result key or a fixed
  result text such as `saved` or `unchanged`;
- changing the type, unit or meaning of a field or key;
- making an optional request field required;
- returning a different code for an existing condition, or using an existing
  code for a new condition;
- changing a list order that the result promises.

A client treats an unknown error code as a failure of that operation. It does
not retry on an unknown code. JSON key order is not part of the contract;
the CLI's own output order is pinned separately by its tests.

The binding represents identifiers as strings, 64-bit integers as decimal
strings and text offsets in Unicode scalar values. The socket carries JSON
numbers. Both describe the same values.

## Socket carrier

The agent listens on `<runtime>/<profile>.sock`. Only a peer with the agent's
user ID may connect; any other peer is dropped without a reply. A frame is a
4-byte big-endian length followed by JSON, at most 10 MiB. One file
descriptor may travel with a request. The request must arrive within two
seconds.

Request fields (unknown fields are refused):

| Field | Type | Meaning |
| --- | --- | --- |
| `version` | integer | Contract version, `1`. Required. |
| `op` | string | Operation name. Required. |
| `headless` | bool | Profile kind for `init`, `account-create`, `account-join`. Required. |
| `id` | string | Record, device or grant ID. Required, may be empty. |
| `body` | string | Text or JSON input. Required, may be empty. |
| `date` | string | Journal date or exact day. Required, may be empty. |
| `password` | string | Passphrase. Required, may be empty. |
| `module` | string | Module label for module and attachment operations. |
| `parent` | string or null | Parent record ID. |
| `revision` | integer or null | Revision the write is based on. |
| `sequence` | integer or null | Review sequence. |
| `choice` | string | Sub-operation, selector or option. |
| `attachment`, `mime` | string | Attachment ID and media type. |
| `server`, `ca`, `token`, `code` | string | Account server URL, CA PEM, access token, recovery code. |
| `show_sensitive`, `no_attachments`, `allow_missing` | bool | Read and backup options. |

A reply is `{"version":1,"ok":bool,"code":string,"body":string,"revision":integer|null}`.
A failure has `ok:false`, the error code, an empty body and no revision. A
malformed frame fails with `E_IPC`, `E_LIMIT` or `E_PROTOCOL`.

### Checks before an operation

Unless an operation below says otherwise, the agent checks in this order:

1. The version is 1, else `E_PROTOCOL`.
2. A descriptor is passed only to `attachment-add`, `attachment-get`,
   `export-json`, `backup-create` or the sync operations, else `E_PROTOCOL`.
3. A **format block** is not set. When the account's server announces a format
   newer than this client, or another account format check fails, the agent
   keeps the store read-only and answers other operations with that code. Only
   `status`, `status-json`, `lock`, `stop`, `revision`, `calendar`, `list`,
   `show`, `show-json`, `view`, `sync`, and the reads of `tags`, `contacts` and
   `finance` pass; `account-takeover` also passes when the block is
   `E_SYNC_AUTH` or `E_SYNC_DEVICE`.
4. `password`, `server`, `ca`, `token` (except for `account-takeover`) and
   `code` (except for `account-confirm`) are empty, else `E_PROTOCOL`.
5. The profile is unlocked, else `E_LOCKED`.
6. For `add`, `begin-new`, `begin-edit`, `edit`, `edit-replace`, `edit-date`,
   `move` and `mcp`: the recovery code was confirmed, else
   `E_PROFILE_CONFIRM_REQUIRED`.
7. `module` is empty, else `E_PROTOCOL`. `begin-new` skips this check. After step 6 it validates
   the optional parent and returns.

An unknown operation fails with `E_COMMAND` after these checks; a locked agent
therefore answers it with `E_LOCKED`.

### Shared terms

- **ID**: 32 lowercase hexadecimal characters, not all zero, else `E_ID`.
  A record that does not exist, or is not a journal entry, is `E_NOT_FOUND`.
- **Journal date**: empty (undated), `YYYY`, `YYYY-MM`, `YYYY-MM-DD`, or a
  range `A/B` of those. Invalid is `E_DATE`.
- **Revision check**: a write carries the revision it read. Any other current
  revision is `E_STALE_REVISION`. Writes to a record in trash are `E_DELETED`.
- **Page request** (`body` of `calendar` and `trash-list`, `List` of modules):
  JSON with optional `since`, `until`, `undated`, `tree`, `parent`, `tag`,
  `cursor` and `limit` (1–1000, default 100). The reply is
  `{"items":[…],"nextCursor":string|null}`. Invalid input is `E_USAGE`.
- **Journal row**: `{"id","date","revision","deleted","needsReview"}` and, for
  a copy, `copyOf` (`journal/<ID>`) and `copyOfRevision`. A tree page adds
  `parent`, `depth`, `storedParent` and `parentState`.
- **Account errors** (*account*): `E_NO_ACCOUNT` without an account,
  `E_RELOCK` when the profile was unlocked before the account existed,
  `E_NOT_CONFIRMED` before the account recovery code is confirmed,
  `E_SERVER` for a bad server URL or CA, `E_ACCOUNT` when the account file
  cannot be read.
- **Sync errors** (*sync*): `E_SYNC_AUTH`, `E_SYNC_DEVICE`, `E_SYNC_QUOTA`,
  `E_SYNC_STREAM_LIMIT`, `E_SYNC_ENVELOPE_LIMIT`, `E_CONFLICT`,
  `E_SYNC_UNAVAILABLE`, `E_SYNC_TLS`, `E_SYNC_AHEAD`, `E_SYNC_PROTOCOL`.
- **Format errors** (*format*): `E_FORMAT_ENDPOINT`, `E_FORMAT_RECORD`,
  `E_FORMAT_OUTDATED`, the sync errors, `E_PROFILE`, `E_SERVER`.
- **Module store errors** (*module*): `E_MODULE_RELEASED`,
  `E_RELEASE_IN_PROGRESS`, `E_NOT_FOUND` (module not enabled), `E_PATH`,
  `E_PERMISSIONS`, `E_RESTORE_REQUIRED`, `E_MIGRATION_BACKUP`, `E_STORE`,
  `E_MEMORY`.

### Host column

The tables say what an operation needs from the host besides the open store.
`store` means only the unlocked store. `files` means other files of the
profile (vault, module databases, media). `fd` means a passed descriptor.
`net` means HTTPS to the account server. `keyring` means the desktop Secret
Service. `process` means the agent process itself. An operation without `fd`,
`keyring` or `process` can move to the shared layer.

## Profile, lock and status

| Operation | Input | Success body | Errors | Host |
| --- | --- | --- | --- | --- |
| `status` | — | `unlocked`, `locked` or `uninitialized` | — | store |
| `status-json` | — | `{"status","migrationBackup":{"present","versions"}}`; unlocked adds `recoveryMissing`, `lastBackupAt` (Unix seconds or null), `lastBackupId` (64 hex or null). `migrationBackup` is `{"status":"E_MIGRATION_BACKUP"}` when it cannot be read | `E_PROFILE`, `E_FILE`, `E_LIMIT`, `E_PERMISSIONS` | files |
| `init` | `headless`, `password` (headless only) | the recovery code: 16 groups of four lowercase hexadecimal characters joined by `-` | `E_EXISTS`, `E_WEAK_PASSWORD`, `E_BACKEND`, `E_SECRET_SERVICE`, `E_ENTROPY`, `E_KEY_WRAP`, `E_MLOCK`, `E_STORE`, `E_MEMORY`, `E_FILE`, `E_PATH`, `E_PERMISSIONS`, `E_BINDING`, `E_PROFILE` | files, keyring |
| `unlock` | `password` (headless only) | `unlocked`, optionally followed by `; <module> released`, `; <module> release cancelled`, `; <module> release recovery unavailable`, `; <module> migration backup cleanup unavailable`, `; pending tag migration`, `; finance pending tag migration`, `; <module> unavailable (<code>)` or `; read-only (<code>)`; or `unlocked (read-only, <code>)` when a format block is set | `E_ALREADY_UNLOCKED`, `E_UNLOCK`, `E_RESTORE_REQUIRED`, `E_BACKEND`, `E_SECRET_SERVICE`, `E_BINDING`, `E_MLOCK`, `E_ACCOUNT`, `E_PROFILE`, `E_FORMAT_RECORD`, `E_FORMAT_OUTDATED`, `E_STORE`, `E_MIGRATION_BACKUP`, `E_MEMORY`, `E_MEDIA`, `E_ENTROPY`, `E_DOCUMENT`, `E_LINK_CLEANUP`, `E_FILE`, `E_PATH`, `E_PERMISSIONS` | files, keyring, net |
| `lock` | — | `locked` | — | store |
| `stop` | — | `stopped`; the agent exits | — | process |
| `profile-confirm` | `code` | `confirmed` | `E_LOCKED`, `E_RECOVERY_MISSING`, `E_RECOVERY_CODE`, `E_PROFILE`, `E_FILE`, `E_LIMIT`, `E_PERMISSIONS`, `E_KEY_WRAP`, `E_ENTROPY` | files |
| `profile-verify-recovery` | `code` | `verified` | `E_LOCKED`, `E_RECOVERY_CODE`, `E_PROFILE`, `E_FILE`, `E_KEY_WRAP` | files |
| `profile-add-recovery` | `code`: a new code for an offline profile, the account recovery code for an account profile | `recovery added` | `E_LOCKED`, `E_RECOVERY_CODE`, `E_RECOVERY_MISSING`, `E_ACCOUNT`, `E_KEY_WRAP`, `E_PROFILE`, `E_FILE`; *sync* and `E_SERVER` for an old account profile | files, net |
| `restore` | `password` | `restored: fresh device/peer; remote enrollment is not configured` | `E_BUSY` (unlocked), `E_PROFILE`, `E_FILE`, `E_RESTORE_REQUIRED`, `E_UNLOCK`, `E_BACKEND`, `E_SECRET_SERVICE`, `E_ENTROPY`, `E_FORMAT_RECORD`, `E_FORMAT_OUTDATED`, `E_KEY_WRAP`, `E_MLOCK`, `E_STORE`, `E_MEMORY`, `E_MIGRATION_BACKUP`, `E_PATH` | files, keyring |
| `restore-with-code` | `password` (new), `code` | as `restore` | as `restore`, and `E_WEAK_PASSWORD` | files, keyring |
| `doctor` | `choice`: empty, or `log` to save a diagnostic run | JSON with `agent`, `keyStore`, `agentMemlock`, `migrationBackup`, optional `formatBlock`; unlocked adds `sqlcipher`, `schema`, `journalQueued` and, after `log`, `"log":"saved"` | — | files, keyring, process |
| `doctor-preview` | — | the saved diagnostic run as JSON text | `E_LOCKED`, `E_NOT_FOUND` | store |
| `doctor-deep` | — | `{"status":"unchecked"}` when locked; else `{"status":"checked","modules":{…}}` as described in [the deep doctor report](p3-linux-cli.md#deep-doctor-report) | `E_FILE`, `E_RESTORE_REQUIRED`, `E_ID` | files |

`doctor`, `doctor-preview` and `doctor-deep` ignore a format block and need no
unlock unless stated. `init`, `restore` and `restore-with-code` need no
unlock; `restore` requires a locked agent.

## Account and devices

| Operation | Input | Success body | Errors | Host |
| --- | --- | --- | --- | --- |
| `account-create` | `headless`, `password`, `server`, `ca`, `token` | the account recovery code; the account stays pending until `account-confirm` | `init` errors, `E_SERVER`, *sync*, `E_ACCOUNT_EXISTS`, `E_ACCOUNT` | net, files, keyring |
| `account-join` | as `account-create`, plus `code` | `joined` | `init` errors, `E_RECOVERY_CODE`, `E_SERVER`, *sync*, `E_FORMAT_ENDPOINT`, `E_FORMAT_RECORD`, `E_FORMAT_OUTDATED`, `E_ACCOUNT` | net, files, keyring |
| `account-confirm` | `code` | `confirmed` | `E_NO_ACCOUNT`, `E_RECOVERY_CODE`, `E_ALREADY_CONFIRMED`, `E_KEY_WRAP`, `E_SERVER`, *sync*, `E_ACCOUNT_CONFLICT`, `E_ACCOUNT`, `E_FILE`, *format*, `E_NOT_CONFIRMED`, `E_RELOCK` | net |
| `account-takeover` | `token` | `confirmed` | `E_NO_ACCOUNT`, `E_BINDING_REQUIRED`, `E_ACCOUNT`, `E_SERVER`, `E_CLOCK`, *sync*, `E_ENTROPY`, `E_FILE` | net, files |
| `account-link` | `password`, `server`, `ca`, `token`, optional `code` of an existing account | the new account recovery code, or `prepared` when joining an existing account | `E_PROFILE`, `E_RESTORE_REQUIRED`, `E_UNLOCK`, `E_BACKEND`, `E_SECRET_SERVICE`, `E_MLOCK`, `E_FORMAT_RECORD`, `E_FORMAT_OUTDATED`, `E_ACCOUNT_EXISTS`, `E_ACCOUNT`, `E_ACCOUNT_CONFLICT`, `E_SERVER`, *sync*, `E_RESTORE_SAME_ACCOUNT`, `E_RECOVERY_CODE`, `E_STORE`, `E_MEMORY`, `E_FILE`, `E_PATH`, `E_PERMISSIONS` | net, files, keyring |
| `account-link-confirm` | `password`, `code` | `linked` | `account-link` errors, `E_LINK_CLEANUP`, `E_MEDIA`, `E_DOCUMENT`, `E_RECOVERY_MISSING`, `E_BINDING`, *format* | net, files, keyring |
| `devices` | — | array of `{"id","status","lastSeenAt","stale","key","this"}` with optional `rotation` (`pending`, `completed` or `unverified`) | *account*, *sync*, `E_KEY_WRAP`, `E_ENTROPY`, `E_FILE`, `E_PROTOCOL` | net |
| `revoke` | `id`: device UUID | `{"keyVersion","devices","skipped","won"}` | *account*, *format*, *sync*, `E_DEVICE_ID`, `E_REVOKE_SELF`, `E_RECOVERY_KEY`, `E_KEY_MISSING`, `E_KEY_WRAP`, `E_STORE` | net |
| `rotate` | — | as `revoke` | as `revoke`, without `E_DEVICE_ID` and `E_REVOKE_SELF` | net |
| `journal-enable`, `journal-disable` | — | `enabled`, `disabled` | `E_NO_ACCOUNT`, `E_STORE`, `E_PATH`; enable also the tags module rebuild errors | store, net |

`account-create` and `account-join` need no unlock. `account-link` locks the
agent first and unlocks the linked profile with the password.

## Sync and reviews

| Operation | Input | Success body | Errors | Host |
| --- | --- | --- | --- | --- |
| `sync` | `choice`: empty or `contacts` (the agent itself rewrites `scheduled-sync` into `sync` with `scheduled` or `scheduled-contacts`; clients send `scheduled-sync`); optional descriptor of the open sync lock file | `running` when another sync holds the lock; else the summary object, or `{"main":summary,"modules":{<module>:summary}}` when a module synced | *account*, *format*, *sync*, `E_CRYPTO`, `E_STORE`, `E_MIGRATION_BACKUP`, `E_WAITING_LIMIT`, `E_KEY_MISSING`, `E_RECOVERY_KEY`, `E_RESTORE_REQUIRED`, `E_MEDIA`, `E_MODULES_UNSUPPORTED`, `E_MODULE_SYNC`, *module*, `E_ACCOUNT`, `E_ENTROPY`, `E_PROTOCOL` | net, files, fd |
| `scheduled-sync` | as `sync` | `waiting` when locked, without an account or before the retry time; otherwise as `sync` | as `sync` | net, files, fd |
| `notices` | — | array of `{"source","copy","oldEpoch","newEpoch","reason"}` | `E_STORE`, `E_PROTOCOL` | store |
| `sync-waiting` | — | `{"records":n,"byReason":{"<reason number>":n}}` | `E_STORE` | store |
| `abandon-waiting` | `id` | empty | `E_ID`, `E_STORE` | store |
| `sync-reviews` | — | array of `{"source","revision","sequence","purge"}`; `sequence` is a decimal string above 2^53−1 | `E_STORE`, `E_PROTOCOL` | store |
| `resolve-sync-review` | `id`, `revision`, `sequence`, `choice`: `accept-remote`, `keep-copy` or `keep-copy-without-unreadable` | `{"copy","missingAttachments","omittedAttachments":[{"id","reason"}],"followersDeferred"}` | `E_ID`, `E_PROTOCOL`, `E_STALE_REVISION`, `E_CRYPTO`, `E_MEDIA`, `E_STORE`, `E_PATH`, `E_PERMISSIONS` | store, files |

The summary keys are `unverifiedRevocations` (only when not empty), `pushed`,
`duplicates`, `rejected`, `held`, `mediaHeld`, `forgets`, `forgetsWaiting`,
`received`, `applied`, `quarantined`, `parked`, `resets`, `compacted`,
`purged`, `mediaUploaded`, `mediaReleased`, `needsReview`, `notices`, `cursor`
and `pendingDependencies`. A notice reason is null or one of `MissingBase`,
`UnavailableBase`, `MetadataNeedsReview`, `ConflictingText`, `DeletedTarget`,
`ResourceLimit`, `Unverified`, `Unapplied` and `AttachmentsNotCopied`.

## Journal

A record lookup can fail with `E_ID`, `E_STORE`, `E_NOT_FOUND` or
`E_DOCUMENT` (unreadable record kind). A mutation that reads the host clock
can return `E_CLOCK` before committing. This includes `resolve-sync-review`.
Creating an ID can return `E_ENTROPY`. These are socket errors; the
[error codes](#error-codes) section describes CLI translation.

For `calendar` and `trash-list`, parse the page JSON, resolve its tag if
present, then validate the remaining page arguments. For `purge`, check
the revision and deletion flag, open the media directory, read attachment
metadata, register the files, then commit the purge. A local profile
discards its retired files after commit.

| Operation | Input | Success body | Errors | Host |
| --- | --- | --- | --- | --- |
| `add` | `body` Markdown, `date`, optional `parent`, optional tag name in `choice` | the new ID | `E_ENTROPY`, `E_CLOCK`, `E_DATE`, `E_DOCUMENT`, `E_ID`, `E_NOT_FOUND`, `E_DELETED`, `E_USAGE` (tag name), `E_QUEUE_FULL`, *module*, `E_STORE` | store, files |
| `begin-new` | optional `parent` | empty | `E_PROFILE_CONFIRM_REQUIRED`, parent errors as `add` | store |
| `revision` | `id` | empty; the reply's `revision` is set | `E_ID`, `E_NOT_FOUND`, `E_STORE` | store |
| `show` | `id` | the Markdown; `revision` set | `E_ID`, `E_NOT_FOUND`, `E_STORE`, `E_ENCRYPTED_ONLY` | store |
| `view` | `id` | the Markdown, then one line `[<module>/<ID>: active\|trashed\|purged\|unknown]` per internal link; `revision` set | `E_ID`, `E_NOT_FOUND`, `E_STORE`, *module* | files |
| `show-json` | `id`; `choice`: comma-separated fields, of which `text` and `backlinks` matter | `{"id","revision","date","deleted","needsReview"}`, optional `copyOf` and `copyOfRevision`, `backlinks` (objects with `id` and optional `state`, when requested or not empty), `text` (when requested) | `E_ID`, `E_NOT_FOUND`, `E_STORE`, `E_DOCUMENT`, `E_ENCRYPTED_ONLY`, *module*, `E_RESTORE_REQUIRED` | files |
| `begin-edit` | `id` | the Markdown; `revision` set | `E_ID`, `E_NOT_FOUND`, `E_ENCRYPTED_ONLY`, `E_DELETED`, `E_DOCUMENT`, `E_STORE` | store |
| `edit` | `id`, `revision`, `body` (whole Markdown) | `saved` or `unchanged` | revision check, `E_ENCRYPTED_ONLY`, `E_DOCUMENT`, `E_STORE` | store |
| `edit-replace` | `id`, `revision`, `body` `{"find","replace"}` | `saved` | revision check, `E_ENCRYPTED_ONLY`, `E_USAGE`, `E_FIND_MATCH`, `E_DOCUMENT`, `E_STORE` | store |
| `edit-date` | `id`, `revision`, `date` | `saved` or `unchanged` | revision check, `E_DATE`, `E_DOCUMENT`, `E_STORE` | store |
| `move` | `id`, `revision`, `parent` (absent for the root) | `saved` or `unchanged` | revision check, parent errors as `add`, `E_PARENT_CYCLE`, `E_DOCUMENT`, `E_STORE` | store |
| `rm` | `id`, `revision` | `saved` | revision check without `E_DELETED`, `E_DOCUMENT`, `E_STORE` | store |
| `forget` | `id`, `revision` | `forget-pending` with an account, `forgotten` without | revision check, `E_ACCOUNT`, `E_RELOCK`, `E_FORGET_UNSEEN`, `E_STORE`, `E_MIGRATION_BACKUP` | store, files |
| `purge`, `purge-discard-unapplied` | `id`, `revision` of a record in trash | `purged` | revision check, `E_NOT_DELETED`, `E_DOCUMENT`, `E_PATH`, `E_PERMISSIONS`, `E_MEDIA`, `E_FILE`, `E_EXISTS`, `E_PURGE_UNSEEN`, `E_STORE`, `E_MIGRATION_BACKUP` | store, files |
| `calendar` | page request | page of journal rows | `E_USAGE`, `E_ID`, `E_STORE`, `E_DOCUMENT`, *module* (tag filter) | store |
| `list` | — | array of all dated journal rows (legacy: the CLI sends `calendar`) | `E_STORE` (over 10,000 rows), `E_DOCUMENT`, `E_PROTOCOL` | store |
| `search` | `body`; `choice`: empty for words, `query` for [the query language](search-query-v1.md) | `{"ids":[…]}` | `E_USAGE`, `E_QUERY`, `E_STORE`, *module* (tag terms) | store |
| `trash-list` | page request without `tree` and `parent` | page of journal rows with `deleted:true` and, for an account profile without a pending review, `purgeEligibleAt` | as `calendar` | store |
| `trash-revision` | `id` | empty; `revision` set | `E_ID`, `E_STORE`, `E_PURGED`, `E_NOT_FOUND` | store |
| `trash-restore` | `id`, `revision` | `restored` (also for a record not in trash) | `E_ID`, `E_PURGED`, `E_NOT_FOUND`, `E_STALE_REVISION`, `E_TRASH_REVIEW_REQUIRED`, `E_TRASH_ENTRY_REVIEW_REQUIRED`, `E_DOCUMENT`, `E_STORE` | store |

`revision`, `trash-revision`, `begin-new` and `begin-edit` exist so that a
client reads the current revision before it writes.

## Attachments

`module` is empty for the journal or `finance`; any other value is
`E_PROTOCOL`. These operations do not pass a format block. Every write checks
the record's revision and refuses a record in trash.

| Operation | Input | Success body | Errors | Host |
| --- | --- | --- | --- | --- |
| `attachment-revision` | `id` | empty; `revision` set | `E_ID`, `E_NOT_FOUND`, `E_STORE`, *module* | store |
| `attachment-list` | `id` | array of `{"id","mime","size","createdAt","caption","deleted","review","local"}` with optional `fileName`; `revision` set | `E_ENCRYPTED_ONLY`, `E_ATTACHMENT`, `E_NOT_FOUND`, `E_REVIEW_REQUIRED`, `E_REVIEW`, `E_LIMIT`, `E_DOCUMENT` | files |
| `attachment-add` | `id`, `revision`, `body` file name, `mime`; descriptor of a readable regular file | the new attachment ID | revision check, `E_FILE`, `E_LIMIT`, `E_INPUT`, `E_INPUT_CHANGED`, `E_CRYPTO`, `E_MEDIA`, `E_ATTACHMENT`, `E_STORE`, `E_ENTROPY`, `E_PROTOCOL` | fd, files |
| `attachment-get` | `id`, `attachment`; descriptor of an empty unlinked file | `saved` | `E_ENCRYPTED_ONLY`, `E_ID`, `E_NOT_FOUND`, `E_DELETED`, `E_MEDIA_MISSING`, `E_NO_ACCOUNT`, `E_SERVER`, `E_CRYPTO`, *sync*, `E_OUTPUT`, `E_MEDIA`, `E_FILE`, `E_PROTOCOL` | fd, files, net |
| `attachment-caption` | `id`, `revision`, `attachment`, `body` caption | `saved` | revision check, `E_ID`, `E_ATTACHMENT`, `E_NOT_FOUND`, `E_STORE` | store |
| `attachment-remove`, `attachment-restore` | `id`, `revision`, `attachment` | `saved` | revision check, `E_ID`, `E_ATTACHMENT`, `E_NOT_FOUND`, `E_REVIEW_REQUIRED` (restore), `E_STORE` | store |
| `attachment-review` | `id`, `revision`, `attachment`, `choice`: `keep-deleted` or `restore` | `saved` | revision check, `E_ID`, `E_REVIEW`, `E_COMMAND` (bad choice), `E_STORE` | store |

## Tags

One operation, `tags`. `choice` holds the command as JSON; `body` holds the
name for `Create` and `Rename`. Reads of an absent module return an empty
result. A write needs a confirmed profile (`E_PROFILE_CONFIRM_REQUIRED`).

| Command in `choice` | Success body | Errors |
| --- | --- | --- |
| `"Enable"` | `{"enabled":true}` | *module*, module rebuild errors |
| `"Disable"` | `{"enabled":false}` | `E_MODULE_REQUIRED` while the journal or finance depends on tags |
| `{"List":{"limit":1–200,"cursor":ID\|null}}` | `{"items":[tag],"nextCursor":ID\|null}` | `E_USAGE`, `E_ID` |
| `{"Show":{"id"}}` | tag | `E_ID` |
| `{"Create":{"parent":ID\|null}}` | tag; an existing name returns that tag | `E_USAGE`, `E_NOT_FOUND`, `E_QUEUE_FULL` |
| `{"Rename":{"id"}}` | tag | `E_NOT_FOUND`, `E_USAGE`, `E_TAG_NAME_TAKEN` |
| `{"Move":{"id","parent":ID\|null}}` | tag | `E_NOT_FOUND`, `E_TAG_CYCLE` |
| `{"Delete":{"id"}}` | tag | `E_NOT_FOUND` |
| `{"Purge":{"id","yes":true}}` | `{"id","purged":true}` | `E_USAGE`, `E_NOT_FOUND`, `E_NOT_DELETED`, `E_MIGRATION_BACKUP` |

A tag is `{"id","name","aliasOf","parent","status":"available"}` or
`{"id","name":null,"status":"unknown"}`. Creating a tag can return `E_ENTROPY`. Create, delete and purge can return
`E_CLOCK`. All commands can also fail with `E_STORE`, `E_DOCUMENT` and *module*. Host: files; `Enable` can need net.

## Contacts and finance

`contacts` takes its command as JSON in `choice` and the value of `Create` and
`Set` in `body`. `finance` takes its command as JSON in `body`. Both need the
module enabled (`E_NOT_FOUND`), use `date` (an exact day) for new records and
`show_sensitive` for reads. Under a format block only `List` and `Show` pass.
Host: files; `Enable` can need net.

| Operation and command | Success body | Errors |
| --- | --- | --- |
| `contacts` `"Enable"`, `"Disable"` | `{"enabled":true\|false}` | *module* |
| `contacts` `"Create"` (`body` name), `{"Show":{"id"}}`, `{"Link":{"id","target"}}`, `{"Unlink":{"id","target"}}`, `{"Delete":{"id"}}`, `{"Set":{"id","field"}}` (`body` value; field `name`, `email` or `phone`), `{"Resolve":{"id","field","heads","choose"}}` | contact | `E_CLOCK`, `E_ENTROPY`, `E_USAGE`, `E_ID`, `E_NOT_FOUND`, `E_ENCRYPTED_ONLY`, `E_DELETED`, `E_DOCUMENT`, `E_CONFLICT`, `E_STORE`, *module* |
| `contacts` `{"List":page request}` | page of rows `{"id","date","revision","deleted","needsReview"}` | `E_USAGE`, `E_ID`, `E_ENCRYPTED_ONLY`, `E_DOCUMENT`, `E_STORE`, *module* |
| `contacts-restore-revision` with `{"Restore":{"id"}}` | empty; `revision` set | `E_PROTOCOL`, `E_ID`, `E_NOT_FOUND`, `E_PURGED` |
| `contacts` `{"Restore":{"id"}}` with `revision` | `{"id","deleted":false}` | `E_STALE_REVISION`, `E_PURGED`, `E_TRASH_REVIEW_REQUIRED`, `E_TRASH_ENTRY_REVIEW_REQUIRED`, `E_STORE` |
| `finance` `"Enable"`, `"Disable"` | `{"enabled":true\|false}` | *module* |
| `finance` `{"Account":{"name","currency","scale"}}`, `{"Income":{"account","amount"}}`, `{"Expense":{"account","amount"}}`, `{"Transfer":{"from","to","amount"}}`, `{"Show":{"id"}}`, `{"Correct":{"id","value","base"}}`, `{"Resolve":{"id","choose","heads"}}` (optional tag name in `choice`) | finance record | `E_CLOCK`, `E_ENTROPY`, `E_USAGE`, `E_ID`, `E_NOT_FOUND`, `E_ENCRYPTED_ONLY`, `E_DOCUMENT`, `E_FINANCE`, `E_CURRENCY`, `E_MONEY`, `E_CONFLICT`, `E_QUEUE_FULL`, `E_STORE`, *module* |
| `finance` `{"Balance":{"account"}}` | `{"account","balance","currency","scale"}` | as above |
| `finance` `{"List":page request}` | page of rows `{"id","date","revision","deleted","needsReview"}` | `E_USAGE`, `E_ID`, `E_ENCRYPTED_ONLY`, `E_DOCUMENT`, `E_FINANCE`, `E_MONEY`, `E_STORE`, *module* |

A contact is `{"id","deleted":false,"fields":{<field>:{<version ID>:value}},"links":{<ID>:state},"needsReview"}`
with optional `hiddenSensitive`, or `{"id","deleted":true,"needsReview":false}`.
A link state is `available`, `missing`, `denied` or `deleted`. A finance
record is `{"id","date","revision","header","value","heads":[{"id","value"}],"agreedVersion","needsReview"}`
with optional `hiddenSensitive`. `balance` is a decimal string. Module pages
accept only exact days for `since` and `until` and no `undated`, `tree` or
`parent`.

For a conflict resolution, `choose` must identify a current head and the
request must cover all current heads. Contacts reject duplicate IDs. Finance
treats the supplied IDs as a set, so repeats do not change the choice.

## Modules

| Operation | Input | Success body | Errors | Host |
| --- | --- | --- | --- | --- |
| `modules-release` | `choice`: `list`, `sizes`, `all`, `selected` or `sync-one`; `body`: JSON array of module labels (empty for the first three, exactly one for `sync-one`) | `{<module>:{"status":"ready"\|"released"\|"skipped"}}` with optional `reason` (`unsent_changes`, `not_disabled_here` or an error code) and, for `sizes`, `localBytes` | `E_PROTOCOL`, `E_NOT_FOUND`, *format*, *account*, *sync*, `E_MODULES_UNSUPPORTED`, `E_RESTORE_REQUIRED`, `E_MIGRATION_BACKUP`, `E_MODULE_SYNC`, `E_RELEASE_SELECTION`, `E_RELEASE_MEDIA_PENDING`, `E_RELEASE_PENDING`, `E_RELEASE_PULL`, `E_RELEASE_PROGRESS`, `E_RELEASE_FILE`, `E_RELEASE_RECOVERY`, `E_PATH`, `E_LIMIT` | files, net |

With `all`, `selected` and `sync-one` a failure of one module is reported as
`skipped` with its reason; the others continue.

## Access grants

One operation, `mcp`, with the command as JSON in `body` (`{"op":…}`). Every
command needs a confirmed profile, reads included. Every command can return
`E_CLOCK` when reading the current time. The CLI guide describes
[scoped access](p3-linux-cli.md#scoped-cli-and-mcp-access).

| Command | Input | Success body | Errors |
| --- | --- | --- | --- |
| `grant` | `module` (`journal`, `contacts`, `finance` or `tags`), `tag`, `since`, `until`, `seconds` (1–7,776,000), `tools` (`find`, `read`, `propose_entry`, `propose_edit`) | the grant ID as a JSON string | `E_USAGE`, `E_ID`, `E_STORE`, `E_ENTROPY`, `E_CLOCK` |
| `grants` | — | array of `{"id","module","tag","since","until","expires","tools","revoked"}`; `tools` is a bit set (1 find, 2 read, 4 propose_entry, 8 propose_edit) | `E_STORE` |
| `revoke` | `grant` | `"revoked"` | `E_GRANT` |
| `log` | `grant` or null | array of `{"time","grant","tool","doc","reason","result"}`; `doc` is the document ID, or null when the call named no document | `E_STORE` |
| `proposals` | — | array of pending `{"n","grant","tool","doc","revision","payload","status"}`; `doc` is the document ID | `E_STORE` |
| `preview` | `n` | one pending proposal | `E_PROPOSAL` |
| `accept` | `n` | `"accepted"` | `E_PROPOSAL`, `E_GRANT`, `E_STALE_REVISION`, `E_FIND_MATCH`, `E_DOCUMENT`, `E_USAGE`, `E_STORE`, `E_MIGRATION_BACKUP` |
| `reject` | `n` | `"rejected"` | `E_PROPOSAL` |
| `tools` | `grant`, `session` | `{"session","tools":[…]}` | `E_LOCKED` (the agent was locked since), `E_GRANT` |
| `call` | `grant`, `session`, `tool`, `arguments` (`reason` and, per tool, `query`, `reference`, `mode`, `markdown`, `date`, `find`, `replace`) | `find`: array of `{"reference","date","tags"}`; `read`: the text as a JSON string; a proposal: `{"proposal":n}` | `E_LOCKED`, `E_GRANT`, `E_REASON`, `E_USAGE`, `E_QUERY`, `E_STORE`, `E_DOCUMENT`, `E_FIND_MATCH`, *module* |

Every `call` is written to the access log, including failures. Host: store;
module grants also read files.

## Export and backup

| Operation | Input | Success body | Errors | Host |
| --- | --- | --- | --- | --- |
| `export-json` | `body` `{"attachments","single_file","include_sensitive","filters":{"since","until","tag","module"}}`; descriptor of an empty owner-only directory, or of an empty unlinked file for one file | `saved` | `E_PROTOCOL`, `E_USAGE`, `E_FILE`, `E_OUTPUT`, `E_EXPORT_UNRESOLVED_TAG`, `E_DOCUMENT`, `E_STORE`, *module*, `E_MEDIA_MISSING`, `E_NO_ACCOUNT`, `E_SERVER`, `E_CRYPTO`, *sync*, `E_MEDIA` | fd, files, net |
| `backup-create` | `no_attachments`, `allow_missing`; descriptor of an empty owner-only unlinked file | first `ready`; after the client links the file and sends the JSON value `true`, `{"createdAt","backupId"}` | `E_FILE`, `E_PROTOCOL`, `E_RECOVERY_MISSING`, `E_PROFILE_CONFIRM_REQUIRED`, `E_PROFILE`, `E_BACKUP_PENDING_HISTORY`, `E_PATH`, *module*, `E_BACKUP_SOURCE`, `E_MEDIA_MISSING`, `E_BACKUP_PUBLICATION`, `E_BACKUP_RECEIPT`, `E_IPC` | fd, files |

`export-json` and `backup-create` need an unlocked profile but skip checks 4,
6 and 7. Reading, verifying and restoring a backup run in the CLI without the
agent and are not operations.

## Operations outside the contract

- `test-record-add`, `test-record-add-with-file`, `test-record-open-contact`,
  `test-record-show`, `test-record-edit`, `test-record-disable`,
  `test-record-enable`, `test-record-check-release`,
  `test-record-begin-release` and `test-record-release` serve the synthetic
  `test-record`, `test-record-2` and `test-record-3` modules. They exist to
  test module streams and releases and are not product operations.

## Error codes

The CLI prints the code as the last line of standard error. Its exit status is
2 for `E_USAGE` and `E_QUERY`, 3 for `E_LOCKED`, 4 for `E_SYNC_UNAVAILABLE`, 5
for `E_STALE_REVISION`, `E_CONFLICT`, `E_ACCOUNT_CONFLICT` and
`E_RESTORE_SAME_ACCOUNT`, 6 for `E_SYNC_QUOTA`, and 1 otherwise. The CLI
passes through a fixed list of agent codes; any other agent code reaches the
CLI user as `E_AGENT`. The agent reports `E_SYNC_OFFLINE` to clients as
`E_SYNC_UNAVAILABLE`.

| Code | Meaning |
| --- | --- |
| `E_ACCOUNT` | The account file cannot be read, decrypted or saved. |
| `E_ACCOUNT_CONFLICT` | The account was confirmed or changed elsewhere; read the current state first. |
| `E_ACCOUNT_EXISTS` | The server or the profile already has an account. |
| `E_AGENT` | The CLI did not expect the agent's answer (any agent code the CLI does not pass through). |
| `E_AGENT_UNAVAILABLE` | No agent is running for the profile. |
| `E_ALREADY_CONFIRMED` | The account recovery code is already confirmed. |
| `E_ALREADY_UNLOCKED` | The profile is already unlocked. |
| `E_ATTACHMENT` | The attachment ID or its state is invalid. |
| `E_BACKEND` | The option does not match the profile's key store (headless or Secret Service). |
| `E_BACKUP_AUTH` | The recovery code does not open the backup. |
| `E_BACKUP_BLOB` | An attachment in the backup failed authentication. |
| `E_BACKUP_DOCUMENT` | A document in the backup failed authentication. |
| `E_BACKUP_FORMAT` | The file is not a supported backup. |
| `E_BACKUP_JOURNAL` | The backup's journal cannot be restored. |
| `E_BACKUP_MODULE` | The backup contains a module this version cannot restore. |
| `E_BACKUP_PENDING_HISTORY` | A history change waits for sync; sync before the backup. |
| `E_BACKUP_PUBLICATION` | The backup file was not published. |
| `E_BACKUP_RECEIPT` | The backup was written but its record was not saved. |
| `E_BACKUP_SOURCE` | Profile data could not be read for the backup. |
| `E_BACKUP_WORKER` | The backup worker process failed. |
| `E_BINDING` | The profile's path or file binding does not match. |
| `E_BINDING_REQUIRED` | The device binding needed for a takeover is missing. |
| `E_BUSY` | The profile is in use; lock it first. |
| `E_CA` | The CA file is too large or not UTF-8. |
| `E_CLOCK` | The system clock cannot be read. |
| `E_COMMAND` | Unknown operation or command. |
| `E_CONFIRM` | The command needs a confirmation that was not given (`--yes` or `yes` typed on the terminal). |
| `E_CONFIRM_REQUIRED` | The command needs `--yes`. |
| `E_CONFLICT` | Concurrent change or stale state; read the current state first. |
| `E_CRYPTO` | Authentication or decryption failed. |
| `E_CURRENCY` | Invalid or mismatched currency. |
| `E_DATE` | Invalid journal date. |
| `E_DELETED` | The record is in trash. |
| `E_DEVICE_ID` | Invalid device ID. |
| `E_DOCUMENT` | The document or its input is invalid. |
| `E_EDITOR` | The editor failed or its command is invalid. |
| `E_EDITOR_REQUIRED` | Neither `VISUAL` nor `EDITOR` is set. |
| `E_EDITOR_TMP` | The editor's unlinked temporary file failed. |
| `E_ENCRYPTED_ONLY` | The record cannot be decrypted on this device. |
| `E_ENTROPY` | The system random source failed. |
| `E_EXISTS` | The profile or output path already exists. |
| `E_EXPORT_UNRESOLVED_TAG` | The export filter names a tag that cannot be resolved. |
| `E_FILE` | A file or descriptor is missing, of the wrong kind, or unreadable. |
| `E_FINANCE` | Invalid financial operation. |
| `E_FIND_MATCH` | The find text does not match exactly once. |
| `E_FORGET_UNSEEN` | Forgetting needs this device to have seen the record's history. |
| `E_FORMAT_ENDPOINT` | The server does not publish the account format. |
| `E_FORMAT_OUTDATED` | The account uses a newer format; update this client. |
| `E_FORMAT_RECORD` | The account format record is invalid or missing. |
| `E_GRANT` | Unknown, expired, revoked or out-of-scope grant. |
| `E_HARDEN` | Process hardening failed. |
| `E_HOME` | `HOME` is not set. |
| `E_ID` | Invalid ID or reference. |
| `E_INPUT` | Standard input could not be read. |
| `E_INPUT_CHANGED` | The attachment file changed while it was read. |
| `E_INTERNAL` | Internal error. |
| `E_INTERRUPTED` | Interrupted by a signal. |
| `E_IPC` | Agent socket I/O failed or timed out. |
| `E_KEY_MISSING` | A required key version is missing. |
| `E_KEY_WRAP` | A key could not be wrapped or unwrapped. |
| `E_LIMIT` | Size limit exceeded. |
| `E_LINK_CLEANUP` | Removing the old offline data after linking failed. |
| `E_LOCKED` | The profile is locked. |
| `E_MEDIA` | Media storage or transfer failed. |
| `E_MEDIA_MISSING` | The attachment content is not available. |
| `E_MEMLOCK_LIMIT` | The memlock limit is below 64 MiB. |
| `E_MEMORY` | Memory protection for the store failed. |
| `E_MIGRATION_BACKUP` | The pre-migration copy cannot be read or used. |
| `E_MLOCK` | Locking key memory failed. |
| `E_MODULES_UNSUPPORTED` | The server or this client does not support the module streams. |
| `E_MODULE_COMMAND` | The reference belongs to another module's command. |
| `E_MODULE_RELEASED` | The module was released on this device. |
| `E_MODULE_REQUIRED` | Another module depends on this one. |
| `E_MODULE_SYNC` | A module sync round failed. |
| `E_MONEY` | Invalid amount. |
| `E_NOT_CONFIRMED` | The account recovery code is not confirmed yet. |
| `E_NOT_DELETED` | The record must be in trash first. |
| `E_NOT_FOUND` | Not found, or the module is not enabled. |
| `E_NO_ACCOUNT` | The profile has no account. |
| `E_OUTPUT` | Writing the output failed or the output is not owner-only. |
| `E_PARENT_CYCLE` | The move would make a record its own ancestor. |
| `E_PASSWORD_MISMATCH` | The two passphrases differ. |
| `E_PATH` | Unsafe or invalid path. |
| `E_PEER` | The socket peer is not this user. |
| `E_PERMISSIONS` | A file or directory is not owner-only. |
| `E_PROFILE` | The profile configuration or vault cannot be read. |
| `E_PROFILE_CONFIRM_REQUIRED` | Confirm the recovery code before writing. |
| `E_PROPOSAL` | Unknown or settled proposal. |
| `E_PROTOCOL` | Malformed request or reply, or an option that the operation does not take. |
| `E_PURGED` | The record was purged. |
| `E_PURGE_UNSEEN` | Purging needs this device to have seen the record's history. |
| `E_QUERY` | Invalid search query (the CLI also prints the error kind and byte offset). |
| `E_QUEUE_FULL` | The outgoing queue is full; sync first. |
| `E_REASON` | The access reason is empty, too long or has control characters. |
| `E_RECOVERY_CODE` | Wrong or malformed recovery code. |
| `E_RECOVERY_KEY` | The account recovery key is missing. |
| `E_RECOVERY_MISSING` | No recovery code is set up. |
| `E_RECOVERY_OUTPUT` | The recovery code cannot be shown: no terminal and no valid descriptor. |
| `E_RELEASE_DEVICE_AHEAD` | This device's server progress is ahead of the released module. |
| `E_RELEASE_FILE` | Writing the release state failed. |
| `E_RELEASE_IN_PROGRESS` | A module release is in progress. |
| `E_RELEASE_MEDIA_PENDING` | Media of the module still waits for upload. |
| `E_RELEASE_PENDING` | A release waits to finish. |
| `E_RELEASE_PROGRESS` | The release could not confirm the server progress. |
| `E_RELEASE_PULL` | The release could not pull the module first. |
| `E_RELEASE_RECOVERY` | Recovering an interrupted release failed. |
| `E_RELEASE_SELECTION` | The module is still selected for sync. |
| `E_RELOCK` | Lock and unlock again to use the account. |
| `E_RESTORE_PENDING` | A restore is pending for this profile. |
| `E_RESTORE_PUBLICATION` | The restored profile was not published. |
| `E_RESTORE_REQUIRED` | The local profile must be restored. |
| `E_RESTORE_SAME_ACCOUNT` | A restored profile cannot link to its own account; use a different account. |
| `E_RESTORE_STAGE` | The restore staging area is invalid. |
| `E_REVIEW` | No review of the attachment or, for the Worker, of the record is pending. |
| `E_REVIEW_REQUIRED` | Resolve the attachment review first. |
| `E_REVOKE_SELF` | This device cannot revoke itself this way. |
| `E_SCHEMA` | The store schema is not the expected one (`doctor` field). |
| `E_SECRET_SERVICE` | The Secret Service failed. |
| `E_SERVER` | Invalid server URL or CA, or the connection could not be set up. |
| `E_SIGNAL` | Installing signal handlers failed. |
| `E_SOCKET` | The agent socket is unsafe or unusable. |
| `E_SQLCIPHER` | Store encryption is not active (`doctor` field). |
| `E_SQLITE_ALLOCATOR` | The agent's SQLite allocator could not be installed. |
| `E_STALE_REVISION` | The record changed; read the current state first. |
| `E_STORE` | Local store failure. |
| `E_SYNC_AHEAD` | The server cursor is behind this device. |
| `E_SYNC_AUTH` | The server refused the access token. |
| `E_SYNC_DEVICE` | This device is unknown to the account or was revoked. |
| `E_SYNC_ENVELOPE_LIMIT` | Too many key envelopes. |
| `E_SYNC_OFFLINE` | No connection (reported to clients as `E_SYNC_UNAVAILABLE`). |
| `E_SYNC_PROTOCOL` | Unexpected server response. |
| `E_SYNC_QUOTA` | The account quota is exhausted. |
| `E_SYNC_STREAM_LIMIT` | Too many streams. |
| `E_SYNC_TLS` | The TLS connection failed. |
| `E_SYNC_UNAVAILABLE` | The server is unavailable; try again. |
| `E_TAG_CYCLE` | The move would make a tag its own ancestor. |
| `E_TAG_NAME_TAKEN` | Another tag already has the name. |
| `E_TIMEOUT` | Invalid timeout. |
| `E_TMPFS` | The runtime directory is not on tmpfs. |
| `E_TOKEN_FILE` | The token file is not owner-only, too large or not printable ASCII. |
| `E_TRASH_ENTRY_REVIEW_REQUIRED` | The record needs a sync review before it can leave trash. |
| `E_TRASH_REVIEW_REQUIRED` | A pending sync review blocks restoring from trash. |
| `E_TTY` | No terminal for the prompt. |
| `E_UNLOCK` | Wrong passphrase or recovery code. |
| `E_USAGE` | Invalid command line or input. |
| `E_UTF8` | The input is not UTF-8. |
| `E_VAULT_LOCATION` | The vault directory is in an unsafe place. |
| `E_WAITING_LIMIT` | Too many changes wait for review. |
| `E_WEAK_PASSWORD` | The passphrase does not meet the policy. |

The agent also prints memory locking diagnostics that start with
`E_MLOCK_RANGE`, `E_MLOCK_SUMMARY`, `E_MLOCK_UNSTABLE`,
`E_MLOCK_VERIFY_DROPPABLE` and `E_MLOCK_VERIFY_UNLOCKED` to its own standard
error. They are not results of an operation.

## CLI output

Two recorded transcripts pin what the CLI prints. Each step records the
arguments, standard input, standard output, standard error and exit status.

- `crates/privatale-cli/tests/output/offline.txt` covers commands that need no
  account: profile, lock and status, journal entries, lists and search, trash,
  attachments, tags, contacts, finance, modules, access grants with an MCP
  session, module release (skipped without an account), export, backup and
  restore, and doctor. Most commands appear in plain and `--json` form, and
  lists also on a terminal. The test
  `offline_command_output_matches_the_recorded_transcript` in
  `crates/privatale-cli/tests/cli.rs` compares it, so CI checks it.
- `crates/privatale-cli/tests/output/account.txt` covers account creation and
  join, devices, sync, pausing the journal, a copy made when a purge meets a
  concurrent edit and its notice, forget with an account, linking an offline
  profile, a refused takeover, key rotation and revocation, against the
  in-memory test server. One-time steps such as creating the account appear in
  one form only; `--json` puts a one-word reply under `result`.
  `bash scripts/check-b32-host.sh --outputs` compares it; CI does not run it.

Random IDs, recovery codes, digests, device IDs, cursors, grant numbers and
times are replaced by names in order of first appearance, so a transcript
still shows which outputs refer to the same object. The test server lists
devices in the order of their random IDs; the recorder puts the calling device
first and marks those rows. Siblings in a tree and rows of a scoped listing
are ordered by random values too, so those steps show one root or one row.

The operations tests prepare a pending sync review and a completed module
release directly in the store. They check the JSON for the non-empty
`sync-reviews` list, successful `resolve-sync-review` and completed
`modules-release`. These cases are outside the CLI transcripts. The account operation test supplies a synthetic device binding and records
the successful `account takeover` result in plain text and JSON. The CLI
transcripts cover the refusal for an enrolled device without a binding.

After an intended change, run the test or the script with
`PRIVATALE_WRITE_OUTPUT=<directory>`, review the new file and replace the
recorded one. A change that alters a transcript is a contract change if it
matches one of the cases under Versioning.

## Worker API v1 and later

The public module is [client.mjs](../../platforms/web/client.mjs). Its
[generated declarations](../../platforms/web/client.d.mts) specify all inputs
and results. Use `await openJournal()`, then `await journal.request(command,
bearer)`. The command discriminant is `op`. A successful reply has
`{ok:true,value,events}`. Failure has `{ok:false,error:{code},events}`.
Read `journal.coreApiVersion` before sending commands. A second tab fails
to open with `E_OTHER_TAB`. Call `close()` to terminate the Worker.

- Create with a password, display the returned recovery code once and use
  `confirm` with the re-entered code. A saved but unconfirmed profile can
  be unlocked to retry confirmation. Use `join` with a code and a new local
  password after eviction. An existing profile is never replaced by join.
- Unlock takes exactly one of password and code. Lock clears the session.
  Network commands require a current bearer for the same origin. The
  Worker supplies the takeover origin and retains no bearer across calls.
  `devices` lists IDs, status, last seen time and staleness. Revoke needs
  explicit confirmation. The boolean `this` identifies the calling device.
  Revoking it returns `E_REVOKE_SELF`. Revocation rotates the account key.
  If interrupted, retry the same revoke. `E_ROTATION_REQUIRED` blocks
  journal access while it is pending. After a new login, `takeover` binds
  the device first and leaves the revocation pending. A confirmed
  `rotate-key` can also rotate independently. Sync returns separate journal
  and tag summaries.
- Use `add`, `show`, `describe`, `begin-edit`, `edit`, `edit-replace`,
  `edit-date`, `move`, `remove`, `trash-restore`, `forget`, `purge` and
  `purge-discard-unapplied` with the journal semantics above. Document writes
  require the revision read by the caller. A null move parent means root.
  `resolve-entry-review` settles a record in trash that has `needsReview`.
  `list`, `calendar`, `trash-list`, `search`, `sync-reviews` and
  `resolve-sync-review` share the journal selectors and cursors. The
  text-only Worker refuses operations requiring media deletion or copying.
- Use `tags`, `tag-create`, `tag-rename`, `tag-move`, `tag-delete`,
  `tag-purge` and `set-tag` for catalogue and membership changes.
  `markdown` returns the safe tree described above.
- IDs are strings. Revisions, sequences, counters and Unix seconds are
  unsigned decimal strings. Ordered list starts are decimal strings. Page limits and Markdown child indexes are
  numbers. Request text uses Unicode scalar values. No secrets are included
  in diagnostics. The recovery code is an intentional result of creation.

From v5 call `journal.request({op:'capabilities'})` before using optional
operations. It returns an array of supported operation names even when locked.
A missing profile confirmation returns `E_PROFILE_CONFIRM_REQUIRED`.
An operation requiring explicit consent returns `E_CONFIRM_REQUIRED`.
After upgrading an existing profile, sync once if `E_FORMAT_CHECK_REQUIRED`
is returned. `E_FORMAT_OUTDATED` requires a newer client. A closed or failed
Worker returns `E_WORKER`. A live locked session returns `E_LOCKED`.

Each version baseline records shared types and operation signatures. Add operations
without changing existing signatures. For incompatible changes increment
the binding and generator version. Run `python3 scripts/web-types.py --generate`
and keep all earlier baselines and hashes.

### Worker API v2 additions

Upload a Blob with attachment-add under a live bearer. The encrypted stream
is committed before the record references it. A small JPEG preview for browser
image uploads travels with the encrypted record. Files without a preview return
E_NOT_FOUND from attachment-preview. Get and preview transfer a WritableStream.
Publish output only after success, discard it on abort. Reads fetch missing
encrypted chunks on demand. media-cache sets the Worker cache budget in bytes
(default 500000000, zero disables it). Upload staging is separate from the cache.

### Worker API v3 additions

backup requires a verified recovery code and writes a v1 archive including encrypted media. export-json requires confirmed=true and emits single-file v1 with attachment metadata and optional filters. Sensitive fields require includeSensitive=true. Both accept a transferable WritableStream with backpressure. Discard partial output on failure (E_BACKUP, E_EXPORT or E_FILE).

### Worker API v4 additions

sync includes contacts and finance alongside journal and tags. contact-create, contact-set, contact-link, contact-unlink, contact-delete, finance-account, finance-posting and finance-correct return the default filtered view. contact-show/list and finance-show/list/balance accept showSensitive (only literal true opts in). contact-resolve and finance-resolve require all current heads and a chosen version. Fields follow the same revision 2 descriptors as native. No existing field is marked sensitive. Dates are supplied by the caller and monetary values are decimal strings.

### Worker API v5 profile operations

In an unlocked session, `profile-status` reports confirmation, pending rotation,
whether the format has been checked and the journal quarantine count.
`change-password` takes `password` and `newPassword` and rewraps the local
profile only. Passwords use exact UTF-8 bytes without normalization. The other
devices, recovery code and records are unchanged. Invalid current credentials
return `E_UNLOCK`. A failed atomic update returns `E_STORE` and keeps the
previous envelope. A successful update returns true.

### Worker API v6 local attachments

`attachment-add` returns the attachment ID after a durable local commit.
The v2 requirement for an active connection no longer applies. A bearer
allows immediate delivery. Network failure leaves the upload available
locally. `upload-status` returns pending document and attachment IDs.
`sync` retries encrypted chunks and commits the blob before publishing
the document. Retry sync after interruptions. A damaged pending chunk
returns `E_MEDIA` and retains the queue. A storage failure before acceptance
leaves the document revision unchanged. Lock may interrupt preparation
with `E_FILE` or cancel queued network work with `E_LOCKED`. Lock also cancels pending
file output. Discard incomplete files on failure.

`profile-status.unsent` counts queued changes across the four streams of an
active, format-compatible profile. A newer unsupported format returns
`E_FORMAT_OUTDATED` and the host reports an unknown count. Pending uploads are reported separately.
A count represents operations, so multiple edits may refer to one document.
The CLI protocol remains v1.

`summaries` returns what a list or a search result shows about up to 200
records, in the order of `ids`: the row of `list`, the creation time in Unix
seconds, the current tags and an `excerpt`. The excerpt is one line with at
most 160 characters of the visible text, without Markdown syntax. It is null
for a record whose text is not disclosed. A tag missing from the catalogue has
the name null. Records in trash are included and missing records are left out.
More than 200 IDs return `E_USAGE`. Take the IDs from `calendar`, `trash-list`,
`search` or `describe`. It is an added operation, so ask `capabilities` first.

`resolve-entry-review` settles a record that one device moved to trash while
another edited it. Such a row has `deleted` and `needsReview` set, and
`trash-restore` refuses it with `E_TRASH_ENTRY_REVIEW_REQUIRED`. The choice
`keep-deleted` leaves the record in trash and `restore` takes it out. The text
keeps the edits either way and the next sync sends the decision. The checks run
in this order: `E_ID`, `E_PROTOCOL` for another choice, `E_PURGED` or
`E_NOT_FOUND`, `E_STALE_REVISION`, `E_TRASH_REVIEW_REQUIRED` while
`sync-reviews` lists the record, and `E_REVIEW` when nothing is pending.
It can also return `E_CLOCK`, `E_DOCUMENT`, `E_QUEUE_FULL` and `E_STORE`.
It is an added operation, so ask `capabilities` first. The CLI has no command
for it.

Before the first request of a command that uses the network, the Worker asks
the enrollment lookup whose session the bearer is. If it is not the profile's
account the command fails with `E_SYNC_ACCOUNT`. Nothing else was sent and this
device was not registered in the other account. The check is repeated after a
renewal. `attachment-add` still accepts the file locally in this case.

A running `sync` gives way to other waiting commands. It stops at its next
network request, the waiting commands run, and it starts again from its recorded
progress. The caller gets one reply at the end with the events of all attempts.
The counters in the result describe the last attempt. Every attempt may
send more requests than the one before without giving way, so constant use
cannot keep a sync from finishing, even when each command adds an entry to send.
The number doubles after an attempt that settled nothing on the server and
otherwise grows by two. A command
can therefore wait for one request or for that number of requests, but not for
the whole synchronization of a large journal. Lock cancels a sync that is
waiting for its turn with `E_LOCKED`.

### Worker failures and host actions

The shared operation codes above also apply to Worker commands. The following
table describes additional conditions and specializations. An error result
does not establish that an earlier remote write was rolled back.

| Code | Meaning and response |
| --- | --- |
| `E_UNSUPPORTED` | Required Worker capabilities are unavailable. Keep existing storage intact. |
| `E_OTHER_TAB` | Another tab holds the journal Web Lock. |
| `E_WORKER` | Closed or failed instance. Reopen and check state before retrying a write. |
| `E_PROFILE_EXISTS` | Create or join would replace an existing profile. |
| `E_PROFILE_CONFIRM_REQUIRED` | Re-enter the recovery code using confirm. |
| `E_ROTATION_REQUIRED` | A pending revocation needs to finish rotating keys. |
| `E_LAYOUT_OUTDATED` | A newer local layout requires a newer client. Preserve the files. |
| `E_FORMAT_CHECK_REQUIRED` | Sync to authenticate the account minimum before proceeding. |
| `E_MISSING_KEY` | A required account key version is unavailable. |
| `E_RECOVERY_RECIPIENT` | Rotation needs an authenticated recovery recipient. |
| `E_SYNC_AUTH` | The bearer is missing or invalid. Renew within the same login session. |
| `E_SYNC_ACCOUNT` | The session belongs to another account than the local profile. Nothing was sent. Sign in with the profile's account. |
| `E_SYNC_NETWORK` | Transient transport failure. Check connectivity. |
| `E_SYNC_PROTOCOL` | Invalid, oversized or unexpected server response. |
| `E_SYNC_QUOTA` | The server rejected a write for lack of space. |
| `E_SYNC_DEVICE` | Device revoked or session binding mismatch. Verify device status. |
| `E_SYNC` | Other synchronization failure. Keep the local store. |
| `E_BACKUP` | The encrypted archive did not complete. Discard partial output. |
| `E_EXPORT` | Plaintext export did not complete. Discard partial output. |
| `E_MEDIA` | Media could not be verified. A subsequent read can fetch a fresh copy. |
| `E_FILE` | The input or output stream failed. |

Recovery codes allow ASCII hexadecimal digits, ASCII spaces and hyphens.
Tabs, line breaks and nonbreaking spaces are rejected. Only display the code
returned by create to its owner. JavaScript strings cannot be reliably wiped.

### Credential bytes and capabilities

Passwords use the exact UTF-8 bytes of the supplied Unicode string, with
no trimming, normalization or case folding. For example, U+00E9 and
U+0065 U+0301 are different passwords. Recovery codes contain 64 ASCII
hex digits in either case. Only ASCII spaces and hyphens are ignored,
including repeated separators at either end. Tabs, line breaks, NBSP
and typographical dashes are invalid. An unknown tag can omit `aliasOf`.
The CLI protocol stays at v1. Check Worker `coreApiVersion` for breaking
changes and query `capabilities` for additive operations before use.

### Worker signatures

The types below are defined in [client.d.mts](../../platforms/web/client.d.mts).
Every request also contains the operation name in `op`.

| Operation | Input | Success value |
| --- | --- | --- |
| `add` | `{date:string,body:string,parent?:string,tags?:string[]}` | `string` |
| `attachment-add` | `Write & {file:Blob,name?:string,mime:string,caption?:string}` | `string` |
| `attachment-get` | `Id & {attachment:string,output:WritableStream<Uint8Array>}` | `true` |
| `attachment-list` | `Id` | `Array<Id & {mime:string,size:Decimal,name:string\|null,caption:string,preview:boolean}>` |
| `attachment-preview` | `Id & {attachment:string,output:WritableStream<Uint8Array>}` | `true` |
| `backup` | `{code:string,output:WritableStream<Uint8Array>}` | `true` |
| `begin-edit` | `Id` | `Text` |
| `calendar` | `{page?:PageRequest}` | `Page<Row>` |
| `capabilities` | `{}` | `string[]` |
| `change-password` | `{password:string,newPassword:string}` | `true` |
| `confirm` | `{code:string}` | `true` |
| `contact-create` | `{name:string,date:string}` | `Contact` |
| `contact-delete` | `Id` | `Contact` |
| `contact-link` | `Id & {target:string}` | `Contact` |
| `contact-list` | `{page?:PageRequest,showSensitive?:boolean}` | `Page<Row & Record<string,unknown>>` |
| `contact-resolve` | `Id & {field:Field,heads:string[],choose:string}` | `Contact` |
| `contact-set` | `Id & {field:Field,value:string}` | `Contact` |
| `contact-show` | `Id & {showSensitive?:boolean}` | `Contact` |
| `contact-unlink` | `Id & {target:string}` | `Contact` |
| `create` | `{password:string}` | `{code:string}` |
| `describe` | `Id` | `Row & {text:string}` |
| `devices` | `{}` | `Device[]` |
| `edit` | `Write & {body:string}` | `string` |
| `edit-date` | `Write & {date:string}` | `string` |
| `edit-replace` | `Write & {patch:{find:string,replace:string}}` | `string` |
| `export-json` | `{confirmed:true,includeSensitive?:boolean,filters?:{since?:string,until?:string,tag?:string,module?:string},output:WritableStream<Uint8Array>}` | `true` |
| `finance-account` | `{name:string,date:string,currency:string,scale:number,tag?:string}` | `Finance` |
| `finance-balance` | `Id & {showSensitive?:boolean}` | `{account:string,currency:string,scale:Decimal,balance?:string,hiddenSensitive?:Decimal}` |
| `finance-correct` | `Id & {base:string,value:string}` | `Finance` |
| `finance-list` | `{page?:PageRequest,showSensitive?:boolean}` | `Page<Row & Record<string,unknown>>` |
| `finance-posting` | `{date:string,debit?:string,credit?:string,amount:string,tag?:string}` | `Finance` |
| `finance-resolve` | `Id & {heads:string[],choose:string}` | `Finance` |
| `finance-show` | `Id & {showSensitive?:boolean}` | `Finance` |
| `forget` | `Write` | `string` |
| `join` | `{code:string, password:string}` | `true` |
| `list` | `{}` | `Row[]` |
| `lock` | `{}` | `true` |
| `markdown` | `{body:string}` | `Tree` |
| `media-cache` | `{bytes:Decimal}` | `true` |
| `move` | `Write & {parent:string\|null}` | `string` |
| `profile-status` | `{}` | `{confirmed:boolean,rotationPending:boolean,formatChecked:boolean,quarantined:Decimal,unsent:Decimal}` |
| `purge` | `Write` | `true` |
| `purge-discard-unapplied` | `Write` | `true` |
| `remove` | `Write` | `true` |
| `resolve-entry-review` | `Write & {choice:"keep-deleted"\|"restore"}` | `true` |
| `resolve-sync-review` | `Write & {sequence:Decimal,choice:"accept-remote"\|"keep-copy"}` | `{copy:string\|null,followersDeferred:boolean}` |
| `revoke` | `{id:string,confirmed:true}` | `true` |
| `rotate-key` | `{confirmed:true}` | `true` |
| `search` | `{query:string,mode?:"query"\|""}` | `{ids:string[]}` |
| `set-tag` | `Write & {tag:string,present:boolean}` | `true` |
| `show` | `Id` | `Text` |
| `status` | `{}` | `"uninitialized" \| "locked" \| "unlocked"` |
| `summaries` | `{ids:string[]}` | `Array<Row & {createdAt:Decimal,excerpt:string\|null,tags:Array<Id & {name:string\|null}>}>` |
| `sync` | `{}` | `{journal:Sync,tags:Sync,contacts:Sync,finance:Sync}` |
| `sync-reviews` | `{}` | `Review[]` |
| `tag-create` | `{name:string,parent?:string}` | `Tag` |
| `tag-delete` | `Id` | `Tag` |
| `tag-move` | `Id & {parent:string\|null}` | `Tag` |
| `tag-purge` | `Id & {confirmed:true}` | `Id & {purged:true}` |
| `tag-rename` | `Id & {name:string}` | `Tag` |
| `tags` | `{limit?:number,cursor?:string}` | `Page<Tag>` |
| `takeover` | `{}` | `true` |
| `trash-list` | `{page?:PageRequest}` | `Page<Row>` |
| `trash-restore` | `Write` | `true` |
| `unlock` | `({password:string,code?:never}\|{code:string,password?:never})` | `true` |
| `upload-status` | `{}` | `Array<Id & {attachment:string,state:'pending'}>` |
<!-- end worker signatures -->
