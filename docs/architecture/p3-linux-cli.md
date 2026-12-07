# Experimental local Linux CLI and key agent

The Linux CLI stores offline records through a separate key agent. Linking an
account enables the [sync client](p4-sync-cli.md). Linux x86_64 is the tested
CLI platform. Native/WASM parity tests cover the shared core.

## Commands

Build the release binary, then run this Bash example from the repository root
with a 64 MiB memlock limit. It writes only synthetic content and removes the
disposable profiles, archive and export on exit.

```bash
(
set -eu
umask 077
sample=$(mktemp -d)
runtime=$(mktemp -d /dev/shm/privatale-guide.XXXXXXXX)
pv() { "${CARGO_TARGET_DIR:-target}/release/privatale" --profile "$profile" --data-dir "$sample/data" --key-dir "$sample/keys" --runtime-dir "$runtime" "$@"; }
cleanup() {
  for profile in sample restored; do pv agent stop >/dev/null 2>&1 || true; done
  rm -rf -- "$sample" "$runtime"
}
trap cleanup EXIT
profile=sample
password='Synthetic-guide-2026!'
code=$(printf '%s\n' "$password" | pv profile init --headless --password-stdin --recovery-code-fd 3 3>&1 >/dev/null)
printf '%s\n' "$password" | pv unlock --password-stdin
printf '%s\n' "$code" | pv profile confirm --code-stdin
printf 'Paper kite\n' | pv add --undated
pv finance enable
pv contacts enable
printf 'Sample person' | pv contacts create
pv export --json "$sample/export" --yes
pv backup create --out "$sample/sample.ptb"
printf '%s\n' "$code" | pv backup info "$sample/sample.ptb" --code-stdin
printf '%s\n' "$code" | pv backup verify "$sample/sample.ptb" --code-stdin
pv doctor --deep
profile=restored
printf '%s\n' "$password" "$code" | pv restore "$sample/sample.ptb" --headless --password-stdin --code-stdin
printf '%s\n' "$password" | pv unlock --password-stdin
pv list --undated
)
```

For a copied profile use `profile restore --code-stdin` while locked. With
a headless profile and `--password-stdin`, supply the new password on the
first line and the original recovery code on the second. Restoring a logical
archive uses the separate `restore FILE` command shown above.

`agent start --timeout-seconds N` chooses an idle lease (1..86400 seconds, default
900); `agent run` is the foreground form. Unlock/profile initialization/restore
auto-start a locked agent if needed. Status/pings do not renew the lease. Keys,
SQLCipher connections and writable state exist **only in the separate agent**,
including initialization/restore. The front-end sends passwords/content, never
receives an AMK/DB key, and prints fixed error codes without payload-bearing
errors, backtraces or paths. Frontend and agent disable core dumps/dumpability.

Passwords are read from `/dev/tty` with echo restored by a guard, or only with
explicit `--password-stdin` on `profile init --headless`, `unlock` and
`profile restore`. There is no password/body argument or secret environment
variable. Password bytes follow the existing raw UTF-8 P1 profile, without
normalization. Headless creation enforces 12 characters, 1024-byte cap and a small
versioned common-password/repeated-character blocklist; this is not a complete
breach-password database. Production/account password management is not added.

## Local paths, OS backend and restore

Defaults are `$XDG_DATA_HOME/privatale` (or `~/.local/share/privatale`), separate
`$XDG_CONFIG_HOME/privatale-keys` (or `~/.config/privatale-keys`), and a private
`$XDG_RUNTIME_DIR/privatale-<uid>` (or `/dev/shm/privatale-<uid>`). Explicit
`--data-dir`, `--key-dir`, `--runtime-dir`, `--profile` support isolated tests.
Directories are private 0700; regular app files/socket 0600. Trusted root/user
ancestors are required; symlinks, unsafe final modes, hardlinked sensitive files,
non-tmpfs runtime, traversal and a key vault inside the clonable data tree refuse.
Same-UID/root compromise and trusted-parent replacement are outside this model.

The Secret Service adapter uses `oo7 0.7.1`'s **explicit encrypted D-Bus service**,
not its auto-fallback high-level keyring API. Default `keyring 4.2.0` was evaluated
but its zbus5/zvariant stack failed mandatory advisory policy; no suppression or
new license exception was added. The configured backend is immutable unless a
future explicit migration is implemented. A missing/locked/unavailable service
reports an error rather than silently downgrading to a password/file backend.

Experimental `profile.json` v1 contains public identities/backend metadata and,
only for headless profiles, the existing P1 PTW1 AMK envelope (64MiB/t3/p1). Its
context is owner/store ID/version. The marker has its own fresh credential ID,
salt/nonce and independent PTW1 context in the external vault. Secret Service
stores AMK+marker in its protected collection instead. The per-store SQLCipher
key is HKDF-SHA256 from AMK, no supplied salt, info
`privatale/linux/sqlcipher/key/v1\0 || owner16 || storeId16`; it is not the
journal/attachment or password key. No frozen P1 wire/vector bytes changed.

The independently protected marker is outside clonable DB/profile settings and
bound to canonical profile path and main DB device/inode. Copying a profile to
another instance does **not** authorize editing with the copied peer. Explicit
`profile restore` (only while agent locked) obtains the legitimate AMK, generates
fresh device/peer/marker/credential identities, retains content and commits new
binding metadata. Interrupted sidecar publication refuses subsequent use until
explicit recovery; it does not silently reset/reuse the old identity. A missing
Secret Service AMK needs real enrollment/recovery, which is not faked locally.
The headless AMK envelope allows password-authorized restore without its old
marker. Full-machine/OS-vault clones and same-inode byte rollback still need
remote authenticated progress checks; this is not universal backup detection.

Long-lived AMK/marker bytes are in mandatory `mlock` anonymous pages with
`MADV_DONTDUMP`, volatile zero-before-unlock/unmap; allocation/lock failure is
fatal to unlock, never a heap fallback. SQLCipher memory-security is verified ON.
Short-lived core/DBus KDF/crypto buffers use their libraries' existing zeroizing
implementations, **not a promise that every transient copy or 64MiB Argon arena
is locked**. No heap, swap, physical RAM, editor backup or backup erasure
certification is made. Normal lock/timeout/stop closes the connection before
wiping key pages; SIGKILL relies on kernel process/page reclamation, not a
fictional Rust Drop execution. Idle input uses an absolute frame deadline so a
slowloris does not indefinitely extend the key lease.

## IPC and external editor

Private Unix sockets verify ownership/type/mode and **SO_PEERCRED UID on both
sides**. One flock lease per physical profile enforces the sole writer, even
while locked. JSON v1 frames are big-endian-u32 length prefixed, deny unknown
fields, cap encoded requests/replies at2MiB and apply connection deadlines.
Request/response buffers containing passwords/content are zeroized when owned
by this layer; arbitrary compiler/upstream copies are not certified erased.
There is no key-export operation. SyncStore is opted in before the first write.
A profile with an account queues each local commit as durable P2
ordered-pending/outbox state. A profile without one queues nothing
(`SyncStore::keep_local`), so the queue caps never stop local work; rows an
earlier version queued are dropped at unlock. No HTTP sync command is stubbed as
success.

`$VISUAL` takes precedence over `$EDITOR`, parsed with shlex without invoking an
implicit shell. The editor is trusted user code and receives **only an inherited
anonymous tmpfs O_TMPFILE descriptor** at `/proc/self/fd/N`, not journal text in
argv/env and not a named disk file. It must read/write that descriptor **in
place**; atomic rename/backup-only editors need a user-configured wrapper and
otherwise fail without a commit. No named plaintext file exists, even if the
frontend is SIGKILLed; a still-running editor may retain its inherited descriptor.
The application cannot prevent trusted editors from intentionally creating their
own swap/backups or exfiltrating input. Do not use such settings for sensitive data.

Before creating the external view the agent checks `encryptedOnly`; pipe-mode
`show` is also plaintext export and refuses that flag. Terminal view is an
explicit reader and escapes terminal control characters, without modifying
stored Markdown. Tombstone removal needs only a revision, not a plaintext export.
The editor result is bounded UTF-8 and version-bound by CAS; failed/nonzero/
interrupted editors, stale revisions, locked agent and oversized/invalid text
never overwrite the original. There is no automatic whole-head conflict copy or
persistent draft-on-error in this minimal CLI: an unsaved/failed external edit
must be retried by the user, not treated as a successful commit. Real-time
parallel local edit merge/recovery UX is not claimed.

Accepted edits use bounded Loro Unicode-scalar diff (`update_markdown`,50ms) in
an atomic staged entry. Unchanged characters are **not** deleted/reinserted as
new user intent; timeout refuses rather than whole-head replacing. A regression
for later history-forgetting copies only the actual inserted A/B, never the
unchanged secret between them. HLC is display-only and is not a register winner.
Budgets256KiB text/1MiB snapshot and10,000-row listing are prototype resource
caps, not new product limits or decoder CPU/RSS/power-loss/load certification.

## Verification

`bash scripts/check-p3.sh` executes mandatory locked-page/nondump/wipe/failure,
UID-policy/kernel credentials, unsafe-path, version/privacy, fresh restore-peer
unit tests, actual headless CLI/agent/editor/timeout/slowloris/kill/restart/copy
scenarios and a **real isolated encrypted Secret Service**. The latter runs
pinned oo7-daemon0.7.1 with its own HOME/XDG data, private Unix broker and synthetic
keyring. It never touches the user's bus/keyring. The broker uses audited root
Cargo.lock (patched bytes), not the upstream standalone busd tool's vulnerable
historical lock. No tool/advisory bypass is used. Separate root audit/deny,
P1/P2/oracles, actual native/WASM and browser regressions remain required.

## Agent-only SQLite allocation isolation

Before its first SQLite call the agent installs `SQLITE_CONFIG_MALLOC` hooks.
Each allocation has exclusive anonymous pages, mandatory `mlock`/`MADV_DONTDUMP`,
and a small aligned header inside those same pages. The payload is 16-byte
aligned; its reported size makes SQLCipher's page-rounded unlock affect only
that allocation. Free wipes the entire mapping before unmapping; failed realloc
leaves the old allocation intact and locked. Late/repeated hook installation
refuses startup. There is no shared-heap fallback or SQLCipher `OMIT_MEMLOCK`.
Core consumers in other processes keep the existing allocator/build settings.
SQLCipher's own overwrite/lock wrapper remains enabled around the new hooks.

This prevents a freed SQLite buffer from unlocking another allocation's pages,
including the private heap holding live codec keys. Five isolated child regressions
exercise real SQLCipher frees, live private-heap sentinels, allocation failure,
realloc, zero-before-unmap, and full paired Store/SyncStore initialization within
a lowered-at-most-8-MiB memlock budget. That last check tests the allocator's
SQLite resource path, not the production process-wide guard or full lifecycle. The old-allocator control actually loses `lo` on
a live SQLite buffer; it does not demonstrate a leaked codec key. Page rounding
costs at least one page per allocation; memlock/map-count exhaustion fails
closed, with no resource-limit increase. Full lifecycle/resource acceptance is
still blocked below, not established by these focused tests.

## Process pinning: droppable RNG state, arenas and concurrent unmapping

glibc's vDSO `getrandom` keeps per-thread state in an anonymous kernel-droppable
mapping (`MAP_DROPPABLE`; smaps `dp`, plus `dd`). The kernel refuses to mlock
such VMAs, and Rust std creates one per thread when seeding `HashMap`. The final
verification therefore accepts exactly one class of unlocked writable VMA:
anonymous, `dp` AND `dd`, totalling at most one page per live thread. Anything
else without `lo` still fails closed. Key material never enters that cache: the
workspace `.cargo/config.toml` selects getrandom's raw-syscall backend on Linux,
the CLI refuses to compile without that cfg, and an isolated regression proves
that getrandom/CLI entropy creates no droppable state on every runner. A
dedicated CI job builds a small C probe and sets
`PRIVATALE_LIBC_ENTROPY_PROBE` to its path. The same detector compares a
baseline process with a separate process that calls libc; using C avoids
Rust runtime RNG calls that could populate glibc’s pooled state first.
The control needs glibc 2.41 or newer and Linux 6.11 or newer with vDSO
getrandom support; older compatibility runners still check the raw path.
(A `RUSTFLAGS` environment variable replaces config rustflags; keep the cfg.)

The agent limits glibc malloc to one arena (`mallopt(M_ARENA_MAX, 1)` during
hardening): helper-thread arenas reserve `PROT_NONE` space and grow it with
`mprotect`, which `MCL_FUTURE` does not lock. Another thread (e.g. the D-Bus
runtime) may unmap or replace a VMA between reading `/proc/self/maps` and
`mlock2`, yielding `ENOMEM`; that restarts the pass from a fresh snapshot, at
most 16 times, then fails closed (also covering a genuine memlock shortfall).
Other errors fail immediately. Diagnostics are fixed codes, errno and sizes
only, never addresses, names or contents.

Because every later allocation is locked, a low `RLIMIT_MEMLOCK` made the agent
abort in the middle of a write: at the common 8 MiB default, already for a
300 KB record. The CLI and the agent therefore refuse to start below 64 MiB
(`E_MEMLOCK_LIMIT`, see the README); startup raises a lower soft limit to 64 MiB only within the unchanged hard limit.

Freed memory must also leave the locked budget. glibc raises its mmap
threshold to the size of a freed mmap'd block (up to 32 MiB) and its trim
threshold to twice that, so later blocks of that size were served from the
heap and stayed there, locked, after free. At 64 MiB a full sync of large
records then failed repeatedly with `E_STORE` while the sampled locked memory
was at 60.5–63.7 MiB; with mostly ~0.5 MB records the checkpoint walk, a new
device and pulling compacted snapshots peaked at 65–70 MiB when run at
128 MiB. That the failures were allocations refused at the limit is inferred
from this comparison, not from a diagnostic in the agent. Hardening therefore
fixes both thresholds at 128 KiB
(`M_MMAP_THRESHOLD`, `M_TRIM_THRESHOLD`): a larger request is eligible for its
own mapping, returned to the kernel on free, whenever the allocator has to
ask the kernel for memory (subject to the mapping limit and to `mmap`
succeeding), and freeing more than 128 KiB at the heap top triggers an attempt
to return it. A child-process regression locks like the agent and checks that
a freed 3 MiB buffer leaves `VmLck`. Measured with the real agent and server
at 64 MiB (2026-11-19, `VmLck` sampled every ~25 ms, so lower bounds; only the
measured sync commands, not every intermediate sync or compaction round):
in two runs, 60 records of ~0.5 MB plus three of ~1.2 MB peak at
36.4–50.6 MiB, 20 records of 1.42 MiB (about 95% of the 1.5 MiB text budget)
at 43.0–55.8 MiB, and 303 records over two checkpoint pages at 36.5–51.8 MiB
(one run; its snapshots are stored as blobs, so the pages hold only small
references). The headroom at the full text budget, for larger bodies,
attachment downloads, checkpoint pages filled with inline snapshots and an
account with more than two checkpoint pages was not measured. A pulled new
record is also no longer decoded twice at once for the dependency check.

## Verification status (implementation not yet accepted)

Acceptance of the local CLI/agent phase still requires the full sequential
regression set and independent review. Do not use these prototypes with real
keys/journals or treat passing focused tests as Linux key-management security
certification. Physical-memory/swap/editor-backup erasure is not claimed.

## Financial prototype

An unlocked, enrolled Linux profile selects the finance stream with
`privatale finance enable`. The first selection on a new device creates an
empty encrypted module. Use `privatale sync` on both devices to exchange
changes. The following example uses synthetic names and amounts. Each
assignment extracts the stable document ID returned by the CLI.

```sh
left=$(privatale --json finance account Cash --currency EUR --scale 2 | jq -r .id)
right=$(privatale --json finance account Savings --currency EUR --scale 2 | jq -r .id)
payment=$(privatale --json finance transfer "$left" "$right" 10 | jq -r .id)
privatale finance balance "$left"
privatale finance balance "$right"
privatale finance show "$payment"
```

The balances in this example are `-10.00` and `10.00`. Amounts use exact
decimal strings with the account's currency and scale. Income credits one
account, expense debits one and transfer links two accounts of the same unit.
The stable posting ID identifies both sides. Balance reads project the
currently agreed values from local records. An account can be negative.

After both devices have the initial transfer, run
`privatale finance correct "$payment" 12 --base "$payment"` on the first
and the same command with amount 15 on the second before syncing.
After exchanging changes, `finance show` returns both proposals in
`heads`, the agreed value `10.00` and `needsReview: true`.
Choose one reviewed version with
`privatale finance resolve "$payment" --choose "$choice" --heads "$first,$second"`.
A stale set of proposals returns `E_CONFLICT`. After syncing, both devices
apply the choice to both balances. The same correction command renames an
account using its current agreed version.

Use `privatale finance list --limit 100` for calendar pages and
`privatale attachment --module finance add "$payment" "$file"` for a receipt.
The corresponding attachment list and get commands operate on the same
module. Explicitly disabling the stream keeps local edits queued.
The synthetic two-agent demonstrations run on Linux with a 64 MiB memlock
allowance, Python 3 and OpenSSL:

```sh
bash scripts/check-b32-host.sh --finance
bash scripts/check-b32-host.sh --finance-bench
```

The first scenario interrupts the sender after the HTTPS server has stored a
batch. The second creates 3,000 income postings and measures the complete
receiver sync round, maximum serialized wire item and sampled locked memory.

## Contact fields

An enrolled Linux profile enables its encrypted contact stream with
`privatale contacts enable`. Name, email and phone values are read from stdin.
In an unlocked synthetic profile:

```sh
id=$(printf '%s' 'Casey Example' | privatale --json contacts create | jq -r .id)
printf '%s' 'casey@example.invalid' | privatale contacts set "$id" email
privatale contacts show "$id"
privatale sync
```

Enable the stream and run sync on a second profile of the same account. Edits
to different fields survive in either arrival order. Each field in `show` maps
version IDs to values. If both profiles edit the same field before syncing,
both proposals remain visible and `needsReview` is true. To select a proposal
after reading both IDs, use
`privatale contacts resolve "$id" email --choose "$choice" --heads "$first,$second"`.
The agent verifies the complete set of current versions before saving the
decision. A sync on the sender and then the receiver distributes that choice.

Run `bash scripts/check-b32-host.sh --contacts` for the synthetic two-profile
scenario, including a killed agent during pull, offline reads after restart,
a stale decision and final convergence.

Build the standalone Linux client with `cargo build --release --locked -p
privatale-cli --bin privatecon`. Use `privatecon account`, `agent`, `unlock`,
`lock`, `status`, `contacts` and `sync` with the same profile options.
Its sync command exchanges account keys and the selected contacts stream.
Profile identity still uses the shared main database. For a directed link
between two synthetic contacts use `privatecon contacts link SOURCE TARGET`.
After sync, `contacts show SOURCE` reports the target ID and its local state.
`contacts unlink SOURCE TARGET` removes the relationship. Deleting the target
keeps the source and its link visible with status `deleted`.
Run `bash scripts/check-b32-host.sh --privatecon` for the standalone demo.

### Create and inspect a backup

With the profile unlocked and its recovery code confirmed, run
`privatale backup create --out journal.ptb`. The destination directory must
support Linux unnamed temporary files. The CLI publishes the completed archive
with owner-only permissions and refuses an existing destination. Attachments are
included by default. Use `--no-attachments` for a documents-only archive or
`--allow-missing` to include every available attachment and record each missing
one in the encrypted manifest. A damaged local attachment stops an ordinary
backup even with `--allow-missing`.

`privatale --json backup info journal.ptb` reads the public version, file size
and code ID. Add `--code-stdin` and supply the recovery code on standard input
to authenticate the archive and read its creation time, modules and item counts.
Inspection works without an open profile. With a recovery code, a separate
process disables core dumps and locks its writable memory before reading
standard input. It requires a memlock budget of at least 64 MiB. The public
header can be read without that budget. While the profile is unlocked,
`privatale --json status` includes the creation time and SHA-256 ID of this
device's last successful archive as `lastBackupAt` and `lastBackupId`. The
receipt is stored in the encrypted vault.

Publication and the vault receipt are separate writes. An interruption before
publication leaves the destination absent. If the process stops after linking
the complete archive but before acknowledging the directory sync, the file may
exist while the vault still shows the previous backup. If the vault cannot
record a confirmed publication, the command reports `E_BACKUP_RECEIPT`.

### Verify an archive and preview a restore

Run `privatale backup verify journal.ptb --code-stdin` with the recovery code
on standard input. The protected process validates each document snapshot,
checks its attachment references against the inventory, and authenticates
each included attachment with its file key and expected plaintext size.
The report lists explicitly omitted blobs by module, document ID and blob ID.
Several references within a document can point to the same blob. Error reports
identify a damaged document or blob without printing its contents.
The `unsupportedModules` field lists labels this CLI cannot restore. For their
documents, verification covers the shared snapshot format and media integrity.

Run `privatale restore journal.ptb --dry-run --code-stdin --profile new` to
perform those checks and preview the named profile. The command checks the
destination and reports the modules and item counts. It works on a machine
without a profile, creates no files, and refuses an occupied destination.
It refuses archives with unsupported modules (`E_BACKUP_MODULE`) and archives
missing the journal inventory (`E_BACKUP_JOURNAL`). An empty journal is valid.
Use `--json` for a machine-readable report.

To restore, drop `--dry-run` and supply the same recovery code. For a profile
using Secret Service, the broker and provider must be available. For a
headless profile, add `--headless` and set a new password at the terminal.
Automation can pass `--headless --password-stdin` and send the new password
on the first line and the recovery code on the second line.

The command writes encrypted databases and authenticated attachment
ciphertext to private staging directories. It publishes only after the
entire archive validates, including the final frame. A retry reconciles an
interrupted staging operation. An existing profile is protected from
replacement. The resulting profile retains the original owner ID and
document IDs, receives fresh device and storage identities, and starts
offline. The original recovery code opens its new recovery envelope.

The result reports the same omitted attachments as the preview. The
documents keep their references to those files. Linking to the original
account is refused with `E_RESTORE_SAME_ACCOUNT`. Linking to another
account uses the usual link flow for offline profiles.

### Journal dates and calendar pages

`add` and `new` default to today. Use `--undated` to leave the date empty, or
`--date` with a year, month, day or inclusive range such as `2005-06/2010`.
`edit ID --date VALUE` changes the date in place. `edit ID --undated` removes
it. Both check the document revision and preserve its ID and Markdown.

`list --since 2005-06 --until 2005-06` includes every entry whose interval
overlaps June 2005. A year begins on January 1 and ends on December 31.
A month ends on its last calendar day. Pages sort by start, end, creation time
and document ID. Pass the returned opaque cursor to fetch the next page.
Full dates retain their original text and JSON fields. Use `list --undated`
or supply `date:none` on standard input to `search --query` to find undated entries. See the [query grammar](search-query-v1.md) for combined text, tag and date filters.

### Journal subentries

Use `add --parent ID` or `new --parent ID` to create a child. Use
`move ID --parent PARENT` to move it, or `move ID --root` to detach it.
A move checks the current revision. A local cycle returns `E_PARENT_CYCLE`
and preserves that revision.

`list --tree` includes dated and undated entries. Each page shows parents
before children, orders siblings by document ID, and resolves ancestors outside the page. Display depth is
limited to 64 levels. `list --parent ID` selects direct children, including
children whose stored parent has since been purged. Combine the two options
to see the displayed parent, stored parent ID (`storedParent`), depth, and parent state in JSON. A trashed or
missing parent leaves its children visible at the root. Restoring the parent
reattaches them. A concurrent cycle is broken for display at the smallest ID.

### References, trash and export

Use a qualified reference such as `journal/docId` to identify a document
within its owner. Markdown destinations use `privatale:module/docId`.
Local link states are active, trashed, purged and unknown. Inspect deleted
entries with `trash list` and recover them with `trash restore ID`. Use
`contacts restore ID` for a deleted contact. See [document references](../protocol/references-v1.md).

The export directory contains plaintext and finishes with `manifest.json`.
Opt into attachment bytes with `--attachments`. The core decoder accepts the
same [JSON Schema](../protocol/export-json-v1.schema.json) and checks record and
file consistency as specified in [export v1](../protocol/export-json-v1.md).
Application metadata preserves its type and value through interchange. See the
[front matter and field mapping](../protocol/storage-v1.md).

Search and backlink indexes have independent versions and rebuild from stored
documents. Before a data migration the store saves a verified database pair
under `.pre-migration`. To recover from that copy, stop the agent, stage the
matching pair and generation files offline, rebind with the recovery code and
verify a logical backup before restoring into a fresh profile. Follow the
[paired recovery procedure](p2-local-state.md#recover-data-from-a-retained-copy).

### JSON fields of status, trash and module views

`privatale --json status` asks the running agent and returns `status` (`locked`
or `unlocked`; `uninitialized` when the profile does not exist yet) and
`migrationBackup`. An unlocked profile adds three fields:

| Field | Meaning |
| --- | --- |
| `recoveryMissing` | `true` when the vault holds no recovery state for this profile, as in a profile created before local recovery codes. `backup create` then answers `E_RECOVERY_MISSING`. Add the state with `profile add-recovery`. It is `false` from `profile init` on, also before `profile confirm`. |
| `lastBackupAt` | Unix time in seconds when this device created its last successful archive, or `null`. |
| `lastBackupId` | The SHA-256 ID of that archive as 64 hexadecimal digits, or `null`. |

`migrationBackup` is `{"present":false,"versions":[]}` without a retained copy.
With one it lists the layout numbers of the copies of the journal and module
stores. If the copy cannot be inspected it is `{"status":"E_MIGRATION_BACKUP"}`.

`trash list --json` rows can carry `purgeEligibleAt`: the Unix time in seconds
from which a sync may purge the entry for good. It appears only in a profile
linked to an account and only while the deletion waits for that time. An entry
that needs review has no such field. The value stays visible after the time
has passed, until a sync purges the entry. On a terminal the same value is
printed as `Purge eligible at Unix time N`.

Contact and finance views hide sensitive fields unless `--show-sensitive` is
given. `hiddenSensitive` then counts what was left out: hidden field versions
in `contacts list` and `contacts show`, hidden amount versions in a finance
record, and `1` in `finance balance` in place of the balance. The field is
absent when nothing was hidden.

### Deep doctor report

`privatale doctor --deep` prints one JSON object and reads data only from an
unlocked profile. Without an agent or with a locked profile it prints
`{"status":"unchecked"}`. Otherwise `status` is `checked` and `modules` has one
object for the journal and for each module store that exists:

```json
{"modules":{"journal":{"checks":{"blobs":0,"blobsNotCached":0,"counts":{},"documents":1,"ids":{},"queued":0},"databases":[{"cipherIntegrityCheck":"ok","database":"state.db","integrityCheck":"ok"},{"cipherIntegrityCheck":"unchecked","database":"mailbox.db","integrityCheck":"ok"}],"status":"ok"}},"status":"checked"}
```

`databases` names each file of the pair. `integrityCheck` and
`cipherIntegrityCheck` are `ok`, `failed`, `search_rebuild` or `unchecked`.
The mailbox is not encrypted as a whole, so its cipher check is `unchecked`.
`search_rebuild` means that only the search index is damaged; the next search
rebuilds it. No SQLite message, path or content appears in the report.

A module's `status` is `ok`, `findings`, `database_failed` (the page checks
failed and the documents were not read), `store_unreadable` or a fixed error
code. `checks` counts the documents read, the attachment references (`blobs`),
the references whose content has not been downloaded yet (`blobsNotCached`)
and the items waiting to be sent (`queued`). `counts` maps each finding to its
number, and `ids` lists up to 16 document or blob IDs for it:

| Finding | Meaning |
| --- | --- |
| `document_scan`, `document_invalid` | The list of documents or one document could not be read. |
| `descriptor_invalid` | A document does not parse as a record of its module. |
| `blob_missing`, `blob_unreadable`, `blob_invalid` | Attachment content is absent, cannot be opened or fails its check. |
| `blob_orphan` | Stored attachment content that no document references. |
| `search_rebuild`, `backlinks_rebuild` | A rebuildable index differs from the documents. |
| `queue_invalid` | The outgoing queue could not be checked. |

### Scoped CLI and MCP access

On an unlocked synthetic profile, issue a short-lived grant for the journal.
Tools are enabled individually. The expiry accepts seconds, minutes, hours or
days, up to 90 days. Narrow a grant with a tag ID and inclusive ISO day bounds.
The following example allows a client to read dated January entries and
propose edits. Add `propose_entry` only when new journal entries are wanted.

```sh
privatale --profile synthetic mcp grant --module journal --since 2026-01-01 --until 2026-01-31 --expires 1h --tools find,read,propose_edit
```

Confirm the disclosure prompt in the terminal. For unattended creation supply
`--yes`. The output is the grant ID. In the MCP client's local stdio server
configuration use the installed executable and the ID just printed. For example:

```json
{"mcpServers":{"journal":{"command":"privatale","args":["--profile","synthetic","mcp","serve","--grant","GRANT_ID"]}}}
```

The client initializes a JSON-RPC session and lists the permitted tools. Every
call supplies a `reason` of up to 300 characters. For example, call `find`
with `{"query":"kite","reason":"Locate the sample entry"}`, then pass the
returned number as `target` to `read` with `mode` set to `full` or `outline`.
A number belongs to its session. An explicit `journal/docId` is also a target.
Trashed, hidden-from-AI and encrypted-only documents are excluded. Module
views use the same sensitive-field policy as restricted CLI reads.

Use `list --grant ID` or `show journal/docId --grant ID` with the reason on
stdin. For `search --grant ID --reason-fd 3`, supply the query on stdin and
the reason on an already-open descriptor 3. Use `mcp log --grant ID` to inspect
accesses. The audit includes the supplied reason, so keep record text out of it.

`propose_edit` takes a target and a unique literal `find` with its `replace`
text. `propose_entry` takes Markdown and an optional date. Both leave the
journal unchanged until you review the proposal with `mcp proposals` and
confirm `mcp accept N`. Concurrent edits invalidate the saved revision.
Use `mcp reject N` to discard the proposal. Direct revision-checked CLI edits
use `edit ID --find --replace --if-revision N` with a JSON object containing
the two strings on stdin. All offsets are Unicode scalar positions.

List grants with `mcp grants`, revoke one with `mcp revoke ID` and lock the
profile to end access for current sessions. The stdio client talks to the
same-user agent over the private Unix socket. A shell process running as the
profile owner can also invoke ordinary CLI commands without a grant. Content
returned to an AI application is subject to that application's handling.

Before linking an offline profile to an account, review its MCP audit history
and accept or reject outstanding proposals. After link confirmation, the new
profile has an empty audit history and proposal list. Previously accepted edits
are in the linked journal. Issue fresh grants for the account profile.
