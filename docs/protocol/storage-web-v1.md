# Browser storage v1

The portable implementation is in `privatale-core/src/web_store.rs`. The
logical layout below is versioned. Browser measurements further down refer
to a separate prototype. The Node binding tests use in-memory SQLite.

The native store is described in [storage-v1.md](storage-v1.md). The browser
store is a second store with the same record formats on the wire
([sync-v1.md](sync-v1.md), [crypto-v1.md](crypto-v1.md)), not a port of the
native one.

## What is stored

The browser keeps only records that the core has already sealed. A copy of
the browser's files shows:

- random identifiers (document, item, envelope, owner and device IDs),
  stream labels and the presence of individual modules;
- the generation and page counts, and which row is the manifest;
- the number of records and the size of each one, rounded up to a padding
  bucket.

It does not show text, titles, dates, tags, file names or keys. Everything the
screens need (the journal list, the calendar, the tree, the trash, the tag
lists and the search index) is built in memory after unlocking and is gone
when the session ends.

A profile contains the owner and device IDs, two PTW1 wraps of a random
wrapping key and a PTI1 marker sealing the first AMK and device secret.
The two inputs are a policy-checked password and the canonical confirmed
recovery code. Each wrap uses independent salts, nonces and context labels,
with the crypto-v1 Argon2id parameters encoded in PTW1 (64 MiB, three
passes). The account recovery envelope on the server is a separate PTR1.
An unlock authenticates the wrap and marker before opening storage.
`Session::run` gates data operations. A new or locked session returns
`E_LOCKED`. Lock drops the indexes and zeroizing key buffers and invalidates
mailbox handles. A binding must never export those buffers or the store.

## Where it lives

- SQLite 3.54.1 compiled to WebAssembly, kept in
  [platforms/web/vendor](../../platforms/web/vendor/README.md).
- The origin private file system, through the SQLite VFS `opfs-sahpool`. This
  VFS needs no cross-origin isolation headers. It works only inside a Worker
  and uses one connection per file.
- The core runs in the same Worker. The page talks to the Worker with
  messages.

## Storage port and layout 3

The Worker stores all streams in one `journal.sqlite3`, keyed by stream
label and record ID. The profile includes the owner, envelope ID and sealed
profile bytes. Password replacement compares and swaps the profile in a
single update. The journal undergoes an integrity check on open. The
prototype timing section below describes a different implementation.
Use the account ID for the journal
and the derived tags stream ID for the tag catalogue. Use the standard
stream item base and account-associated data for wire items.

| Logical table | Key | Value |
| --- | --- | --- |
| profile | active profile | JSON with owner and envelope IDs and serialized profile bytes containing owner, device, password wrap, recovery wrap and sealed marker |
| outgoing | opaque blob ID and part number | encrypted blob-v1 chunk |
| control | stream | unsigned generation, initially zero |
| records | 16 zero bytes | sealed manifest |
| records | nonzero 16-byte document ID | sealed revision, epoch and Loro snapshot |
| records | random nonzero auxiliary row ID | sealed section of the manifest |

`Storage::read` reads one consistent generation and all records.
`commit(expected, updates)` compares the generation and atomically applies
replacements and deletions, including a new manifest, then increments
the generation once. A mismatch or failed transaction leaves all rows
unchanged. Publish projections and change events only after success.
The profile is supplied separately and survives ordinary lock and reload.

All integers in a records row are big endian. A u64 generation and u32
page count precede that many u32 length-prefixed PTI1 pages, each with
at most 512 KiB of plaintext. Derive a local root from AMK 1 via the
crypto-v1 HKDF with stream ID salt and `privatale/storage-web/v1` info.
Use a fresh nonce per page. Authenticate owner, device, row ID, Change
kind, epoch and key version 1. The item ID concatenates generation,
zero-based u32 page number and u32 count. Snapshot plaintext starts
with u64 revision and u64 epoch. Manifest plaintext is UTF-8 JSON
(`Progress`). It holds the layout, peer, session binding, wrapped key
versions, applied and acknowledged cursors, forget requests and retired IDs.
The sealed directory lists the ID and SHA-256 of each sealed auxiliary row
in order within its section. A row holds up to 128 document digests or
compaction counters, or 16 queued pushes, deliveries, waiting items, reviews,
quarantined items, provisional items, upload descriptors or snapshots. The inbox uses ascending
sequence numbers. The manifest authenticates the offsets of the first
outbox and inbox pages. Advancing either queue head leaves subsequent
pages in place. Document digests authenticate the sealed snapshot rows.
Every auxiliary row uses the same generation framing as a snapshot. Missing,
substituted, duplicate and unreferenced rows invalidate the store.

The writer compares sections in memory and reseals changed rows and the
manifest together. Editing a snapshot preserves its digest slot. Removing
an item can shift subsequent slots. The directory and in-memory comparisons
still grow with the number of records. The SQLite port exchanges binary
rows one at a time inside the transaction. The core retains a consistent
snapshot in memory. Each direction admits at most 4,096 queued items and 64 MiB of
ciphertext. Ordinary changes waiting on dependencies have a separate
1,024-item and 64 MiB budget. At capacity the blocked change stays in
the inbox and its cursor does not advance. A complete rollback of the database cannot be detected from the
manifest alone.

The manifest also records the highest authenticated account format floor.
A missing floor on an older device requires synchronization before editing.
Opening layout 1 authenticates the manifest and all referenced snapshots.
Layout 2 additionally verifies every auxiliary row and reads its descending
inbox into sequence order. Both paths import the snapshots and publish
layout 3 and its auxiliary rows in a single generation change. A failed migration keeps the earlier generation,
including its outbox. The synthetic layout 0 fixture lacks a digest list.
Only that path reconstructs it from the authenticated rows.
See [the previous manifest](../../test-vectors/storage-web-v1/layout-0.json).
Layout 0 was never distributed. Unknown layouts, missing records and
invalid frames fail closed. A recognized higher version returns
`E_LAYOUT_OUTDATED`.

The Worker uses a second SQLite file, `media.sqlite3`, for encrypted chunks
and legacy transient staging rows. Plaintext metadata includes opaque blob identifiers,
chunk numbers, ciphertext lengths, access order and the configured byte
budget. On upgrade, the adapter copies and verifies both tables in a media
transaction before retiring the originals in a journal transaction. A
failure leaves the journal usable and the original tables intact. A hit
updates access metadata only. The byte limit applies to cached ciphertext,
excluding staging and database overhead. On open it is capped at half the
estimated free origin quota when available. Both files share the origin
quota. The journal enables SQLite secure_delete. Deleted ciphertext can
still survive in rollback files, backups and underlying storage. Physical
erasure is not guaranteed.

The outgoing table in journal.sqlite3 holds encrypted chunks outside the
evictable cache. Its row keys reveal the opaque blob ID, part index and
ciphertext length. The authenticated descriptor contains document and
attachment IDs, blob ID, total encrypted size and SHA-256 digests of the
stream and each chunk. Commit that descriptor with the document and outbox
after staging all chunks. At authenticated unlock remove unreferenced
staging rows. A crash before local acceptance leaves no published change.
A crash after acceptance permits retry with identical ciphertext. After
remote commit, remove the descriptor before reclaiming its chunks. Losing
an acknowledgement can repeat a request with the same blob ID. No remote
upload begins for a rejected local transaction. Cache eviction never
removes outgoing rows. All streams share the session's exclusive Web Lock.
Opened modules reuse their authenticated state until lock or termination.
Only generation zero with no rows initializes an empty stream.

After origin eviction, authenticate again and use the recovery code to
open the account envelope, provision a fresh device and pull each stream
from zero (including any checkpoint). Only changes previously uploaded
are recoverable. Warn that unsent local work may have been lost. The
cleared store cannot report its count. A failed open of an existing
store must never trigger deletion or automatic re-enrollment.

`sh scripts/check-web-journal.sh` exercises the portable implementation in
Node. It includes a real two-device review and replay after a fresh join.
The browser prototype below used buffered scans and different tables.

## Rules for the browser adapter

These follow from what the probe saw.

1. **One tab owns the store.** The adapter takes a Web Lock before it touches
   the files. A tab that does not get the lock reports that another tab is
   active and opens nothing. When the owning tab closes, a waiting tab got the
   lock and opened the store in about 0.1 s.
2. **A start that fails must not delete the store.** `installOpfsSAHPoolVfs`
   deletes the directory of the store when it fails to start, unless the
   option `preserveOnInitFailure` is set. A start fails, for one, when another
   tab holds the files. In the probe the deletion itself was refused, because
   the other tab still held every file; that is not something to rely on. The
   adapter always sets `preserveOnInitFailure`.
3. **Without the lock the files cannot be opened anyway.** A second tab that
   skipped the lock got `NoModificationAllowedError`, and the first tab's data
   was unchanged.
4. **Default journal settings.** The connection uses the rollback journal
   (`journal_mode=delete`) and `synchronous=2`. The write-ahead log is not
   available with this VFS.
5. **No integrity check on every start.** `pragma integrity_check` on a store
   of 10 000 entries took about 0.2 s. It belongs in a diagnostic command.

## Prototype records

The probe used these tables. Every value is a sealed sync item with the
fields that its authentication covers and that the table key does not give.

| Table | Key | Value |
| --- | --- | --- |
| keys | name | The account key sealed with the password |
| snapshots | document ID | The latest snapshot of the document |
| outbox | document ID, sequence | A change not yet sent |

The probe also writes two tables that are **not part of the store**. They
exist only to measure the alternatives described under Unlocking: a sealed
row for each document with what the lists show, and a sealed copy of each
document's current text.

The probe's database file was about 2.2 times the size of the records in it
(108 MiB for 49 MiB). The table layout and the page size are not tuned.
**Open.**

## Unlocking

1. Read the sealed account key and open it with the password or recovery code.
2. Read the records and open them.
3. Build the lists.

**Decision (2026-12-07):** the lists are built by importing every snapshot.
The store keeps nothing that is derived from a document, so there is nothing
that can disagree with it. The cost is time that grows with the number of
entries: about 0.5 s for 1 000 and 3.1 s for 10 000 on the machine below. The
repository owner accepted that time after seeing the figures; the target
before the measurement was 2 s for 10 000 entries.

The probe measured two alternatives, which were not chosen. All three ways
give the same lists; the alternatives were compared with the chosen one by a
digest over every entry.

| Lists built from | On disk in addition | Read, open and build, 10 000 entries | With a word index |
| --- | --- | --- | --- |
| every snapshot, imported (chosen) | nothing | 3.1 s | 3.8 s |
| a sealed list row for each document | 3 MiB (10 %) | 0.2 s | not built; needs the texts |
| a sealed list row and a sealed text copy | 17 MiB (53 %) | 0.5 s | 1.3 s |

If unlocking has to become faster, the first place to look is the import
itself. Importing a snapshot costs about 0.17 ms for each entry once the code
is warm, of which the document library takes 0.07 ms; the rest is the core's
own checks, which export the document again to measure it. Opening one entry
on demand took 0.3 ms on average.

## What the probe checks

`node scripts/check-browser.mjs --storage` runs these checks in a disposable
Chrome profile with 1 000 synthetic entries. Add `--measure` to time 1 000 and
10 000 entries as well.

- **What was written is read back.** A digest over the ID, date, tags, parent,
  tombstone and text of every entry is the same after unlocking as when the
  entries were written, for each of the three ways above and for reading one
  row for each call. A wrong password is refused.
- **Second tab.** Rules 1 and 3 above, and the second tab reads the same
  entries after it takes over.
- **Writes stopped half way.** The check stops the browser's renderer process
  with `SIGKILL` while the core writes transactions of 500 records, each
  larger than the page cache, so that SQLite has already written pages of the
  open transaction to the file. After a restart every transaction is there as
  a whole or not at all: no transaction has fewer records than it should, no
  record belongs to a transaction later than the stored counter, and
  `pragma integrity_check` reports `ok`. Each invocation runs 5–14 rounds. A passing run observes a leftover journal
  in at least one round and a committed transaction in at least one round.
- **Nothing readable in a copy of the files.** After the browser exits, the
  check copies the whole profile and searches every file for a random word
  that every entry's text and some tags contain, for the password, and for a
  date that every tenth entry has. The word and password must be absent
  throughout the profile. The date must be absent from OPFS. The search does find a
  control file that the check wrote in the clear on purpose, and the database
  header, so it looks in the right place.

## Measurements

Chrome 158.0.8127.107 (headless), Linux 6.17, Intel Core i7-7700K (4 cores,
8 threads, 4.2 GHz), 61 GiB of memory, 2026-12-07. Each figure is the median
of five runs; each run is a new browser process. The operating system's file
cache was warm. Entries are synthetic: 1.3 KiB of text on average, one in
five with a history of edits, one in ten with a change not yet sent.

| | 1 000 entries | 10 000 entries |
| --- | --- | --- |
| Records on disk (snapshots and changes) | 3.2 MiB | 32 MiB |
| Read, open, import every snapshot, build the lists | 0.46 s | 3.1 s |
| of which reading | 0.04 s | 0.34 s |
| of which opening | 0.04 s | 0.22 s |
| of which importing | 0.38 s | 2.6 s |
| of which building the lists | 3 ms | 21 ms |
| Word index over every text | 0.06 s | 0.7 s |
| Password key, Argon2id 64 MiB, t=3 | 0.25 s | 0.24 s |
| Password key, Argon2id 64 MiB, t=4 | 0.30 s | 0.32 s |
| Memory that unlocking adds to the renderer process, at its highest | 108 MiB | 138 MiB |
| Memory of the core (WebAssembly) | 67 MiB | 67 MiB |
| Memory of SQLite (WebAssembly) | 14 MiB | 20 MiB |
| Starting SQLite, the files and the core | 0.1 s | 0.1 s |
| Writing the entries (seal and store) | 0.3 s | 4.5 s |

The core's 67 MiB is the 64 MiB that Argon2id needs once; WebAssembly memory
does not shrink, and the lists, the texts and the word index of 10 000 entries
fit into the space that Argon2id leaves free. The renderer process holds
about 33 MiB of its own before the store is opened. Counting the pages of the
browser program as well, its resident size peaked at 278 MiB.

The renderer increase above is measured relative to the process before unlock.
The absolute peak memory of the Worker alone at 10 000 entries has not been
measured; the original 200 MB Worker target remains unverified.

## Not covered by the browser prototype

- Firefox, Safari and Chrome on Android.
- Loss of power or a crash of the operating system. Stopping the process
  tests SQLite's journal, not what the device has written to disk.
- The browser removing the origin's data, and `navigator.storage.persist()`.
  The headless browser reported that storage was not persistent.
- The real search index. The word index above is a stand-in to size the cost.
- A change of the layout version.
