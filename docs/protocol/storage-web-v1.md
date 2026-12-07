# Browser storage v1 (draft)

This is a draft. It records what a probe in a real browser showed and which
rules follow from it. No table, record layout or number here is a frozen
format yet. Points that are still to be decided are marked **Open**.

The native store is described in [storage-v1.md](storage-v1.md). The browser
store is a second store with the same record formats on the wire
([sync-v1.md](sync-v1.md), [crypto-v1.md](crypto-v1.md)), not a port of the
native one.

## What is stored

The browser keeps only records that the core has already sealed. A copy of
the browser's files shows:

- random identifiers (document, item and device IDs);
- the kind of each record and its counters;
- the number of records and the size of each one, rounded up to a padding
  bucket.

It does not show text, titles, dates, tags, file names or keys. Everything the
screens need (the journal list, the calendar, the tree, the trash, the tag
lists and the search index) is built in memory after unlocking and is gone
when the session ends.

The account key is stored sealed with a key derived from the password
(Argon2id, 64 MiB, the parameters of crypto-v1). The open key exists only in
memory.

## Where it lives

- SQLite 3.54.1 compiled to WebAssembly, kept in
  [platforms/web/vendor](../../platforms/web/vendor/README.md).
- The origin private file system, through the SQLite VFS `opfs-sahpool`. This
  VFS needs no cross-origin isolation headers. It works only inside a Worker
  and allows one connection.
- The core runs in the same Worker. The page talks to the Worker with
  messages.

## Storage port

The core reaches the store through a small port. The host implements it and
never looks inside a record.

| Operation | Meaning |
| --- | --- |
| begin, commit | All writes between the two are applied together or not at all. A write outside a transaction is refused. |
| put(table, key, value) | Stores or replaces one opaque record. |
| get(table, key) | Returns one record, or reports that the key is absent. |
| scan(table, after, limit) | Returns the records that follow `after` in key order, as many as fit in the caller's buffer and at most `limit`. |
| entropy(bytes) | Fills a buffer from the browser's random source. A failure is an error; there is no fallback. |
| now | Milliseconds on a clock that never goes back. |

The port is this small on purpose: tables of opaque records with atomic
writes are enough for a store that keeps nothing readable. Conflict handling,
queues and the lists stay in the core.

`scan` returns many rows for each call. Reading 10 000 snapshots one row for
each call took about three times as long as reading them in buffers of 2 MiB
(980 ms against 335 ms; 11 002 calls against 19).

A port for deleting records and for the size of the store is still missing.
**Open.**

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

## Records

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

Still to be specified: the inbox, the cursors, the version of the layout, and
a record type of its own for records that never leave the device, so that a
record of one table cannot be accepted in another. **Open.**

The probe's database file was about 2.2 times the size of the records in it
(108 MiB for 49 MiB). The table layout and the page size are not tuned.
**Open.**

## Unlocking

1. Read the sealed account key and open it with the password.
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

## Not covered

- Firefox, Safari and Chrome on Android.
- Loss of power or a crash of the operating system. Stopping the process
  tests SQLite's journal, not what the device has written to disk.
- The browser removing the origin's data, and `navigator.storage.persist()`.
  The headless browser reported that storage was not persistent.
- The real search index. The word index above is a stand-in to size the cost.
- A change of the layout version.
