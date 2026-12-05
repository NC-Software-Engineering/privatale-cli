// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 NC Software Engineering
//
// This file is part of privatale-cli.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.
//! Experimental Linux P2 local persistence, not a stable database format.
//!
//! Main SQLCipher state and a separate plaintext SQLite mailbox share one
//! attached-database transaction (DELETE journals, FULL synchronous; never WAL).
//! Only sync-item-v1 ciphertext plus routing headers enter the mailbox. A locked
//! read-only transport can read it without the main key/AMK.
//!
//! Caller supplies a trusted private parent directory, owner/device IDs and a
//! secure-store instance marker. This is not a Keychain/agent implementation.
//! Single editing authority is required: on StaleRevision reload and REAPPLY the
//! user intent, never merge a divergent same-peer branch. No inbox, server ack,
//! cursor-expiration/reset, purge, blob outbox, migration or transport lifecycle.
use crate::{
    documents::{Budget, DocumentId, Entry, Packet, Replica},
    sync_item_v1,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use std::{
    fs::{self, File, OpenOptions},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
};
use zeroize::Zeroizing;
pub mod local_profile;
mod migration;
mod sync;
pub use migration::{discard_migration_backup, migration_backup_version};
pub use sync::*;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Io,
    UnsafePath,
    InvalidIdentity,
    Database,
    WrongOwner,
    WrongMailbox,
    ReleaseInProgress,
    RestoreRequired,
    InvalidSchema,
    /// A pre-migration copy could not be verified, published or removed.
    MigrationBackup,
    StaleRevision,
    CursorRewind,
    WrongEpoch,
    InvalidDocument,
    /// Authenticated typed body requires an unavailable module, schema or rule version.
    UnsupportedBody,
    Crypto,
    EntropyUnavailable,
    CounterExhausted,
    InvalidSequence,
    QueueFull,
    /// An item needs an AMK version the caller has not provided (CONF-13).
    MissingKey,
    /// The document holds an item this device has not applied: one it put
    /// aside for a missing AMK version (KEY-03) or one still waiting in its
    /// inbox. It has not seen everything, so it must not delete the document
    /// for everyone (sync-v1 §5.7).
    Unseen,
}

pub struct StoredEntry {
    pub entry: Entry,
    pub revision: u64,
}
pub struct Commit {
    pub revision: u64,
    pub item_id: [u8; 16],
}
#[derive(Clone)]
pub struct EncryptedItem {
    pub context: sync_item_v1::Context,
    pub ciphertext: Vec<u8>,
}

pub struct Store {
    db: Connection,
    owner: [u8; 16],
    replica: Replica,
    budget: Budget,
    /// No account: a commit queues nothing ([`SyncStore::keep_local`]).
    local: bool,
    migration_expiry: Option<migration::Expiry>,
}

/// No main database key/AMK is accepted by this read-only transport view.
pub struct LockedMailbox {
    db: Connection,
    owner: [u8; 16],
}

#[derive(Clone, PartialEq, Eq)]
struct Identity {
    owner: [u8; 16],
    device: [u8; 16],
    marker: [u8; 32],
    peer: u64,
    pair_id: [u8; 16],
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    State,
    Outbox,
    Cursor,
    Committed,
}

impl Store {
    /// Create a NEW store under an existing trusted parent. No overwrite or
    /// automatic cleanup of partially created paths on error.
    pub fn create(
        dir: &Path,
        key: &[u8; 32],
        owner: [u8; 16],
        device: [u8; 16],
        marker: [u8; 32],
        budget: Budget,
    ) -> Result<Self, Error> {
        Self::create_with(dir, owner, device, marker, budget, |dir| keyed(dir, key))
    }

    fn create_with(
        dir: &Path,
        owner: [u8; 16],
        device: [u8; 16],
        marker: [u8; 32],
        budget: Budget,
        connect: impl FnOnce(&Path) -> Result<Connection, Error>,
    ) -> Result<Self, Error> {
        valid_identity(owner, device, marker)?;
        let peer = new_peer(0)?;
        let mut pair_id = [0; 16];
        getrandom::fill(&mut pair_id).map_err(|_| Error::EntropyUnavailable)?;
        if pair_id == [0; 16] {
            return Err(Error::EntropyUnavailable);
        }
        let parent = dir.parent().ok_or(Error::UnsafePath)?;
        if !dir.is_absolute() {
            return Err(Error::UnsafePath);
        }
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|_| Error::Io)?;
        File::open(parent)
            .and_then(|f| f.sync_all())
            .map_err(|_| Error::Io)?;
        for name in ["state.db", "mailbox.db"] {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(dir.join(name))
                .map_err(|_| Error::Io)?;
        }
        let mut db = connect(dir)?;
        if db
            .query_row("SELECT count(*) FROM sqlite_master", [], |r| {
                r.get::<_, i64>(0)
            })
            .map_err(|_| Error::Database)?
            != 0
        {
            return Err(Error::InvalidSchema);
        }
        attach(&db, dir)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        tx.execute_batch("CREATE TABLE identity (id INTEGER PRIMARY KEY CHECK(id=1),
            owner BLOB NOT NULL CHECK(length(owner)=16), device BLOB NOT NULL CHECK(length(device)=16),
            marker BLOB NOT NULL CHECK(length(marker)=32), peer BLOB NOT NULL CHECK(length(peer)=8),
            pair_id BLOB NOT NULL CHECK(length(pair_id)=16), cursor BLOB NOT NULL CHECK(length(cursor)=8));
            CREATE TABLE documents (id BLOB PRIMARY KEY CHECK(length(id)=16),
            epoch BLOB NOT NULL CHECK(length(epoch)=8), snapshot BLOB NOT NULL,
            revision BLOB NOT NULL CHECK(length(revision)=8)) WITHOUT ROWID;
            CREATE TABLE mailbox.identity (id INTEGER PRIMARY KEY CHECK(id=1),
            owner BLOB NOT NULL CHECK(length(owner)=16), pair_id BLOB NOT NULL CHECK(length(pair_id)=16));
            CREATE TABLE mailbox.outbox (item BLOB PRIMARY KEY CHECK(length(item)=16),
            doc BLOB NOT NULL CHECK(length(doc)=16), device BLOB NOT NULL CHECK(length(device)=16),
            key_version INTEGER NOT NULL CHECK(key_version>0), epoch BLOB NOT NULL CHECK(length(epoch)=8),
            ciphertext BLOB NOT NULL) WITHOUT ROWID;
            PRAGMA main.user_version=1; PRAGMA mailbox.user_version=1;")
            .map_err(|_| Error::Database)?;
        tx.execute(
            "INSERT INTO identity VALUES(1,?1,?2,?3,?4,?5,?6)",
            params![
                owner.as_slice(),
                device.as_slice(),
                marker.as_slice(),
                peer.to_be_bytes().as_slice(),
                pair_id.as_slice(),
                0_u64.to_be_bytes().as_slice()
            ],
        )
        .map_err(|_| Error::Database)?;
        tx.execute(
            "INSERT INTO mailbox.identity VALUES(1,?1,?2)",
            params![owner.as_slice(), pair_id.as_slice()],
        )
        .map_err(|_| Error::Database)?;
        tx.commit().map_err(|_| Error::Database)?;
        File::open(dir)
            .and_then(|f| f.sync_all())
            .map_err(|_| Error::Io)?;
        Ok(Self {
            db,
            owner,
            replica: Replica {
                device_id: device,
                peer_id: peer,
            },
            budget,
            local: false,
            migration_expiry: None,
        })
    }

    pub fn open(
        dir: &Path,
        key: &[u8; 32],
        owner: [u8; 16],
        device: [u8; 16],
        marker: [u8; 32],
        budget: Budget,
    ) -> Result<Self, Error> {
        let mut store = Self::open_for_profile(dir, key, owner, device, marker, budget)?;
        store.finish_profile_open()?;
        Ok(store)
    }

    /// Validate and open this pair. Finish the open only after the embedding
    /// profile has passed its own higher-level validation.
    pub fn open_for_profile(
        dir: &Path,
        key: &[u8; 32],
        owner: [u8; 16],
        device: [u8; 16],
        marker: [u8; 32],
        budget: Budget,
    ) -> Result<Self, Error> {
        valid_identity(owner, device, marker)?;
        let mut db = keyed(dir, key)?;
        let identity = identity(&db)?;
        if identity.owner != owner {
            return Err(Error::WrongOwner);
        }
        if identity.device != device || identity.marker != marker {
            return Err(Error::RestoreRequired);
        }
        attach(&db, dir)?;
        check_mailbox(&db, "mailbox", owner)?;
        check_versions(&db)?;
        check_pair(&db, identity.pair_id)?;
        let migration_expiry = migration::on_open(&mut db, dir, key, &identity)?;
        Ok(Self {
            db,
            owner,
            replica: Replica {
                device_id: device,
                peer_id: identity.peer,
            },
            budget,
            local: false,
            migration_expiry,
        })
    }

    /// Expire a previous migration copy after the profile has opened.
    /// Successful migration itself does not schedule its fresh copy for removal.
    pub fn finish_profile_open(&mut self) -> Result<(), Error> {
        if let Some(expiry) = self.migration_expiry.as_ref() {
            migration::finish_open(&mut self.db, expiry)?;
            self.migration_expiry = None;
        }
        Ok(())
    }

    /// Explicit recovery after a clone/restore signal. The caller must persist
    /// the NEW secure-store marker; losing it makes subsequent open fail closed.
    /// Existing ciphertext and Loro history survive, but NEW operations use a
    /// fresh peer. This does not implement server-sequence/Keychain detection.
    pub fn restore(
        dir: &Path,
        key: &[u8; 32],
        owner: [u8; 16],
        device: [u8; 16],
        new_marker: [u8; 32],
        budget: Budget,
    ) -> Result<Self, Error> {
        valid_identity(owner, device, new_marker)?;
        let mut db = keyed(dir, key)?;
        let old = identity(&db)?;
        if old.owner != owner {
            return Err(Error::WrongOwner);
        }
        if old.marker == new_marker {
            return Err(Error::RestoreRequired);
        }
        attach(&db, dir)?;
        check_mailbox(&db, "mailbox", owner)?;
        check_versions(&db)?;
        check_pair(&db, old.pair_id)?;
        let _ = migration::on_open(&mut db, dir, key, &old)?;
        let peer = new_peer(old.peer)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        check_versions(&tx)?;
        // A second recovery/open cannot overwrite a concurrent recovery marker.
        let changed = tx
            .execute(
                "UPDATE identity SET device=?1,marker=?2,peer=?3 WHERE id=1 AND marker=?4",
                params![
                    device.as_slice(),
                    new_marker.as_slice(),
                    peer.to_be_bytes().as_slice(),
                    old.marker.as_slice()
                ],
            )
            .map_err(|_| Error::Database)?;
        if changed != 1 {
            return Err(Error::RestoreRequired);
        }
        // CONF-10: remember the retired peer. The next server-progress check
        // adopts what the server already holds from this device (written by
        // that peer, which never writes again) instead of flagging it anew.
        sync::note_restored(&tx, old.peer)?;
        tx.commit().map_err(|_| Error::Database)?;
        Ok(Self {
            db,
            owner,
            replica: Replica {
                device_id: device,
                peer_id: peer,
            },
            budget,
            local: false,
            migration_expiry: None,
        })
    }

    pub fn replica(&self) -> Replica {
        self.replica
    }
    pub fn cursor(&self) -> Result<u64, Error> {
        cursor(&self.db)
    }
    /// Enable SQLCipher's zero-on-free memory protection for the local agent.
    /// This supplements, rather than replaces, the caller's locked key storage.
    pub fn protect_memory(&self) -> Result<(), Error> {
        self.db
            .execute_batch("PRAGMA cipher_memory_security=ON;")
            .map_err(|_| Error::Database)?;
        let enabled: String = self
            .db
            .query_row("PRAGMA cipher_memory_security", [], |r| r.get(0))
            .map_err(|_| Error::Database)?;
        if enabled != "1" {
            return Err(Error::InvalidSchema);
        }
        Ok(())
    }

    /// Bounded discovery for the local CLI. Retired IDs are filtered by load;
    /// tombstones remain available for review. This is not a sync enumeration.
    pub fn document_ids(&self, limit: usize) -> Result<Vec<DocumentId>, Error> {
        if limit == 0 || limit > 100_000 {
            return Err(Error::InvalidDocument);
        }
        let mut statement = self
            .db
            .prepare("SELECT id FROM documents ORDER BY id LIMIT ?1")
            .map_err(|_| Error::Database)?;
        let rows = statement
            .query_map([(limit + 1) as i64], |r| r.get::<_, Vec<u8>>(0))
            .map_err(|_| Error::Database)?;
        let mut ids = Vec::new();
        for row in rows {
            let bytes = row.map_err(|_| Error::Database)?;
            ids.push(bytes.try_into().map_err(|_| Error::InvalidSchema)?);
        }
        if ids.len() > limit {
            return Err(Error::InvalidDocument);
        }
        Ok(ids)
    }

    pub fn load(&self, id: DocumentId) -> Result<Option<StoredEntry>, Error> {
        if sync::is_retired(&self.db, id)? {
            return Ok(None);
        }
        let Some((epoch, bytes, revision)) = row(&self.db, id)? else {
            return Ok(None);
        };
        let entry = Entry::from_snapshot(
            &Packet {
                doc_id: id,
                epoch,
                bytes,
            },
            self.replica,
            self.budget,
        )
        .map_err(|_| Error::InvalidDocument)?;
        Ok(Some(StoredEntry { entry, revision }))
    }

    /// Atomically publish local Loro state, an already-sealed outgoing change,
    /// and a caller-verified contiguous owner cursor. No cursor is advanced by a
    /// transport fetch alone. The embedding inbox/apply protocol is not here yet.
    /// Expected None means create; Some(revision) is an optimistic CAS token.
    pub fn commit(
        &mut self,
        entry: &Entry,
        expected: Option<u64>,
        amk: &[u8; 32],
        key_version: u32,
        applied_cursor: u64,
    ) -> Result<Commit, Error> {
        self.commit_staged(
            entry,
            expected,
            &sync::Ring::new(amk, key_version, &Default::default()),
            applied_cursor,
            None,
            |_| {},
        )
    }

    fn commit_staged(
        &mut self,
        entry: &Entry,
        expected: Option<u64>,
        keys: &sync::Ring,
        applied_cursor: u64,
        proposal: Option<i64>,
        mut stage: impl FnMut(Stage),
    ) -> Result<Commit, Error> {
        let key_version = keys.version;
        if entry.replica() != self.replica {
            return Err(Error::InvalidIdentity);
        }
        let snapshot = entry.snapshot().map_err(|_| Error::InvalidDocument)?;
        // Validate caller-owned entries against THIS store's budgets as well.
        Entry::from_snapshot(&snapshot, self.replica, self.budget)
            .map_err(|_| Error::InvalidDocument)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        let current_identity = identity(&tx)?;
        check_versions(&tx)?;
        if current_identity.owner != self.owner
            || current_identity.device != self.replica.device_id
            || current_identity.peer != self.replica.peer_id
        {
            return Err(Error::RestoreRequired);
        }
        check_pair(&tx, current_identity.pair_id)?;
        if sync::is_retired(&tx, entry.id())? {
            return Err(Error::WrongEpoch);
        }
        sync::check_suspect(&tx, self.replica.peer_id)?;
        if sync::enabled(&tx)? && applied_cursor != cursor(&tx)? {
            return Err(Error::InvalidSequence);
        }
        let old = row(&tx, entry.id())?;
        if old.as_ref().map(|(_, _, revision)| *revision) != expected {
            return Err(Error::StaleRevision);
        }
        if applied_cursor < cursor(&tx)? {
            return Err(Error::CursorRewind);
        }
        let old_version = if let Some((epoch, bytes, _)) = old {
            if epoch != entry.epoch() {
                return Err(Error::WrongEpoch);
            }
            let previous = Entry::from_snapshot(
                &Packet {
                    doc_id: entry.id(),
                    epoch,
                    bytes,
                },
                self.replica,
                self.budget,
            )
            .map_err(|_| Error::InvalidDocument)?;
            if !matches!(
                previous.version().partial_cmp(&entry.version()),
                Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
            ) {
                return Err(Error::StaleRevision);
            }
            previous.version()
        } else {
            loro::VersionVector::default()
        };
        let revision = expected
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(Error::CounterExhausted)?;
        let mut item_id = [0; 16];
        getrandom::fill(&mut item_id).map_err(|_| Error::EntropyUnavailable)?;
        if item_id == [0; 16] {
            return Err(Error::EntropyUnavailable);
        }
        let context = sync_item_v1::Context {
            owner_id: self.owner,
            doc_id: entry.id(),
            item_id,
            device_id: self.replica.device_id,
            key_version,
            kind: sync_item_v1::Kind::Change,
            epoch: entry.epoch(),
            covers_up_to_seq: None,
        };
        let enqueue = !self.local && !sync::forget_pending(&tx, entry.id())?;
        let combined = if enqueue {
            sync::fold_paused_changes(&tx, keys, &context, entry, &old_version)?
        } else {
            None
        };
        let changes = match combined {
            Some(packet) => packet,
            None => entry
                .changes_since(&old_version)
                .map_err(|_| Error::InvalidDocument)?,
        };
        let ciphertext = keys.seal(&context, &changes.bytes)?;
        tx.execute("INSERT INTO documents(id,epoch,snapshot,revision) VALUES(?1,?2,?3,?4)
            ON CONFLICT(id) DO UPDATE SET epoch=excluded.epoch,snapshot=excluded.snapshot,revision=excluded.revision",
            params![entry.id().as_slice(), entry.epoch().to_be_bytes().as_slice(), snapshot.bytes,
                revision.to_be_bytes().as_slice()]).map_err(|_| Error::Database)?;
        sync::project_date(&tx, entry)?;
        stage(Stage::State);
        // sync-v1 §5.7: while a forget request waits, the change stays local;
        // the epoch made after the next pull carries its result.
        if enqueue {
            tx.execute(
                "INSERT INTO mailbox.outbox VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    item_id.as_slice(),
                    entry.id().as_slice(),
                    self.replica.device_id.as_slice(),
                    key_version,
                    entry.epoch().to_be_bytes().as_slice(),
                    ciphertext
                ],
            )
            .map_err(|_| Error::Database)?;
            if sync::enabled(&tx)? {
                sync::order(&tx, item_id, None)?;
                sync::check_outbox(&tx)?;
                tx.execute(
                    "INSERT INTO sync_pending VALUES(?1,?2,?3,?4,?5,0)",
                    params![
                        item_id.as_slice(),
                        entry.id().as_slice(),
                        revision.to_be_bytes().as_slice(),
                        entry.epoch().to_be_bytes().as_slice(),
                        &snapshot.bytes
                    ],
                )
                .map_err(|_| Error::Database)?;
            }
        }
        stage(Stage::Outbox);
        tx.execute(
            "UPDATE identity SET cursor=?1 WHERE id=1",
            [applied_cursor.to_be_bytes().as_slice()],
        )
        .map_err(|_| Error::Database)?;
        stage(Stage::Cursor);
        if let Some(n) = proposal {
            let count = tx.execute(
                "UPDATE mcp_proposal SET status='accepted',payload='' WHERE n=?1 AND doc=?2 AND revision IS ?3 AND status='pending'",
                params![n, entry.id(), expected.map(u64::to_be_bytes)],
            ).map_err(|_| Error::Database)?;
            if count != 1 {
                return Err(Error::StaleRevision);
            }
        }
        tx.commit().map_err(|_| Error::Database)?;
        stage(Stage::Committed);
        Ok(Commit { revision, item_id })
    }
}

impl LockedMailbox {
    pub fn open(dir: &Path, owner: [u8; 16]) -> Result<Self, Error> {
        check_paths(dir)?;
        let db = Connection::open_with_flags(
            dir.join("mailbox.db"),
            // Recovery of a hot journal needs write access even though the
            // public transport view exposes no writes. Enable query_only after
            // the first schema read has completed recovery without the main key.
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| Error::Database)?;
        check_mailbox(&db, "main", owner)?;
        db.pragma_update(None, "query_only", true)
            .map_err(|_| Error::Database)?;
        Ok(Self { db, owner })
    }
    pub fn outbox(&self) -> Result<Vec<EncryptedItem>, Error> {
        Ok(self.queued()?.into_iter().map(|q| q.item).collect())
    }
    /// The outbox in the order it was queued, with each `epoch` item's
    /// `baseSeq` (sync-v1 §3) and whether it was ever sent; items queued before
    /// the order was kept come first and count as sent.
    pub fn queued(&self) -> Result<Vec<Queued>, Error> {
        let ordered: bool = self
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='outbox_order')",
                [],
                |r| r.get(0),
            )
            .map_err(|_| Error::Database)?;
        let sql = if ordered {
            "SELECT o.item,o.doc,o.device,o.key_version,o.epoch,o.ciphertext,q.base,coalesce(q.sent,1) FROM outbox o LEFT JOIN outbox_order q ON o.item=q.item ORDER BY q.n IS NOT NULL,q.n,o.item"
        } else {
            "SELECT item,doc,device,key_version,epoch,ciphertext,NULL,1 FROM outbox ORDER BY item"
        };
        let mut stmt = self.db.prepare(sql).map_err(|_| Error::Database)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, u32>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                    r.get::<_, Option<Vec<u8>>>(6)?,
                    r.get::<_, bool>(7)?,
                ))
            })
            .map_err(|_| Error::Database)?;
        let mut result = Vec::new();
        for row in rows {
            let (item, doc, device, version, epoch, ciphertext, base, sent) =
                row.map_err(|_| Error::Database)?;
            if version == 0 || !sync::well_formed(&ciphertext) {
                return Err(Error::InvalidSchema);
            }
            let kind = sync::outbox_kind(&self.db, array(item.clone())?)?;
            let base_seq = base.map(number).transpose()?;
            result.push(Queued {
                item: EncryptedItem {
                    context: sync_item_v1::Context {
                        owner_id: self.owner,
                        doc_id: array(doc)?,
                        item_id: array(item)?,
                        device_id: array(device)?,
                        key_version: version,
                        kind,
                        epoch: number(epoch)?,
                        covers_up_to_seq: None,
                    },
                    ciphertext,
                },
                base_seq,
                sent,
            });
        }
        Ok(result)
    }
}
/// One queued item ([`LockedMailbox::queued`]).
pub struct Queued {
    pub item: EncryptedItem,
    /// `baseSeq` of an `epoch` item (sync-v1 §3).
    pub base_seq: Option<u64>,
    /// It was part of a push request, whatever the answer: an item never sent
    /// was never stored.
    pub sent: bool,
}

fn valid_identity(owner: [u8; 16], device: [u8; 16], marker: [u8; 32]) -> Result<(), Error> {
    if owner == [0; 16] || device == [0; 16] || marker == [0; 32] {
        Err(Error::InvalidIdentity)
    } else {
        Ok(())
    }
}
fn new_peer(old: u64) -> Result<u64, Error> {
    for _ in 0..8 {
        let mut bytes = [0; 8];
        getrandom::fill(&mut bytes).map_err(|_| Error::EntropyUnavailable)?;
        let peer = u64::from_be_bytes(bytes);
        if peer != 0 && peer != old {
            return Ok(peer);
        }
    }
    Err(Error::EntropyUnavailable)
}
mod integrity;
pub use integrity::{DatabaseIntegrity, IntegrityStatus, database_integrity};

fn check_paths(dir: &Path) -> Result<(), Error> {
    if !dir.is_absolute() {
        return Err(Error::UnsafePath);
    }
    let metadata = fs::symlink_metadata(dir).map_err(|_| Error::Io)?;
    if !metadata.is_dir() || metadata.mode() & 0o077 != 0 {
        return Err(Error::UnsafePath);
    }
    for file in ["state.db", "mailbox.db"] {
        let m = fs::symlink_metadata(dir.join(file)).map_err(|_| Error::Io)?;
        if !m.is_file() || m.mode() & 0o077 != 0 {
            return Err(Error::UnsafePath);
        }
    }
    Ok(())
}
fn open_state(dir: &Path) -> Result<Connection, Error> {
    check_paths(dir)?;
    Connection::open_with_flags(
        dir.join("state.db"),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|_| Error::Database)
}
fn keyed(dir: &Path, key: &[u8; 32]) -> Result<Connection, Error> {
    let db = open_state(dir)?;
    set_key(&db, key)?;
    Ok(db)
}
fn set_key(db: &Connection, key: &[u8; 32]) -> Result<(), Error> {
    let mut literal = Zeroizing::new(String::from("x'"));
    for byte in key {
        use std::fmt::Write;
        write!(&mut *literal, "{byte:02x}").map_err(|_| Error::Database)?;
    }
    literal.push('\'');
    db.pragma_update(None, "key", literal.as_str())
        .map_err(|_| Error::Database)?;
    configure_state(db)
}
fn configure_state(db: &Connection) -> Result<(), Error> {
    db.execute_batch(
        "PRAGMA cipher_memory_security=ON; PRAGMA temp_store=MEMORY;
        PRAGMA secure_delete=ON; PRAGMA foreign_keys=ON;",
    )
    .map_err(|_| Error::Database)?;
    // Force key authentication before attaching or changing any database.
    db.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
        r.get::<_, i64>(0)
    })
    .map_err(|_| Error::Database)?;
    db.busy_timeout(std::time::Duration::from_secs(2))
        .map_err(|_| Error::Database)
}
fn attach(db: &Connection, dir: &Path) -> Result<(), Error> {
    let path = dir.join("mailbox.db");
    let path = path.to_str().ok_or(Error::UnsafePath)?;
    db.execute("ATTACH DATABASE ?1 AS mailbox KEY ''", [path])
        .map_err(|_| Error::Database)?;
    db.execute_batch(
        "PRAGMA main.journal_mode=DELETE; PRAGMA mailbox.journal_mode=DELETE;
        PRAGMA main.synchronous=FULL; PRAGMA mailbox.synchronous=FULL;
        PRAGMA mailbox.secure_delete=ON;",
    )
    .map_err(|_| Error::Database)?;
    for schema in ["main", "mailbox"] {
        let mode: String = db
            .query_row(&format!("PRAGMA {schema}.journal_mode"), [], |r| r.get(0))
            .map_err(|_| Error::Database)?;
        let sync: i64 = db
            .query_row(&format!("PRAGMA {schema}.synchronous"), [], |r| r.get(0))
            .map_err(|_| Error::Database)?;
        if mode != "delete" || sync != 2 {
            return Err(Error::InvalidSchema);
        }
    }
    Ok(())
}
/// Layout versions this build reads. Both files start at 1. They move to 2
/// together, in one transaction, when the first received item is kept in
/// `mailbox.waiting`: a build from before that table would read its cursor as
/// "everything up to here is applied" and could make the server delete an
/// item this device has only stored. That build refuses 2.
fn known_schema(version: i64) -> bool {
    (1..=8).contains(&version)
}
fn schema_version(db: &Connection, schema: &str) -> Result<i64, Error> {
    // schema is an internal constant, never a caller-controlled SQL identifier.
    let version: i64 = db
        .query_row(&format!("PRAGMA {schema}.user_version"), [], |r| r.get(0))
        .map_err(|_| Error::Database)?;
    if sync::release_layout(version).is_some() {
        return Err(Error::ReleaseInProgress);
    }
    if !known_schema(version) {
        return Err(Error::InvalidSchema);
    }
    Ok(version)
}
/// The two files are always written together, so their versions agree. Every
/// writing transaction checks this, so a handle opened earlier stops as soon
/// as either file is ahead of it or of the other. Outside a transaction the
/// two reads share one, so a move of both versions is never seen half done.
fn check_versions(db: &Connection) -> Result<(), Error> {
    let read = || -> Result<bool, Error> {
        Ok(schema_version(db, "main")? == schema_version(db, "mailbox")?)
    };
    let same = if db.is_autocommit() {
        let tx = db.unchecked_transaction().map_err(|_| Error::Database)?;
        let same = read()?;
        tx.commit().map_err(|_| Error::Database)?;
        same
    } else {
        read()?
    };
    if !same {
        return Err(Error::InvalidSchema);
    }
    Ok(())
}
fn identity(db: &Connection) -> Result<Identity, Error> {
    schema_version(db, "main")?;
    let (owner, device, marker, peer, pair_id) = db
        .query_row(
            "SELECT owner,device,marker,peer,pair_id FROM identity WHERE id=1",
            [],
            |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                ))
            },
        )
        .map_err(|_| Error::Database)?;
    let (owner, device, marker, peer) =
        (array(owner)?, array(device)?, array(marker)?, number(peer)?);
    valid_identity(owner, device, marker)?;
    if peer == 0 {
        return Err(Error::InvalidIdentity);
    }
    Ok(Identity {
        owner,
        device,
        marker,
        peer,
        pair_id: array(pair_id)?,
    })
}
fn check_mailbox(db: &Connection, schema: &str, owner: [u8; 16]) -> Result<(), Error> {
    schema_version(db, schema)?;
    let stored: Vec<u8> = db
        .query_row(
            &format!("SELECT owner FROM {schema}.identity WHERE id=1"),
            [],
            |r| r.get(0),
        )
        .map_err(|_| Error::Database)?;
    if stored != owner {
        return Err(Error::WrongOwner);
    }
    Ok(())
}
fn check_pair(db: &Connection, expected: [u8; 16]) -> Result<(), Error> {
    let pair: Vec<u8> = db
        .query_row("SELECT pair_id FROM mailbox.identity WHERE id=1", [], |r| {
            r.get(0)
        })
        .map_err(|_| Error::Database)?;
    if pair != expected {
        return Err(Error::WrongMailbox);
    }
    Ok(())
}
fn cursor(db: &Connection) -> Result<u64, Error> {
    number(
        db.query_row("SELECT cursor FROM identity WHERE id=1", [], |r| r.get(0))
            .map_err(|_| Error::Database)?,
    )
}
type DocumentRow = (u64, Vec<u8>, u64);
fn row(db: &Connection, id: DocumentId) -> Result<Option<DocumentRow>, Error> {
    let raw = db
        .query_row(
            "SELECT epoch,snapshot,revision FROM documents WHERE id=?1",
            [id.as_slice()],
            |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            },
        )
        .optional()
        .map_err(|_| Error::Database)?;
    raw.map(|(epoch, bytes, revision)| Ok((number(epoch)?, bytes, number(revision)?)))
        .transpose()
}
fn array<const N: usize>(bytes: Vec<u8>) -> Result<[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::InvalidSchema)
}
fn number(bytes: Vec<u8>) -> Result<u64, Error> {
    Ok(u64::from_be_bytes(array(bytes)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        path::PathBuf,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    const OWNER: [u8; 16] = [11; 16];
    const DEVICE: [u8; 16] = [12; 16];
    const MARKER: [u8; 32] = [13; 32];
    const DB_KEY: [u8; 32] = [14; 32];
    const AMK: [u8; 32] = [15; 32];
    const ID: [u8; 16] = [16; 16];
    const BODY: &str = "Synthetic persistent P2 🦀 content, never real journal data";
    fn budget() -> Budget {
        Budget {
            encoded_bytes: 1_000_000,
            text_bytes: 100_000,
        }
    }
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let mut id = [0; 16];
            getrandom::fill(&mut id).unwrap();
            let name: String = id.iter().map(|b| format!("{b:02x}")).collect();
            let path = std::env::temp_dir().join(format!("privatale-p2-{name}"));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
        fn db(&self) -> PathBuf {
            self.0.join("database")
        }
        fn create(&self) -> Store {
            Store::create(&self.db(), &DB_KEY, OWNER, DEVICE, MARKER, budget()).unwrap()
        }
        fn open(&self) -> Store {
            Store::open(&self.db(), &DB_KEY, OWNER, DEVICE, MARKER, budget()).unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    fn entry(store: &Store) -> Entry {
        Entry::create(ID, 1, store.replica(), budget(), 123, "2026-11-12", BODY).unwrap()
    }

    #[test]
    fn durable_state_outbox_cursor_and_locked_reader_without_keys() {
        let f = Fixture::new();
        let mut store = f.create();
        let mut doc = entry(&store);
        let first = store.commit(&doc, None, &AMK, 1, 5).unwrap();
        assert_eq!(first.revision, 1);
        doc.splice(0, 0, "offline ").unwrap();
        let second = store.commit(&doc, Some(1), &AMK, 1, 9).unwrap();
        assert_eq!(second.revision, 2);
        drop(store);
        let locked = LockedMailbox::open(&f.db(), OWNER).unwrap();
        let items = locked.outbox().unwrap();
        assert_eq!(items.len(), 2);
        let mut assembled: Option<Entry> = None;
        // Item IDs are random, so delivery order need not equal dependency order.
        let mut pending: Vec<_> = items
            .iter()
            .map(|item| Packet {
                doc_id: ID,
                epoch: 1,
                bytes: sync::Ring::new(&AMK, 1, &Default::default())
                    .open(&item.context, &item.ciphertext)
                    .unwrap(),
            })
            .collect();
        for _ in 0..3 {
            pending.retain(|packet| {
                if let Some(e) = assembled.as_mut() {
                    e.apply(packet).is_err()
                } else {
                    match Entry::from_snapshot(
                        packet,
                        Replica {
                            device_id: [99; 16],
                            peer_id: 99,
                        },
                        budget(),
                    ) {
                        Ok(e) => {
                            assembled = Some(e);
                            false
                        }
                        Err(_) => true,
                    }
                }
            });
        }
        assert!(pending.is_empty());
        assert_eq!(assembled.unwrap().markdown(), doc.markdown());
        drop(locked);
        let reopened = f.open();
        let saved = reopened.load(ID).unwrap().unwrap();
        assert_eq!(saved.revision, 2);
        assert_eq!(saved.entry.markdown(), doc.markdown());
        assert_eq!(reopened.cursor().unwrap(), 9);
        assert!(
            fs::read(f.db().join("mailbox.db"))
                .unwrap()
                .starts_with(b"SQLite format 3\0")
        );
        assert!(
            !fs::read(f.db().join("state.db"))
                .unwrap()
                .starts_with(b"SQLite format 3\0")
        );
        for file in fs::read_dir(f.db()).unwrap() {
            let bytes = fs::read(file.unwrap().path()).unwrap();
            assert!(!bytes.windows(BODY.len()).any(|w| w == BODY.as_bytes()));
        }
    }

    #[test]
    fn rejected_writes_do_not_advance_any_component() {
        let f = Fixture::new();
        let mut store = f.create();
        let mut doc = entry(&store);
        store.commit(&doc, None, &AMK, 1, 4).unwrap();
        doc.splice(0, 0, "new ").unwrap();
        assert!(matches!(
            store.commit(&doc, Some(0), &AMK, 1, 5),
            Err(Error::StaleRevision)
        ));
        assert!(matches!(
            store.commit(&doc, Some(1), &AMK, 1, 3),
            Err(Error::CursorRewind)
        ));
        assert!(matches!(
            store.commit(&doc, Some(1), &AMK, 0, 5),
            Err(Error::Crypto)
        ));
        // The in-memory reset API must not silently bypass the still-missing
        // durable epoch/queue transition. All three components stay unchanged.
        let mut changed_epoch =
            Entry::from_snapshot(&doc.snapshot().unwrap(), doc.replica(), budget()).unwrap();
        changed_epoch.forget_history().unwrap();
        assert!(matches!(
            store.commit(&changed_epoch, Some(1), &AMK, 1, 5),
            Err(Error::WrongEpoch)
        ));
        let mut retired =
            Entry::from_snapshot(&doc.snapshot().unwrap(), doc.replica(), budget()).unwrap();
        let acknowledged = retired.recovery_base();
        let result = retired
            .recover_purged(
                ID,
                Some(&acknowledged),
                crate::documents::CopyIdentity {
                    id: [42; 16],
                    source_revision: 7,
                    created_at: 456,
                },
            )
            .unwrap();
        assert!(matches!(
            result,
            crate::documents::PurgeRecovery::Retired { .. }
        ));
        assert!(store.commit(&retired, Some(1), &AMK, 1, 5).is_err());
        let foreign = Entry::create(
            ID,
            1,
            Replica {
                device_id: [99; 16],
                peer_id: 99,
            },
            budget(),
            123,
            "2026-11-12",
            "foreign",
        )
        .unwrap();
        assert!(matches!(
            store.commit(&foreign, Some(1), &AMK, 1, 5),
            Err(Error::InvalidIdentity)
        ));
        assert_eq!(store.cursor().unwrap(), 4);
        assert_eq!(store.load(ID).unwrap().unwrap().entry.markdown(), BODY);
        assert_eq!(
            LockedMailbox::open(&f.db(), OWNER)
                .unwrap()
                .outbox()
                .unwrap()
                .len(),
            1
        );
        assert!(matches!(
            Store::open(&f.db(), &[2; 32], OWNER, DEVICE, MARKER, budget()),
            Err(Error::Database)
        ));
        assert!(matches!(
            Store::open(&f.db(), &DB_KEY, [2; 16], DEVICE, MARKER, budget()),
            Err(Error::WrongOwner)
        ));
        assert!(matches!(
            Store::open(&f.db(), &DB_KEY, OWNER, DEVICE, [2; 32], budget()),
            Err(Error::RestoreRequired)
        ));
        assert!(matches!(
            LockedMailbox::open(&f.db(), [2; 16]),
            Err(Error::WrongOwner)
        ));
        assert_eq!(f.open().cursor().unwrap(), 4);
    }

    #[test]
    fn sql_failure_after_snapshot_write_rolls_back_both_databases_and_cursor() {
        let f = Fixture::new();
        let mut store = f.create();
        let mut doc = entry(&store);
        store.commit(&doc, None, &AMK, 1, 1).unwrap();
        store
            .db
            .execute_batch(
                "CREATE TRIGGER mailbox.reject_outbox BEFORE INSERT ON outbox
            BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END;",
            )
            .unwrap();
        doc.splice(0, 0, "not published ").unwrap();
        assert!(matches!(
            store.commit(&doc, Some(1), &AMK, 1, 2),
            Err(Error::Database)
        ));
        assert_eq!(store.cursor().unwrap(), 1);
        assert_eq!(store.load(ID).unwrap().unwrap().entry.markdown(), BODY);
        let locked = LockedMailbox::open(&f.db(), OWNER).unwrap();
        assert_eq!(locked.outbox().unwrap().len(), 1);
        assert!(locked.db.execute("DELETE FROM outbox", []).is_err());
        assert!(matches!(
            Store::create(&f.db(), &DB_KEY, OWNER, DEVICE, MARKER, budget()),
            Err(Error::Io)
        ));
        assert_eq!(store.load(ID).unwrap().unwrap().revision, 1);
    }

    #[test]
    fn concurrent_handles_use_cas_instead_of_overwriting_same_peer_branch() {
        let f = Fixture::new();
        let mut a = f.create();
        let doc = entry(&a);
        a.commit(&doc, None, &AMK, 1, 1).unwrap();
        let mut b = f.open();
        let mut x = a.load(ID).unwrap().unwrap();
        let mut y = b.load(ID).unwrap().unwrap();
        x.entry.splice(0, 0, "a ").unwrap();
        y.entry.splice(0, 0, "b ").unwrap();
        a.commit(&x.entry, Some(x.revision), &AMK, 1, 2).unwrap();
        assert!(matches!(
            b.commit(&y.entry, Some(y.revision), &AMK, 1, 2),
            Err(Error::StaleRevision)
        ));
        assert_eq!(
            b.load(ID).unwrap().unwrap().entry.markdown(),
            x.entry.markdown()
        );
        assert!(y.entry.markdown().starts_with("b ")); // User intent not silently discarded.
    }

    #[test]
    fn copied_database_requires_new_marker_and_peer_without_losing_state() {
        let f = Fixture::new();
        let clone = Fixture::new();
        let mut original = f.create();
        let doc = entry(&original);
        original.commit(&doc, None, &AMK, 1, 8).unwrap();
        let old_peer = original.replica().peer_id;
        drop(original);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(clone.db())
            .unwrap();
        for file in ["state.db", "mailbox.db"] {
            fs::copy(f.db().join(file), clone.db().join(file)).unwrap();
        }
        assert!(matches!(
            Store::open(&clone.db(), &DB_KEY, OWNER, [22; 16], [23; 32], budget()),
            Err(Error::RestoreRequired)
        ));
        let mut recovered =
            Store::restore(&clone.db(), &DB_KEY, OWNER, [22; 16], [23; 32], budget()).unwrap();
        assert_ne!(recovered.replica().peer_id, old_peer);
        let mut doc = recovered.load(ID).unwrap().unwrap();
        assert_eq!(doc.entry.markdown(), BODY);
        doc.entry.splice(0, 0, "recovered ").unwrap();
        recovered
            .commit(&doc.entry, Some(doc.revision), &AMK, 1, 8)
            .unwrap();
        assert_eq!(
            LockedMailbox::open(&clone.db(), OWNER)
                .unwrap()
                .outbox()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(f.open().load(ID).unwrap().unwrap().entry.markdown(), BODY);
        assert!(matches!(
            Store::open(&clone.db(), &DB_KEY, OWNER, DEVICE, MARKER, budget()),
            Err(Error::RestoreRequired)
        ));
    }

    #[test]
    fn unrelated_same_owner_mailbox_and_unknown_schema_fail_closed() {
        let a = Fixture::new();
        let b = Fixture::new();
        let store = a.create();
        let other = b.create();
        drop(store);
        drop(other);
        fs::copy(b.db().join("mailbox.db"), a.db().join("mailbox.db")).unwrap();
        assert!(matches!(
            Store::open(&a.db(), &DB_KEY, OWNER, DEVICE, MARKER, budget()),
            Err(Error::WrongMailbox)
        ));
        let store = b.open();
        // One file ahead of the other is not a state this store writes.
        store.db.pragma_update(None, "user_version", 2_i64).unwrap();
        drop(store);
        assert!(matches!(
            Store::open(&b.db(), &DB_KEY, OWNER, DEVICE, MARKER, budget()),
            Err(Error::InvalidSchema)
        ));
        let raise = |version: i64| {
            let db = keyed(&b.db(), &DB_KEY).unwrap();
            attach(&db, &b.db()).unwrap();
            db.execute_batch(&format!(
                "BEGIN IMMEDIATE; PRAGMA main.user_version={version}; PRAGMA mailbox.user_version={version}; COMMIT;"
            ))
            .unwrap();
        };
        raise(2);
        let mut store = b.open();
        let doc = entry(&store);
        store.commit(&doc, None, &AMK, 1, 1).unwrap();
        drop(store);
        LockedMailbox::open(&b.db(), OWNER).unwrap();
        raise(99);
        assert!(matches!(
            Store::open(&b.db(), &DB_KEY, OWNER, DEVICE, MARKER, budget()),
            Err(Error::InvalidSchema)
        ));
        assert!(matches!(
            LockedMailbox::open(&b.db(), OWNER),
            Err(Error::InvalidSchema)
        ));
    }

    #[test]
    fn recovery_invalidates_already_open_writer_and_unsafe_paths_are_rejected() {
        let f = Fixture::new();
        let mut stale = f.create();
        let doc = entry(&stale);
        stale.commit(&doc, None, &AMK, 1, 1).unwrap();
        let _fresh = Store::restore(&f.db(), &DB_KEY, OWNER, DEVICE, [24; 32], budget()).unwrap();
        assert!(matches!(
            stale.commit(&doc, Some(1), &AMK, 1, 1),
            Err(Error::RestoreRequired)
        ));
        fs::set_permissions(f.db().join("mailbox.db"), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            LockedMailbox::open(&f.db(), OWNER),
            Err(Error::UnsafePath)
        ));
        fs::set_permissions(f.db().join("mailbox.db"), fs::Permissions::from_mode(0o600)).unwrap();
        let fake = f.0.join("alias");
        symlink(f.db(), &fake).unwrap();
        assert!(matches!(
            LockedMailbox::open(&fake, OWNER),
            Err(Error::UnsafePath)
        ));
        fs::rename(f.db().join("mailbox.db"), f.0.join("moved.db")).unwrap();
        symlink(f.0.join("moved.db"), f.db().join("mailbox.db")).unwrap();
        assert!(matches!(
            LockedMailbox::open(&f.db(), OWNER),
            Err(Error::UnsafePath)
        ));
    }

    // Only the unit-test binary has an environment-triggered pause hook. The
    // production commit path has no environment switch or public failure hook.
    #[test]
    fn crash_child() {
        let Some(path) = std::env::var_os("PRIVATALE_P2_CRASH_DIR") else {
            return;
        };
        let dir = PathBuf::from(path);
        let name = std::env::var("PRIVATALE_P2_CRASH_STAGE").unwrap();
        let wanted = match name.as_str() {
            "state" => Stage::State,
            "outbox" => Stage::Outbox,
            "cursor" => Stage::Cursor,
            "committed" => Stage::Committed,
            _ => panic!("invalid test stage"),
        };
        let mut store = Store::open(&dir, &DB_KEY, OWNER, DEVICE, MARKER, budget()).unwrap();
        let mut saved = store.load(ID).unwrap().unwrap();
        saved.entry.splice(0, 0, "after crash ").unwrap();
        store
            .commit_staged(
                &saved.entry,
                Some(saved.revision),
                &sync::Ring::new(&AMK, 1, &Default::default()),
                2,
                None,
                |stage| {
                    if stage == wanted {
                        fs::write(dir.parent().unwrap().join("ready"), b"ready").unwrap();
                        loop {
                            std::thread::sleep(Duration::from_secs(1));
                        }
                    }
                },
            )
            .unwrap();
        panic!("test pause not reached");
    }

    #[test]
    fn crash_restart_never_observes_partial_cross_database_commit() {
        for (stage, committed) in [
            ("state", false),
            ("outbox", false),
            ("cursor", false),
            ("committed", true),
        ] {
            let f = Fixture::new();
            let mut store = f.create();
            let doc = entry(&store);
            store.commit(&doc, None, &AMK, 1, 1).unwrap();
            drop(store);
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "native_store::tests::crash_child", "--nocapture"])
                .env("PRIVATALE_P2_CRASH_DIR", f.db())
                .env("PRIVATALE_P2_CRASH_STAGE", stage)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(15);
            while !f.0.join("ready").exists()
                && Instant::now() < deadline
                && child.try_wait().unwrap().is_none()
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            let reached = f.0.join("ready").exists();
            let _ = child.kill();
            let status = child.wait().unwrap();
            assert!(reached, "child failed to reach {stage}");
            assert!(!status.success());
            // Locked transport must recover/read its mailbox BEFORE main-key
            // unlock too, not rely on main connection recovery as a side effect.
            let locked_count = LockedMailbox::open(&f.db(), OWNER)
                .unwrap()
                .outbox()
                .unwrap()
                .len();
            assert_eq!(locked_count, if committed { 2 } else { 1 }, "{stage}");
            let reopened = f.open();
            let saved = reopened.load(ID).unwrap().unwrap();
            assert_eq!(saved.revision, if committed { 2 } else { 1 }, "{stage}");
            assert_eq!(
                reopened.cursor().unwrap(),
                if committed { 2 } else { 1 },
                "{stage}"
            );
            assert_eq!(
                saved.entry.markdown(),
                if committed {
                    format!("after crash {BODY}")
                } else {
                    BODY.to_owned()
                },
                "{stage}"
            );
            assert_eq!(
                LockedMailbox::open(&f.db(), OWNER)
                    .unwrap()
                    .outbox()
                    .unwrap()
                    .len(),
                if committed { 2 } else { 1 },
                "{stage}"
            );
        }
    }
}
