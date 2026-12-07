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
//! Local durable lifecycle, not a production server/Keychain adapter.
use super::*;
use crate::documents::RecoveryReason;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
mod backlinks;
mod backup;
pub use backlinks::{Backlink, backlinks_across};
mod dates;
mod doctor;
pub use backup::{BackupBlobFile, SqlBackupSource};
pub(super) use dates::project_date;
pub use dates::{JournalDateKey, OriginMatches};
pub use doctor::DeepReport;
mod entry;
mod grants;
mod history;
pub use grants::{AccessAudit, AccessGrant, AccessProposal, AccessTool};
mod projection;
use projection::{Projection, SEARCH};
mod keys;
mod operations;
mod release;
mod review;
pub(super) use entry::fold_paused_changes;
use entry::*;
pub use entry::{DurableNotice, PreparedReviewCopy, PurgeDue};
use history::*;
pub(super) use keys::Ring;
pub(super) use keys::well_formed;
pub use keys::{LARGE_MAGIC, MAX_LARGE_BODY as MAX_LARGE_ITEM_BODY, large_join, large_parts};
pub(super) use release::release_layout;
pub use release::{ReleaseReceipt, ReleaseRecovery, VerifiedRelease, recover_module_release};

pub use review::*;
use zeroize::Zeroizing;

const QUEUE_LIMIT: i64 = 4096;
const QUEUE_BYTES: i64 = 64 * 1024 * 1024;
pub(super) fn check_outbox(db: &Connection) -> Result<(), Error> {
    let (n, bytes): (i64, i64) = db
        .query_row(
            "SELECT count(*),coalesce(sum(length(ciphertext)),0) FROM mailbox.outbox",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| Error::Database)?;
    if n > QUEUE_LIMIT || bytes > QUEUE_BYTES {
        Err(Error::QueueFull)
    } else {
        Ok(())
    }
}
pub(super) fn outbox_kind(db: &Connection, id: [u8; 16]) -> Result<sync_item_v1::Kind, Error> {
    let exists: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='outbox_kind')",
            [],
            |r| r.get(0),
        )
        .map_err(|_| Error::Database)?;
    let kind = if exists {
        db.query_row(
            "SELECT kind FROM outbox_kind WHERE item=?1",
            [id.as_slice()],
            |r| r.get::<_, u8>(0),
        )
        .optional()
        .map_err(|_| Error::Database)?
        .unwrap_or(1)
    } else {
        1
    };
    sync_item_v1::Kind::try_from(kind).map_err(|_| Error::InvalidSchema)
}
/// `schema` and `name` are internal constants, never caller-controlled SQL.
fn has_table(db: &Connection, schema: &str, name: &str) -> Result<bool, Error> {
    db.query_row(
        &format!(
            "SELECT EXISTS(SELECT 1 FROM {schema}.sqlite_master WHERE type='table' AND name=?1)"
        ),
        [name],
        |r| r.get(0),
    )
    .map_err(|_| Error::Database)
}
/// sync-v1 §3/§5.1: queued items leave in the order they were queued, so a
/// document's items reach the server in causal order; an `epoch` item also
/// keeps its `baseSeq`. Stores from before this table list their old items
/// first.
pub(super) fn order(db: &Connection, item: [u8; 16], base: Option<u64>) -> Result<(), Error> {
    if has_table(db, "mailbox", "outbox_order")? {
        db.execute(
            "INSERT INTO mailbox.outbox_order(item,base) VALUES(?1,?2)",
            params![item.as_slice(), base.map(|b| b.to_be_bytes().to_vec())],
        )
        .map_err(|_| Error::Database)?;
    }
    Ok(())
}
/// Н24 (CONF-10): a queued item that was sent without a seen answer leaves
/// the queue unacknowledged. The server may hold it, with a seq this device
/// never learns, so the next progress check adopts the server's value once
/// instead of taking this database for an older copy
/// ([`SyncStore::verify_device_progress`]). The marker is a peer no replica
/// has; a real suspicion or a retired peer already recorded is kept.
const UNSETTLED: u64 = 0;
fn note_unsettled(db: &Connection) -> Result<(), Error> {
    db.execute(
        "UPDATE sync_control SET suspect=?1 WHERE id=1 AND suspect IS NULL",
        [UNSETTLED.to_be_bytes().as_slice()],
    )
    .map_err(|_| Error::Database)?;
    Ok(())
}
/// [`note_unsettled`] when `doc` has a queued item that was sent. Call before
/// its queue is dropped.
fn note_dropped(db: &Connection, doc: DocumentId) -> Result<(), Error> {
    let sent: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM mailbox.outbox o LEFT JOIN mailbox.outbox_order q ON o.item=q.item WHERE o.doc=?1 AND coalesce(q.sent,1)>0)",
            [doc.as_slice()],
            |r| r.get(0),
        )
        .map_err(|_| Error::Database)?;
    if sent {
        note_unsettled(db)?;
    }
    Ok(())
}
/// Remove one queued item (outbox, kind and order rows).
fn unqueue(db: &Connection, item: &[u8]) -> Result<(), Error> {
    for sql in [
        "DELETE FROM mailbox.outbox_kind WHERE item=?1",
        "DELETE FROM mailbox.outbox_order WHERE item=?1",
        "DELETE FROM mailbox.outbox WHERE item=?1",
    ] {
        db.execute(sql, [item]).map_err(|_| Error::Database)?;
    }
    Ok(())
}
fn stream_selected(db: &Connection) -> Result<bool, Error> {
    if !has_table(db, "main", "sync_disabled")? {
        return Ok(true);
    }
    db.query_row("SELECT NOT EXISTS(SELECT 1 FROM sync_disabled)", [], |r| {
        r.get(0)
    })
    .map_err(|_| Error::Database)
}
/// A forget-history request waits for the server (sync-v1 §5.7): the
/// document's changes stay local until its epoch is stored.
pub(super) fn forget_pending(db: &Connection, id: DocumentId) -> Result<bool, Error> {
    if !has_table(db, "main", "sync_forget")? {
        return Ok(false);
    }
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sync_forget WHERE doc=?1)",
        [id.as_slice()],
        |r| r.get(0),
    )
    .map_err(|_| Error::Database)
}
/// Н11 (sync-v1 §5.7, SYNC-07): the document holds an item this device put
/// aside (KEY-03) because it lacks the item's AMK version. Another device may
/// read it, so this device has not seen everything the document holds: it must
/// not replace (epoch) or cover (snapshot) it. An item that fails to decrypt
/// under a version this device holds is unreadable everywhere and does not count.
///
/// So does a received item kept in `mailbox.waiting`: the cursor has passed
/// it, but it is not applied. A snapshot or epoch from this device would carry
/// the cursor as "seen up to here" and the server would delete that item for
/// every device.
fn unseen_here(db: &Connection, id: DocumentId, keys: &Ring) -> Result<bool, Error> {
    if has_waiting(db, id)? {
        return Ok(true);
    }
    let versions: Vec<u32> = db
        .prepare("SELECT DISTINCT version FROM mailbox.unverified WHERE doc=?1")
        .map_err(|_| Error::Database)?
        .query_map([id.as_slice()], |r| r.get(0))
        .map_err(|_| Error::Database)?
        .collect::<Result<_, _>>()
        .map_err(|_| Error::Database)?;
    Ok(versions.into_iter().any(|v| !keys.holds(v)))
}
/// True while the document has a received item that is stored but not applied.
fn has_waiting(db: &Connection, id: DocumentId) -> Result<bool, Error> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM mailbox.waiting WHERE doc=?1)",
        [id.as_slice()],
        |r| r.get(0),
    )
    .map_err(|_| Error::Database)
}
/// CONF-08: move a document's queued items to the routing-only quarantine
/// (their text and history never leave the device). The recovery base stays.
fn fence_queued(db: &Connection, id: DocumentId) -> Result<(), Error> {
    note_dropped(db, id)?;
    db.execute("INSERT INTO mailbox.quarantine(doc,item,device,version,kind,epoch,covers,ciphertext) SELECT o.doc,o.item,o.device,o.key_version,coalesce(k.kind,1),o.epoch,NULL,X'' FROM mailbox.outbox o LEFT JOIN mailbox.outbox_kind k ON o.item=k.item WHERE o.doc=?1",[id.as_slice()]).map_err(|_|Error::Database)?;
    for sql in [
        "DELETE FROM mailbox.outbox_kind WHERE item IN (SELECT item FROM mailbox.outbox WHERE doc=?1)",
        "DELETE FROM mailbox.outbox_order WHERE item IN (SELECT item FROM mailbox.outbox WHERE doc=?1)",
        "DELETE FROM mailbox.outbox WHERE doc=?1",
        "DELETE FROM sync_pending WHERE doc=?1",
    ] {
        db.execute(sql, [id.as_slice()])
            .map_err(|_| Error::Database)?;
    }
    Ok(())
}
type AckRow = (Vec<u8>, Vec<u8>, Vec<u8>, bool);
type RoutingRow = (Vec<u8>, Vec<u8>, Vec<u8>, u32, u8, Vec<u8>, Option<Vec<u8>>);
#[derive(Clone)]
pub struct Delivery {
    pub seq: u64,
    pub item: EncryptedItem,
}
#[derive(Debug, PartialEq, Eq)]
pub enum ApplyResult {
    Applied(u64),
    Quarantined(u64),
    Gap,
    /// The item cannot be applied yet and stays in the inbox; the cursor did
    /// not move.
    PendingDependencies,
    /// The item cannot be applied yet (it depends on one not received, or
    /// its content is not valid). It is kept apart and the cursor passed it;
    /// only its document waits.
    Waiting(u64),
    /// A pulled epoch or purge needs the user's review. Notices were saved,
    /// the item is kept apart and the cursor passed it: only its document
    /// waits, and its later items queue behind it.
    NeedsReview(u64),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoticeToken {
    id: i64,
    peer: u64,
}
/// COMPLETE caller-authenticated owner checkpoint; not one document's watermark.
pub struct Checkpoint {
    owner: [u8; 16],
    covers: u64,
    snapshots: Vec<Packet>,
    purged: Vec<DocumentId>,
}
impl Checkpoint {
    /// Decrypt and bind owner/doc/epoch/coverage through existing P1 AAD. Each
    /// snapshot must cover at least the complete owner reset cut. Completeness
    /// and purged markers still require a caller-authenticated server response
    /// (a simulated trusted response in P2, real server authorization in P4).
    pub fn open(
        owner: [u8; 16],
        covers: u64,
        items: &[EncryptedItem],
        amk: &[u8; 32],
        version: u32,
        purged: Vec<DocumentId>,
    ) -> Result<Self, Error> {
        if items.iter().any(|i| i.context.key_version != version) {
            return Err(Error::Crypto);
        }
        Self::open_with(
            owner,
            covers,
            items,
            &Ring::new(amk, version, &BTreeMap::new()),
            purged,
        )
    }
    fn open_with(
        owner: [u8; 16],
        covers: u64,
        items: &[EncryptedItem],
        keys: &Ring,
        purged: Vec<DocumentId>,
    ) -> Result<Self, Error> {
        if covers > i64::MAX as u64 {
            return Err(Error::InvalidSequence);
        }
        let mut snapshots = Vec::new();
        for item in items {
            let c = &item.context;
            if c.owner_id != owner {
                return Err(Error::WrongOwner);
            }
            if c.kind != sync_item_v1::Kind::Snapshot
                || c.covers_up_to_seq.is_none_or(|v| v < covers)
            {
                return Err(Error::InvalidSequence);
            }
            let bytes = keys.open(c, &item.ciphertext)?;
            snapshots.push(Packet {
                doc_id: c.doc_id,
                epoch: c.epoch,
                bytes,
            });
        }
        Ok(Self {
            owner,
            covers,
            snapshots,
            purged,
        })
    }
    pub fn covers(&self) -> u64 {
        self.covers
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum ResetResult {
    Installed,
    NeedsReview,
}
/// Why the server refused a pushed item (sync-v1 §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    DocPurged,
    StaleEpoch,
    StaleBase,
    EpochAhead,
    ItemConflict,
    BlobMissing,
}
#[derive(Clone, Copy)]
enum ReadPosition {
    Next,
    Ahead(u64),
    Parked(DocumentId),
}

pub struct SyncStore {
    rebuild_search: std::cell::Cell<bool>,
    verified_search: std::cell::Cell<bool>,
    stream: [u8; 16],
    store: Store,
    /// AMK versions other than the caller's current one (CONF-13).
    keys: BTreeMap<u32, Zeroizing<[u8; 32]>>,
}
/// Ciphertext-only locked/background view, never opens main DB or holds AMK.
pub struct MailboxTransport {
    db: Connection,
    owner: [u8; 16],
}

pub(super) fn enabled(db: &Connection) -> Result<bool, Error> {
    let exists: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='sync_control')",
            [],
            |r| r.get(0),
        )
        .map_err(|_| Error::Database)?;
    if exists {
        let v: i64 = db
            .query_row("SELECT version FROM sync_control WHERE id=1", [], |r| {
                r.get(0)
            })
            .map_err(|_| Error::InvalidSchema)?;
        if v != 1 {
            return Err(Error::InvalidSchema);
        }
    }
    Ok(exists)
}
pub(super) fn is_retired(db: &Connection, id: DocumentId) -> Result<bool, Error> {
    if !enabled(db)? {
        return Ok(false);
    }
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sync_retired WHERE doc=?1)",
        [id.as_slice()],
        |r| r.get(0),
    )
    .map_err(|_| Error::Database)
}
fn fence(db: &Connection, owner: [u8; 16], replica: Replica) -> Result<(), Error> {
    let i = identity(db)?;
    check_versions(db)?;
    if i.owner != owner || i.device != replica.device_id || i.peer != replica.peer_id {
        return Err(Error::RestoreRequired);
    }
    check_suspect(db, replica.peer_id)?;
    check_pair(db, i.pair_id)
}
/// Store::restore: record the retired peer (see `verify_device_progress`).
pub(super) fn note_restored(db: &Connection, old_peer: u64) -> Result<(), Error> {
    if enabled(db)? {
        db.execute(
            "UPDATE sync_control SET suspect=?1 WHERE id=1",
            [old_peer.to_be_bytes().as_slice()],
        )
        .map_err(|_| Error::Database)?;
    }
    Ok(())
}
pub(super) fn check_suspect(db: &Connection, peer: u64) -> Result<(), Error> {
    if enabled(db)? {
        let suspect: Option<Vec<u8>> = db
            .query_row("SELECT suspect FROM sync_control WHERE id=1", [], |r| {
                r.get(0)
            })
            .map_err(|_| Error::InvalidSchema)?;
        if suspect.map(number).transpose()? == Some(peer) {
            return Err(Error::RestoreRequired);
        }
    }
    Ok(())
}
fn valid_seq(seq: u64) -> Result<(), Error> {
    if seq == 0 || seq > i64::MAX as u64 {
        Err(Error::InvalidSequence)
    } else {
        Ok(())
    }
}
fn fingerprint(item: &EncryptedItem) -> Result<Vec<u8>, Error> {
    let mut h = Sha256::new();
    h.update(sync_item_v1::aad(&item.context, &[0; 24]).map_err(|_| Error::Crypto)?);
    h.update(&item.ciphertext);
    Ok(h.finalize().to_vec())
}
fn scrub_local_history(db: &Connection, id: DocumentId) -> Result<(), Error> {
    // A verified previous-schema copy can retain history this transaction
    // would forget. Remove it durably while the writer lock is held.
    migration::discard_for_db(db)?;
    discard_legacy_search_projection(db)?;
    // Review metadata remains useful, but a prior notice's textual edits
    // can otherwise outlive either retired source text or a purged copy.
    db.execute(
        "UPDATE sync_notices SET edits=X'' WHERE (source=?1 OR copy=?1) AND length(edits)>0",
        [id.as_slice()],
    )
    .map_err(|_| Error::Database)?;
    Ok(())
}
fn quarantine(db: &Connection, id: DocumentId) -> Result<(), Error> {
    scrub_local_history(db, id)?;
    note_dropped(db, id)?;
    // CONF-08: superseded work keeps its routing for review, never its text.
    db.execute("INSERT INTO mailbox.quarantine(doc,item,device,version,kind,epoch,covers,ciphertext) SELECT o.doc,o.item,o.device,o.key_version,coalesce(k.kind,1),o.epoch,NULL,X'' FROM mailbox.outbox o LEFT JOIN mailbox.outbox_kind k ON o.item=k.item WHERE o.doc=?1",[id.as_slice()]).map_err(|_|Error::Database)?;
    db.execute("DELETE FROM mailbox.outbox_kind WHERE item IN (SELECT item FROM mailbox.outbox WHERE doc=?1)",[id.as_slice()]).map_err(|_|Error::Database)?;
    db.execute("DELETE FROM mailbox.outbox_order WHERE item IN (SELECT item FROM mailbox.outbox WHERE doc=?1)",[id.as_slice()]).map_err(|_|Error::Database)?;
    db.execute("DELETE FROM mailbox.outbox WHERE doc=?1", [id.as_slice()])
        .map_err(|_| Error::Database)?;
    db.execute("DELETE FROM sync_pending WHERE doc=?1", [id.as_slice()])
        .map_err(|_| Error::Database)?;
    db.execute("DELETE FROM sync_bases WHERE doc=?1", [id.as_slice()])
        .map_err(|_| Error::Database)?;
    // The document was replaced or retired: a waiting forget request is moot
    // (sync-v1 §5.7), and so is a built epoch item (it was queued, so it went
    // with the outbox rows above).
    db.execute("DELETE FROM sync_forget WHERE doc=?1", [id.as_slice()])
        .map_err(|_| Error::Database)?;
    Ok(())
}

fn discard_inflight_snapshots(
    db: &Connection,
    doc: DocumentId,
    before: Option<u64>,
) -> Result<(), Error> {
    let removed = db
        .execute(
            "DELETE FROM mailbox.snapshot_inflight WHERE doc=?1 AND (?2 IS NULL OR epoch<?2)",
            params![doc.as_slice(), before.map(u64::to_be_bytes)],
        )
        .map_err(|_| Error::Database)?;
    if removed > 0 {
        // A snapshot may have reached the server before its reply was lost.
        // Keep its uncertain progress, with no payload left to resend.
        note_unsettled(db)?;
    }
    Ok(())
}

fn discard_old_epoch_payloads(db: &Connection, doc: DocumentId, epoch: u64) -> Result<(), Error> {
    discard_inflight_snapshots(db, doc, Some(epoch))?;
    let epoch = epoch.to_be_bytes();
    let purge = sync_item_v1::Kind::Purge as u8;
    shelve(
        db,
        &format!("doc=?1 AND epoch<?2 AND kind<>{purge}"),
        &[&doc, &epoch],
    )?;
    db.execute(
        "DELETE FROM mailbox.unverified WHERE doc=?1 AND epoch<?2 AND kind<>?3",
        params![doc.as_slice(), epoch.as_slice(), purge],
    )
    .map_err(|_| Error::Database)?;
    Ok(())
}
impl SyncStore {
    /// Retire an earlier migration copy once the application has validated
    /// its profile and key ring.
    pub fn finish_profile_open(&mut self) -> Result<(), Error> {
        self.store.finish_profile_open()
    }

    /// Opt-in additive schema. Never invent ack bases for legacy pending work.
    /// Local reads for a client fenced by the account format. Open only
    /// the encrypted state database and skip migrations and mailbox maintenance.
    pub fn open_read_only(
        dir: &Path,
        key: &[u8; 32],
        owner: [u8; 16],
        device: [u8; 16],
        marker: [u8; 32],
        budget: Budget,
        stream: [u8; 16],
    ) -> Result<Self, Error> {
        super::check_paths(dir)?;
        let db = Connection::open_with_flags(
            dir.join("state.db"),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| Error::Database)?;
        super::set_key(&db, key)?;
        Self::local_view(db, owner, device, marker, budget, stream)
    }

    /// Open an existing authenticated pair for an explicitly requested index rebuild.
    /// No module migrations, sync initialization or pending work are run on open.
    pub fn open_for_index(
        dir: &Path,
        key: &[u8; 32],
        owner: [u8; 16],
        device: [u8; 16],
        marker: [u8; 32],
        budget: Budget,
        stream: [u8; 16],
    ) -> Result<Self, Error> {
        let db = super::keyed(dir, key)?;
        let view = Self::local_view(db, owner, device, marker, budget, stream)?;
        super::attach(&view.store.db, dir)?;
        super::check_mailbox(&view.store.db, "mailbox", owner)?;
        fence(&view.store.db, owner, view.store.replica)?;
        Ok(view)
    }

    fn local_view(
        db: Connection,
        owner: [u8; 16],
        device: [u8; 16],
        marker: [u8; 32],
        budget: Budget,
        stream: [u8; 16],
    ) -> Result<Self, Error> {
        let identity = super::identity(&db)?;
        if identity.owner != owner || identity.device != device || identity.marker != marker {
            return Err(Error::RestoreRequired);
        }
        if stream != owner || has_table(&db, "main", "module_binding")? {
            let bound: [u8; 16] = db
                .query_row(
                    "SELECT stream FROM module_binding WHERE singleton=1",
                    [],
                    |row| row.get(0),
                )
                .map_err(|_| Error::InvalidSchema)?;
            if bound != stream {
                return Err(Error::WrongOwner);
            }
        }
        let store = Store {
            db,
            owner,
            replica: Replica {
                device_id: device,
                peer_id: identity.peer,
            },
            budget,
            local: false,
            migration_expiry: None,
        };
        store.protect_memory()?;
        Ok(Self {
            stream,
            store,
            keys: BTreeMap::new(),
            rebuild_search: Default::default(),
            verified_search: Default::default(),
        })
    }
    pub fn new(store: Store) -> Result<Self, Error> {
        let stream = store.owner;
        Self::for_stream(store, stream)
    }
    /// Reframe only journal items proven never sent. Device, item ID, key
    /// version, epoch and sequence metadata remain bound to the original row.
    pub fn migrate_journal(&mut self, db_key: &[u8; 32], root: &[u8; 32]) -> Result<(), Error> {
        let owner = self.store.owner;
        if self.stream != owner {
            return Err(Error::WrongOwner);
        }
        let older = &self.keys;
        let replica = self.store.replica;
        let budget = self.store.budget;
        migration::journal_layout(
            &mut self.store.db,
            db_key,
            true,
            |db| {
                let mut last = 0i64;
                loop {
                    let row = db.query_row(
                    "SELECT q.n,o.item,o.doc,o.device,o.key_version,o.epoch,o.ciphertext,coalesce(k.kind,1)
                     FROM mailbox.outbox_order q JOIN mailbox.outbox o USING(item)
                     LEFT JOIN mailbox.outbox_kind k USING(item)
                     WHERE q.n>?1 AND q.sent=0 AND coalesce(k.kind,1) IN (1,2) ORDER BY q.n LIMIT 1",
                    [last], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get::<_,Vec<u8>>(5)?, r.get::<_,Vec<u8>>(6)?, r.get::<_,u8>(7)?))
                ).optional().map_err(|_| Error::Database)?;
                    let Some((n, item_id, doc_id, device_id, key_version, epoch, ciphertext, kind)) =
                        row
                    else {
                        break;
                    };
                    last = n;
                    let context = sync_item_v1::Context {
                        owner_id: owner,
                        doc_id,
                        device_id,
                        item_id,
                        key_version,
                        epoch: number(epoch)?,
                        kind: sync_item_v1::Kind::try_from(kind)
                            .map_err(|_| Error::InvalidSchema)?,
                        covers_up_to_seq: None,
                    };
                    let key = if key_version == 1 {
                        root
                    } else {
                        older.get(&key_version).ok_or(Error::MissingKey)?
                    };
                    let keys = Ring::new(key, key_version, older);
                    let bytes = Zeroizing::new(keys::open_item(key, &context, &ciphertext)?);
                    if bytes.starts_with(b"PTT1") {
                        keys.open(&context, &ciphertext)?;
                        continue;
                    }
                    let sealed = keys.seal(&context, &bytes)?;
                    db.execute(
                        "UPDATE mailbox.outbox SET ciphertext=?1 WHERE item=?2",
                        params![sealed, item_id.as_slice()],
                    )
                    .map_err(|_| Error::Database)?;
                }
                check_outbox(db)?;
                // Rebuild any persisted search projection under the kind-aware filter.
                if has_table(db, "main", "journal_search_ids")? {
                    db.execute("DELETE FROM journal_search_ids", [])
                        .map_err(|_| Error::Database)?;
                    db.execute("DELETE FROM journal_fts", [])
                        .map_err(|_| Error::Database)?;
                }
                Ok(())
            },
            |db| dates::build(db, replica, budget),
            |db| dates::build_parents(db, replica, budget),
            |db| dates::build_pending_tags(db, replica, budget),
        )
    }

    /// Upgrade an authenticated finance store without reframing its existing outbox.
    pub fn migrate_finance_tags(
        &mut self,
        db_key: &[u8; 32],
        root: &[u8; 32],
    ) -> Result<(), Error> {
        if self.stream
            != crate::stream_v1::module_id(root, &self.store.owner, crate::stream_v1::FINANCE)
        {
            return Err(Error::WrongOwner);
        }
        let replica = self.store.replica;
        let budget = self.store.budget;
        migration::journal_layout(
            &mut self.store.db,
            db_key,
            false,
            |_| Ok(()),
            |db| dates::build(db, replica, budget),
            |db| dates::build_parents(db, replica, budget),
            |db| dates::build_pending_tags(db, replica, budget),
        )
    }

    pub fn migrate_contacts(&mut self, db_key: &[u8; 32], root: &[u8; 32]) -> Result<(), Error> {
        if self.stream
            != crate::stream_v1::module_id(root, &self.store.owner, crate::stream_v1::CONTACTS)
        {
            return Err(Error::WrongOwner);
        }
        let replica = self.store.replica;
        let budget = self.store.budget;
        migration::contacts_layout(&mut self.store.db, db_key, |db| {
            dates::build_contact_links(db, replica, budget)
        })
    }

    /// The normal commit atomically enqueues the conversion and clears its
    /// pending row. If the bounded outbox is full, sync can drain it first.
    pub fn normalize_contact_links(&mut self, key: &[u8; 32], version: u32) -> Result<bool, Error> {
        loop {
            let id: Option<DocumentId> = self
                .store
                .db
                .query_row(
                    "SELECT id FROM pending_contact_links ORDER BY id LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|_| Error::Database)?;
            let Some(id) = id else { return Ok(true) };
            let mut item = self.load(id)?.ok_or(Error::InvalidDocument)?;
            item.entry
                .migrate_contact_links()
                .map_err(|_| Error::InvalidDocument)?;
            match self.local_commit(&item.entry, Some(item.revision), key, version) {
                Ok(_) => (),
                Err(Error::QueueFull) => return Ok(false),
                Err(err) => return Err(err),
            }
        }
    }

    pub fn pending_tag_names(&self) -> Result<Vec<DocumentId>, Error> {
        self.store
            .db
            .prepare("SELECT id FROM pending_tag_names ORDER BY id LIMIT 64")
            .and_then(|mut q| q.query_map([], |r| r.get(0))?.collect())
            .map_err(|_| Error::Database)
    }

    pub fn finish_tag_names(&self, id: DocumentId, revision: u64) -> Result<(), Error> {
        self.store.db.execute("DELETE FROM pending_tag_names WHERE id=?1 AND EXISTS(SELECT 1 FROM documents WHERE id=?1 AND revision=?2)",
            params![id.as_slice(),revision.to_be_bytes().as_slice()]).map_err(|_|Error::Database)?;
        Ok(())
    }

    pub fn stream_id(&self) -> [u8; 16] {
        self.stream
    }
    /// Selection is local to this encrypted database. Existing streams default to on.
    pub fn sync_selected(&self) -> Result<bool, Error> {
        stream_selected(&self.store.db)
    }

    pub fn set_sync_selected(&mut self, selected: bool) -> Result<(), Error> {
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS sync_disabled(id INTEGER PRIMARY KEY CHECK(id=1))",
        )
        .map_err(|_| Error::Database)?;
        let sql = if selected {
            "DELETE FROM sync_disabled"
        } else {
            "INSERT OR IGNORE INTO sync_disabled VALUES(1)"
        };
        tx.execute(sql, []).map_err(|_| Error::Database)?;
        tx.commit().map_err(|_| Error::Database)
    }

    pub fn for_stream(mut store: Store, stream: [u8; 16]) -> Result<Self, Error> {
        let tx = store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, store.owner, store.replica)?;
        if stream != store.owner
            && !has_table(&tx, "main", "module_binding")?
            && (enabled(&tx)?
                || tx
                    .query_row("SELECT EXISTS(SELECT 1 FROM documents)", [], |r| {
                        r.get::<_, bool>(0)
                    })
                    .map_err(|_| Error::Database)?)
        {
            return Err(Error::WrongOwner);
        }
        if stream != store.owner || has_table(&tx, "main", "module_binding")? {
            tx.execute_batch("CREATE TABLE IF NOT EXISTS module_binding(singleton INTEGER PRIMARY KEY CHECK(singleton=1),stream BLOB NOT NULL)").map_err(|_|Error::Database)?;
            tx.execute(
                "INSERT OR IGNORE INTO module_binding VALUES(1,?1)",
                [stream.as_slice()],
            )
            .map_err(|_| Error::Database)?;
            let bound: [u8; 16] = tx
                .query_row(
                    "SELECT stream FROM module_binding WHERE singleton=1",
                    [],
                    |r| r.get(0),
                )
                .map_err(|_| Error::Database)?;
            if bound != stream {
                return Err(Error::WrongOwner);
            }
        }

        if !enabled(&tx)? {
            let n: i64 = tx
                .query_row("SELECT count(*) FROM mailbox.outbox", [], |r| r.get(0))
                .map_err(|_| Error::Database)?;
            if n != 0 {
                return Err(Error::RestoreRequired);
            }
            tx.execute_batch("CREATE TABLE sync_control(id INTEGER PRIMARY KEY CHECK(id=1),version INTEGER NOT NULL,ack_seq BLOB NOT NULL,suspect BLOB);
    CREATE TABLE sync_pending(item BLOB PRIMARY KEY,doc BLOB NOT NULL,revision BLOB NOT NULL,epoch BLOB NOT NULL,snapshot BLOB NOT NULL,acked INTEGER NOT NULL) WITHOUT ROWID;
    CREATE TABLE sync_bases(doc BLOB PRIMARY KEY,epoch BLOB NOT NULL,snapshot BLOB NOT NULL) WITHOUT ROWID;
    CREATE TABLE sync_retired(doc BLOB PRIMARY KEY) WITHOUT ROWID;
    CREATE TABLE sync_notices(token INTEGER PRIMARY KEY AUTOINCREMENT,source BLOB NOT NULL,copy BLOB,old_epoch BLOB NOT NULL,new_epoch BLOB NOT NULL,reason INTEGER NOT NULL,edits BLOB NOT NULL);
    CREATE TABLE mailbox.inbox(seq BLOB PRIMARY KEY,item BLOB UNIQUE NOT NULL,doc BLOB NOT NULL,device BLOB NOT NULL,version INTEGER NOT NULL,kind INTEGER NOT NULL,epoch BLOB NOT NULL,covers BLOB,ciphertext BLOB NOT NULL) WITHOUT ROWID;
    CREATE TABLE mailbox.handled(seq BLOB PRIMARY KEY,digest BLOB NOT NULL) WITHOUT ROWID;
    CREATE TABLE mailbox.transport(id INTEGER PRIMARY KEY CHECK(id=1),floor BLOB NOT NULL);
    CREATE TABLE mailbox.outbox_kind(item BLOB PRIMARY KEY,kind INTEGER NOT NULL) WITHOUT ROWID;
    CREATE TABLE mailbox.quarantine(token INTEGER PRIMARY KEY,doc BLOB NOT NULL,item BLOB NOT NULL,device BLOB NOT NULL,version INTEGER NOT NULL,kind INTEGER NOT NULL,epoch BLOB NOT NULL,covers BLOB,ciphertext BLOB NOT NULL);").map_err(|_|Error::Database)?;
            tx.execute(
                "INSERT INTO sync_control VALUES(1,1,?1,NULL)",
                [0u64.to_be_bytes().as_slice()],
            )
            .map_err(|_| Error::Database)?;
            tx.execute(
                "INSERT INTO mailbox.transport VALUES(1,?1)",
                [cursor(&tx)?.to_be_bytes().as_slice()],
            )
            .map_err(|_| Error::Database)?;
        } else {
            let v: i64 = tx
                .query_row("SELECT version FROM sync_control WHERE id=1", [], |r| {
                    r.get(0)
                })
                .map_err(|_| Error::InvalidSchema)?;
            if v != 1 {
                return Err(Error::InvalidSchema);
            }
        }
        // Additive (P4): applied changes since the last snapshot per document,
        // used only to decide when to compact (STO-05). Losing it is harmless.
        tx.execute_batch("CREATE TABLE IF NOT EXISTS sync_account(id INTEGER PRIMARY KEY CHECK(id=1)); CREATE TABLE IF NOT EXISTS sync_compaction(doc BLOB PRIMARY KEY,changes INTEGER NOT NULL,bytes INTEGER NOT NULL) WITHOUT ROWID;").map_err(|_| Error::Database)?;
        // Additive (P4.7): the order and `baseSeq` of queued items (sync-v1
        // §3), forget-history requests waiting for the server (§5.7) and
        // compaction snapshots whose response was not seen (CONF-10).
        tx.execute_batch("CREATE TABLE IF NOT EXISTS mailbox.outbox_order(n INTEGER PRIMARY KEY AUTOINCREMENT,item BLOB UNIQUE NOT NULL,base BLOB,sent INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS sync_forget(doc BLOB PRIMARY KEY,item BLOB,epoch BLOB,revision BLOB,frontiers BLOB,snapshot BLOB) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS mailbox.snapshot_inflight(item BLOB PRIMARY KEY,doc BLOB NOT NULL,device BLOB NOT NULL,version INTEGER NOT NULL,epoch BLOB NOT NULL,covers BLOB NOT NULL,ciphertext BLOB NOT NULL) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS mailbox.outbox_held(item BLOB PRIMARY KEY) WITHOUT ROWID;
    DELETE FROM mailbox.outbox_held WHERE item NOT IN (SELECT item FROM mailbox.outbox);
    DELETE FROM mailbox.outbox_order WHERE item NOT IN (SELECT item FROM mailbox.outbox);").map_err(|_| Error::Database)?;
        // Additive: received items that cannot be applied yet, kept apart so
        // the cursor can pass them and other documents keep syncing. `reason`
        // says what a row waits for; `origin` is 1 for a row a checkpoint
        // wrote. `seq` is empty only for a row that has no item of its own.
        // The table is empty until the first such item; storing one moves
        // both layout versions to 2 (see `known_schema`).
        tx.execute_batch("CREATE TABLE IF NOT EXISTS mailbox.waiting(n INTEGER PRIMARY KEY AUTOINCREMENT,doc BLOB NOT NULL,seq BLOB UNIQUE,reason INTEGER NOT NULL,origin INTEGER NOT NULL DEFAULT 0,item BLOB,device BLOB,version INTEGER,kind INTEGER NOT NULL,epoch BLOB NOT NULL,covers BLOB,ciphertext BLOB NOT NULL);
    CREATE INDEX IF NOT EXISTS mailbox.waiting_doc ON waiting(doc,n);
    CREATE TABLE IF NOT EXISTS sync_checkpoint_pending(n INTEGER PRIMARY KEY,notice INTEGER NOT NULL,owned INTEGER NOT NULL);").map_err(|_| Error::Database)?;
        // Additive (P4.5): KEY-03 keeps received items that did not decrypt or
        // verify, whole and apart from the superseded quarantine. A store from
        // before this table also drops the text of superseded items (CONF-08).
        let had: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM mailbox.sqlite_master WHERE type='table' AND name='unverified')",
                [],
                |r| r.get(0),
            )
            .map_err(|_| Error::Database)?;
        if !had {
            tx.execute_batch("CREATE TABLE mailbox.unverified(seq BLOB PRIMARY KEY,item BLOB NOT NULL,doc BLOB NOT NULL,device BLOB NOT NULL,version INTEGER NOT NULL,kind INTEGER NOT NULL,epoch BLOB NOT NULL,covers BLOB,ciphertext BLOB NOT NULL) WITHOUT ROWID;
    UPDATE mailbox.quarantine SET ciphertext=X'';").map_err(|_| Error::Database)?;
        }
        tx.commit().map_err(|_| Error::Database)?;
        Ok(Self {
            store,
            stream,
            keys: BTreeMap::new(),
            rebuild_search: Default::default(),
            verified_search: Default::default(),
        })
    }
    /// [`Checkpoint::open`] with every AMK version this store holds: a
    /// snapshot of any version opens, and a missing one is `MissingKey`.
    pub fn open_checkpoint(
        &self,
        covers: u64,
        items: &[EncryptedItem],
        amk: &[u8; 32],
        version: u32,
        purged: Vec<DocumentId>,
    ) -> Result<Checkpoint, Error> {
        let keys = Ring::new(amk, version, &self.keys).in_stream(self.stream);
        Checkpoint::open_with(self.store.owner, covers, items, &keys, purged)
    }
    /// Make an AMK version available for opening items (CONF-13). Items are
    /// still sealed only with the version the caller passes to each method.
    pub fn add_key(&mut self, version: u32, amk: &[u8; 32]) -> Result<(), Error> {
        if version == 0 {
            return Err(Error::Crypto);
        }
        self.keys.insert(version, Zeroizing::new(*amk));
        Ok(())
    }
    pub fn replica(&self) -> Replica {
        self.store.replica()
    }
    /// For a profile without an account: from now on this handle queues no
    /// outgoing item and keeps no recovery base, so local work is not bounded
    /// by the queue limit. What an earlier version queued is dropped. A later
    /// first upload has to be built from the stored documents.
    ///
    /// Returns `false`, and changes nothing, when the store shows any sign of
    /// a server (a cursor, an acknowledgement, a received or sent item, a
    /// waiting forget request): its queue is then owed to that server, even
    /// if the caller no longer finds the account. A profile whose account has
    /// never exchanged anything shows no such sign, so the caller must be
    /// sure the account is absent. The mode is not stored; call this after
    /// every open.
    pub fn keep_local(&mut self) -> Result<bool, Error> {
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        let synced: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sync_account) OR EXISTS(SELECT 1 FROM sync_control WHERE ack_seq<>?1 OR suspect=?1)
                    OR EXISTS(SELECT 1 FROM mailbox.inbox)
                    OR EXISTS(SELECT 1 FROM mailbox.handled)
                    OR EXISTS(SELECT 1 FROM mailbox.unverified)
                    OR EXISTS(SELECT 1 FROM mailbox.waiting)
                    OR EXISTS(SELECT 1 FROM mailbox.snapshot_inflight)
                    OR EXISTS(SELECT 1 FROM mailbox.outbox o LEFT JOIN mailbox.outbox_order q
                        ON o.item=q.item WHERE coalesce(q.sent,1)<>0)
                    OR EXISTS(SELECT 1 FROM sync_bases)
                    OR EXISTS(SELECT 1 FROM sync_forget)",
                [0u64.to_be_bytes().as_slice()],
                |r| r.get(0),
            )
            .map_err(|_| Error::Database)?;
        if synced || cursor(&tx)? != 0 {
            return Ok(false);
        }
        tx.execute_batch(
            "DELETE FROM mailbox.outbox_kind; DELETE FROM mailbox.outbox_order;
            DELETE FROM mailbox.outbox; DELETE FROM sync_pending;",
        )
        .map_err(|_| Error::Database)?;
        tx.commit().map_err(|_| Error::Database)?;
        self.store.local = true;
        Ok(true)
    }
    /// Once enrolled, an absent credential sidecar must never cause queue deletion.
    pub fn mark_account(&mut self) -> Result<(), Error> {
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        tx.execute("INSERT OR IGNORE INTO sync_account VALUES(1)", [])
            .map_err(|_| Error::Database)?;
        tx.commit().map_err(|_| Error::Database)?;
        self.store.local = false;
        Ok(())
    }

    /// True after [`Self::keep_local`] took effect on this handle.
    pub fn is_local(&self) -> bool {
        self.store.local
    }
    /// A scheduled round cannot start before unlock or for an accountless profile.
    pub fn scheduled_waits(active: Option<&Self>) -> bool {
        active.is_none_or(Self::is_local)
    }
    /// Walk the authoritative offline database under its exclusive profile lease.
    pub fn offline_document_page(
        &self,
        after: Option<DocumentId>,
    ) -> Result<Vec<DocumentId>, Error> {
        if !self.is_local() {
            return Err(Error::InvalidSequence);
        }
        self.document_page(after)
    }

    /// Bounded primary-key scan under the active profile's writer lease.
    pub fn document_page(&self, after: Option<DocumentId>) -> Result<Vec<DocumentId>, Error> {
        let mut query = self
            .store
            .db
            .prepare("SELECT id FROM documents WHERE id > ?1 ORDER BY id LIMIT 64")
            .map_err(|_| Error::Database)?;
        let lower = after.as_ref().map(|id| id.as_slice()).unwrap_or_default();
        query
            .query_map([lower], |r| r.get(0))
            .map_err(|_| Error::Database)?
            .collect::<Result<Vec<DocumentId>, _>>()
            .map_err(|_| Error::InvalidSchema)
    }

    /// Journal presentation pages skip unknown kinds. Synchronization and
    /// backup continue to enumerate the complete physical store.
    pub fn journal_page(&self, mut after: Option<DocumentId>) -> Result<Vec<DocumentId>, Error> {
        let mut visible = Vec::new();
        loop {
            let ids = self.document_page(after)?;
            if ids.is_empty() {
                return Ok(visible);
            }
            for id in ids {
                after = Some(id);
                if let Some(saved) = self.load(id)?
                    && saved.entry.kind().map_err(|_| Error::InvalidDocument)? == "entry"
                {
                    visible.push(id);
                    if visible.len() == 64 {
                        return Ok(visible);
                    }
                }
            }
        }
    }

    /// Preserve permanent local deletion markers while preparing an unselected database.
    pub fn copy_offline_retirements(&mut self, source: &Self) -> Result<(), Error> {
        if !source.is_local() || self.sync_selected()? {
            return Err(Error::InvalidSequence);
        }
        let tx = self.store.db.transaction().map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        let mut query = source
            .store
            .db
            .prepare("SELECT doc FROM sync_retired")
            .map_err(|_| Error::Database)?;
        let rows = query
            .query_map([], |row| row.get::<_, DocumentId>(0))
            .map_err(|_| Error::Database)?;
        for row in rows {
            tx.execute(
                "INSERT INTO sync_retired VALUES(?1)",
                [row.map_err(|_| Error::InvalidSchema)?],
            )
            .map_err(|_| Error::Database)?;
        }
        tx.commit().map_err(|_| Error::Database)
    }

    /// Local UI discovery, not an account-completeness/sync assertion.
    pub fn document_ids(&self, limit: usize) -> Result<Vec<DocumentId>, Error> {
        self.store.document_ids(limit)
    }
    pub fn protect_memory(&self) -> Result<(), Error> {
        self.store.protect_memory()
    }
    /// True once the document is purged here (locally or by a pulled purge
    /// marker): final, unlike a document this store has simply not seen.
    pub fn is_retired(&self, id: DocumentId) -> Result<bool, Error> {
        is_retired(&self.store.db, id)
    }
    pub fn cursor(&self) -> Result<u64, Error> {
        self.store.cursor()
    }
    /// sync-v1 §5.7 (CONF-08): forget the document's history once the server
    /// has ordered it. Until its epoch is stored the document keeps its history
    /// and its changes stay on this device: queued ones are fenced now, later
    /// ones are not queued, and the epoch carries their result instead. The
    /// epoch item is made after a pull ([`Self::prepare_forgets`]). Asking
    /// again while a request waits changes nothing.
    ///
    /// A document with a received item that is not applied yet answers
    /// [`Error::Unseen`]: its epoch could not be made, and the request would
    /// keep the document's edits on this device for as long as the item waits.
    pub fn request_forget(&mut self, id: DocumentId, expected: u64) -> Result<(), Error> {
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        if is_retired(&tx, id)? {
            return Err(Error::WrongEpoch);
        }
        let (_, _, revision) = row(&tx, id)?.ok_or(Error::StaleRevision)?;
        if revision != expected {
            return Err(Error::StaleRevision);
        }
        if self.store.local {
            // Nothing would ever make the epoch item: use `forget_history`.
            return Err(Error::InvalidSequence);
        }
        if !forget_pending(&tx, id)? {
            if has_waiting(&tx, id)? {
                return Err(Error::Unseen);
            }
            fence_queued(&tx, id)?;
            tx.execute("INSERT INTO sync_forget(doc) VALUES(?1)", [id.as_slice()])
                .map_err(|_| Error::Database)?;
        }
        tx.commit().map_err(|_| Error::Database)
    }
    /// True while a forget request for the document waits for the server.
    pub fn forget_requested(&self, id: DocumentId) -> Result<bool, Error> {
        forget_pending(&self.store.db, id)
    }
    /// Try again what waits: a transition under review (the local work that
    /// stood in its way may be gone) and what queued behind it. Each
    /// document is its own transaction; one that cannot move stays as it is.
    pub fn retry_waiting(&mut self, amk: &[u8; 32], version: u32, now: u64) -> Result<(), Error> {
        if !has_table(&self.store.db, "mailbox", "waiting")? {
            return Ok(());
        }
        let parts = (self.store.replica, self.store.budget, self.store.owner);
        let docs: Vec<Vec<u8>> = self
            .store
            .db
            .prepare("SELECT DISTINCT doc FROM mailbox.waiting ORDER BY doc")
            .map_err(|_| Error::Database)?
            .query_map([], |r| r.get(0))
            .map_err(|_| Error::Database)?
            .collect::<Result<_, _>>()
            .map_err(|_| Error::Database)?;
        for doc in docs {
            let doc = array(doc)?;
            loop {
                let result = self.apply_at_hook(
                    amk,
                    version,
                    Some(now),
                    ReadPosition::Parked(doc),
                    &mut |_| {},
                )?;
                if matches!(result, ApplyResult::PendingDependencies | ApplyResult::Gap) {
                    break;
                }
            }
            let keys = &Ring::new(amk, version, &self.keys).in_stream(self.stream);
            let tx = self
                .store
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|_| Error::Database)?;
            fence(&tx, self.store.owner, self.store.replica)?;
            settle_quietly(&tx, doc, None, parts, keys, Some(now))?;
            tx.commit().map_err(|_| Error::Database)?;
        }
        Ok(())
    }
    /// Scheduling metadata belongs to this local profile and survives agent restart.
    pub fn retry_due(&self, label: &str, now: u64) -> Result<bool, Error> {
        let db = &self.store.db;
        if !has_table(db, "main", "sync_retry")? {
            return Ok(true);
        }
        db.query_row("SELECT NOT EXISTS(SELECT 1 FROM sync_retry WHERE label=?1 AND (due IS NULL OR due>?2))",params![label,i64::try_from(now).map_err(|_|Error::InvalidDocument)?],|r|r.get(0)).map_err(|_|Error::Database)
    }
    pub fn record_retry(&self, label: &str, now: u64, code: Option<&str>) -> Result<(), Error> {
        let db = &self.store.db;
        if code == Some("E_SYNC_OFFLINE")
            || (code.is_none() && !has_table(db, "main", "sync_retry")?)
        {
            return Ok(());
        }
        let tx = db.unchecked_transaction().map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS sync_retry(label TEXT PRIMARY KEY, attempts INTEGER NOT NULL, due INTEGER)").map_err(|_|Error::Database)?;
        if code.is_none() {
            tx.execute("DELETE FROM sync_retry WHERE label=?1", [label])
                .map_err(|_| Error::Database)?;
        } else {
            let attempts: u32 = tx
                .query_row(
                    "SELECT COALESCE(MAX(attempts),0) FROM sync_retry WHERE label=?1",
                    [label],
                    |r| r.get(0),
                )
                .map_err(|_| Error::Database)?;
            let delay = if code == Some("E_SYNC_UNAVAILABLE") {
                let mut seed = Sha256::new();
                seed.update(self.store.replica.device_id);
                seed.update(label.as_bytes());
                seed.update(now.to_be_bytes());
                let jitter = 80 + u64::from(seed.finalize()[0]) % 41;
                let seconds = ((60u64 << attempts.min(9)).min(21600) * jitter / 100).min(21600);
                Some(
                    i64::try_from(now.saturating_add(seconds))
                        .map_err(|_| Error::InvalidDocument)?,
                )
            } else {
                None
            };
            tx.execute(
                "INSERT OR REPLACE INTO sync_retry VALUES(?1,?2,?3)",
                params![label, attempts.saturating_add(1), delay],
            )
            .map_err(|_| Error::Database)?;
        }
        tx.commit().map_err(|_| Error::Database)
    }
    pub fn diagnostic_checks(&self) -> (bool, bool, Option<i64>) {
        let db = &self.store.db;
        let flag = |sql| db.query_row(sql, [], |r| r.get::<_, i64>(0)).ok();
        let cipher = db
            .query_row("PRAGMA cipher_memory_security", [], |r| {
                r.get::<_, String>(0)
            })
            .ok();
        let protected = cipher.as_deref() == Some("1")
            && flag("PRAGMA temp_store") == Some(2)
            && flag("PRAGMA main.secure_delete") == Some(1)
            && flag("PRAGMA mailbox.secure_delete") == Some(1);
        let schema = super::check_versions(db).is_ok();
        (
            protected,
            schema,
            if schema {
                flag("SELECT count(*) FROM mailbox.outbox")
            } else {
                None
            },
        )
    }
    /// Retain the latest bounded diagnostic in the encrypted main database.
    pub fn save_diagnostic(&self, log: &str) -> Result<(), Error> {
        if log.len() > 4096 {
            return Err(Error::InvalidDocument);
        }
        let tx = self
            .store
            .db
            .unchecked_transaction()
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS diagnostic_run(id INTEGER PRIMARY KEY CHECK(id=1), report TEXT NOT NULL)").map_err(|_|Error::Database)?;
        tx.execute("INSERT OR REPLACE INTO diagnostic_run VALUES(1,?1)", [log])
            .map_err(|_| Error::Database)?;
        tx.commit().map_err(|_| Error::Database)
    }
    pub fn diagnostic_preview(&self) -> Result<String, Error> {
        self.store.db.query_row("SELECT report FROM diagnostic_run WHERE id=1 AND length(CAST(report AS BLOB))<=4096",[],|r|r.get(0)).map_err(|_|Error::Database)
    }
    /// Aggregate only this local stream; never disclose record ids or content.
    pub fn waiting_counts(&self) -> Result<(i64, std::collections::BTreeMap<u8, i64>), Error> {
        let db = &self.store.db;
        if !has_table(db, "mailbox", "waiting")? {
            return Ok(Default::default());
        }
        let docs = db
            .query_row("SELECT count(DISTINCT doc) FROM mailbox.waiting", [], |r| {
                r.get(0)
            })
            .map_err(|_| Error::Database)?;
        let mut st = db
            .prepare("SELECT reason,count(*) FROM mailbox.waiting GROUP BY reason")
            .map_err(|_| Error::Database)?;
        let counts = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|_| Error::Database)?
            .collect::<Result<_, _>>()
            .map_err(|_| Error::Database)?;
        Ok((docs, counts))
    }
    /// Explicit local abandon: keep every transition and one coverage marker.
    pub fn abandon_waiting(&mut self, doc: DocumentId) -> Result<(), Error> {
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        let filter = "doc=?1 AND (reason=7 OR (reason IN (1,3,4,6) AND kind=?2))";
        let args = params![doc.as_slice(), sync_item_v1::Kind::Change as u8];
        let (seq, epoch): (Option<Vec<u8>>, Option<Vec<u8>>) = tx
            .query_row(
                &format!("SELECT max(seq),max(epoch) FROM mailbox.waiting WHERE {filter}"),
                args,
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|_| Error::Database)?;
        if let (Some(seq), Some(epoch)) = (seq, epoch) {
            tx.execute(&format!("DELETE FROM mailbox.waiting WHERE {filter}"), args)
                .map_err(|_| Error::Database)?;
            tx.execute("INSERT INTO mailbox.waiting(doc,seq,epoch,kind,reason,ciphertext) VALUES(?1,?2,?3,?4,7,X'')",params![doc.as_slice(),seq,epoch,sync_item_v1::Kind::Change as u8]).map_err(|_|Error::Database)?;
        }
        tx.commit().map_err(|_| Error::Database)
    }
    /// document waits for a transition. Never-sent purge markers still go out.
    pub fn transition_holds(&self) -> Result<BTreeSet<[u8; 16]>, Error> {
        let mut stmt = self
            .store
            .db
            .prepare(&format!(
                "SELECT o.item FROM mailbox.outbox o
                 LEFT JOIN mailbox.outbox_order q USING(item)
                 LEFT JOIN mailbox.outbox_held h USING(item)
                 LEFT JOIN mailbox.outbox_kind k USING(item)
                 WHERE ((q.sent=0 AND k.kind IS NOT :purge) OR h.item IS NOT NULL)
                   AND {OUTBOX_TRANSITION}"
            ))
            .map_err(|_| Error::Database)?;
        stmt.query_map(
            rusqlite::named_params! {
                ":review": WAIT_REVIEW, ":start": WAIT_START, ":purge": sync_item_v1::Kind::Purge as u8
            },
            |r| r.get(0),
        )
        .map_err(|_| Error::Database)?
        .collect::<Result<_, _>>()
        .map_err(|_| Error::Database)
    }
    /// Documents with an epoch or purge that waits for the user's review.
    pub fn waiting_reviews(&self) -> Result<u64, Error> {
        if !has_table(&self.store.db, "mailbox", "waiting")? {
            return Ok(0);
        }
        let n: i64 = self
            .store
            .db
            .query_row(
                &format!(
                    "SELECT count(DISTINCT doc) FROM mailbox.waiting WHERE reason={WAIT_REVIEW}"
                ),
                [],
                |r| r.get(0),
            )
            .map_err(|_| Error::Database)?;
        u64::try_from(n).map_err(|_| Error::Database)
    }
    /// Items retained for a new reader in this stream, including their ordered followers.
    pub fn parked_items(&self) -> Result<u64, Error> {
        let count: i64 = self
            .store
            .db
            .query_row(
                "SELECT count(*) FROM mailbox.waiting WHERE reason=?1",
                [WAIT_PARKED],
                |r| r.get(0),
            )
            .map_err(|_| Error::Database)?;
        u64::try_from(count).map_err(|_| Error::Database)
    }
    /// Received items kept until they can be applied. Counts only.
    pub fn waiting_items(&self) -> Result<u64, Error> {
        if !has_table(&self.store.db, "mailbox", "waiting")? {
            return Ok(0);
        }
        let n: i64 = self
            .store
            .db
            .query_row("SELECT count(*) FROM mailbox.waiting", [], |r| r.get(0))
            .map_err(|_| Error::Database)?;
        u64::try_from(n).map_err(|_| Error::Database)
    }
    /// Forget requests still waiting for their epoch to be stored (sync-v1
    /// §5.7): not made yet (no pull since, a document holding an item this
    /// device cannot read or has not applied, a full queue) or sent and not
    /// answered.
    pub fn forget_requests(&self) -> Result<u64, Error> {
        if !has_table(&self.store.db, "main", "sync_forget")? {
            return Ok(0);
        }
        let n: i64 = self
            .store
            .db
            .query_row("SELECT count(*) FROM sync_forget", [], |r| r.get(0))
            .map_err(|_| Error::Database)?;
        Ok(n as u64)
    }
    /// Taking a logical backup before a locally known forget or purge settles
    /// can resurrect material the user asked to erase.
    pub fn backup_history_pending(&self, amk: &[u8; 32]) -> Result<bool, Error> {
        if self.is_local() {
            return Ok(false);
        }
        let db = &self.store.db;
        let epoch = sync_item_v1::Kind::Epoch as u8;
        let purge = sync_item_v1::Kind::Purge as u8;
        let pending: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sync_forget)
                 OR EXISTS(SELECT 1 FROM mailbox.outbox_kind WHERE kind IN (?1,?2))
                 OR EXISTS(SELECT 1 FROM mailbox.inbox WHERE kind IN (?1,?2))
                 OR EXISTS(SELECT 1 FROM mailbox.waiting WHERE kind IN (?1,?2))
                 OR EXISTS(
                    SELECT 1 FROM mailbox.inbox i JOIN documents d ON i.doc=d.id
                      WHERE i.epoch>d.epoch
                    UNION ALL
                    SELECT 1 FROM mailbox.waiting w JOIN documents d ON w.doc=d.id
                      WHERE w.epoch>d.epoch
                 )",
                params![epoch, purge],
                |row| row.get(0),
            )
            .map_err(|_| Error::Database)?;
        if pending {
            return Ok(true);
        }
        // A quarantined transition with a missing key can still take effect.
        // A forged routing header with a bad tag cannot veto future backups.
        let keys = Ring::new(amk, 1, &self.keys).in_stream(self.stream);
        let mut query = db
            .prepare(
                "SELECT u.seq FROM mailbox.unverified u JOIN documents d ON u.doc=d.id
              WHERE u.kind=?1 OR u.epoch>d.epoch",
            )
            .map_err(|_| Error::Database)?;
        let sequences = query
            .query_map([purge], |row| row.get::<_, Vec<u8>>(0))
            .map_err(|_| Error::Database)?;
        for sequence in sequences {
            let seq = number(sequence.map_err(|_| Error::Database)?)?;
            let item = unverified_row(db, seq, self.store.owner)?.ok_or(Error::InvalidSchema)?;
            match keys.open(&item.context, &item.ciphertext) {
                Ok(bytes)
                    if item.context.kind != sync_item_v1::Kind::Epoch || is_shallow(&bytes) =>
                {
                    return Ok(true);
                }
                Err(Error::MissingKey | Error::UnsupportedBody) => return Ok(true),
                Ok(_) | Err(Error::Crypto | Error::InvalidDocument) => (),
                Err(error) => return Err(error),
            }
        }
        Ok(false)
    }
    /// Н13 (CONF-10): these queued items are about to be sent. An item never
    /// sent is known not to be stored, so the progress check may run while it
    /// waits (held for its record's files).
    pub fn mark_sent(&mut self, items: &[[u8; 16]]) -> Result<(), Error> {
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        for item in items {
            // A new attempt makes any previous refusal obsolete. If its answer
            // is lost, this item must again defer the progress check.
            tx.execute(
                "DELETE FROM mailbox.outbox_held WHERE item=?1",
                [item.as_slice()],
            )
            .map_err(|_| Error::Database)?;
            // A concurrent edit may have folded an item since the queue was read.
            // Never submit the stale batch. Legacy unordered items still exist in outbox.
            if !tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM mailbox.outbox WHERE item=?1)",
                    [item.as_slice()],
                    |r| r.get::<_, bool>(0),
                )
                .map_err(|_| Error::Database)?
            {
                return Err(Error::StaleRevision);
            }
            tx.execute(
                "UPDATE mailbox.outbox_order SET sent=sent+1 WHERE item=?1",
                [item.as_slice()],
            )
            .map_err(|_| Error::Database)?;
        }
        tx.commit().map_err(|_| Error::Database)
    }
    /// A queued item the server refused (sync-v1 §5.1, §5.7). True: it left
    /// the outbox — the epoch of a forget request is made again after the next
    /// pull (or the other device's epoch or purge settles the request), and a
    /// purge marker refused by an already purged document is done. False: it
    /// stays; the next pull converts it (rebase, conflict copy) or it waits.
    pub fn refused(&mut self, item: [u8; 16], why: Refusal) -> Result<bool, Error> {
        self.refused_hook(item, why, |_| {})
    }
    fn refused_hook(
        &mut self,
        item: [u8; 16],
        why: Refusal,
        hook: impl Fn(u8),
    ) -> Result<bool, Error> {
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        // More than one attempt (or a legacy row without a counter) is
        // conservative: the count does not show whether an earlier attempt
        // was processed or answered. It might have stored the item before
        // the transition that now refuses it.
        let resent: bool = tx
            .query_row(
                "SELECT coalesce((SELECT sent FROM mailbox.outbox_order WHERE item=?1),2)>1",
                [item.as_slice()],
                |r| r.get(0),
            )
            .map_err(|_| Error::Database)?;
        let forget: Option<Vec<u8>> = tx
            .query_row(
                "SELECT doc FROM sync_forget WHERE item=?1",
                [item.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| Error::Database)?;
        let done = if let Some(doc) = forget {
            unqueue(&tx, &item)?;
            tx.execute(
                "UPDATE sync_forget SET item=NULL,epoch=NULL,revision=NULL,frontiers=NULL,snapshot=NULL WHERE doc=?1",
                [doc],
            )
            .map_err(|_| Error::Database)?;
            true
        } else {
            let kind: Option<u8> = tx
                .query_row(
                    "SELECT kind FROM mailbox.outbox_kind WHERE item=?1",
                    [item.as_slice()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|_| Error::Database)?;
            let purge = kind == Some(sync_item_v1::Kind::Purge as u8);
            if purge && why == Refusal::DocPurged {
                unqueue(&tx, &item)?;
                true
            } else {
                false
            }
        };
        // Only a permanent epoch/purge refusal belongs to the transition
        // hold. For example, a missing blob may become available on retry.
        let held = !done
            && matches!(why, Refusal::DocPurged | Refusal::StaleEpoch)
            && tx.execute(
                &format!("INSERT OR IGNORE INTO mailbox.outbox_held
                          SELECT o.item FROM mailbox.outbox o
                          WHERE o.item=:item AND {OUTBOX_TRANSITION}"),
                rusqlite::named_params! {":item": item.as_slice(), ":review": WAIT_REVIEW, ":start": WAIT_START},
            ).map_err(|_| Error::Database)? != 0;
        hook(1);
        if (done || held) && resent {
            note_unsettled(&tx)?;
        }
        hook(2);
        tx.commit().map_err(|_| Error::Database)?;
        hook(3);
        Ok(done)
    }
    /// Documents with more than `changes` applied changes or `bytes` of change
    /// ciphertext since their last snapshot or epoch (STO-05).
    pub fn compaction_due(&self, changes: u64, bytes: u64) -> Result<Vec<DocumentId>, Error> {
        let mut s = self
            .store
            .db
            .prepare("SELECT doc FROM sync_compaction WHERE changes>?1 OR bytes>?2 ORDER BY doc")
            .map_err(|_| Error::Database)?;
        let rows = s
            .query_map(
                params![
                    i64::try_from(changes).unwrap_or(i64::MAX),
                    i64::try_from(bytes).unwrap_or(i64::MAX)
                ],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .map_err(|_| Error::Database)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(array(r.map_err(|_| Error::Database)?)?);
        }
        Ok(out)
    }
    /// A `snapshot` item for `/sync/v1/snapshot` covering everything through
    /// the cursor (SYNC-07). Only when the document's local state is exactly
    /// the applied server log: no unsent or unacknowledged own work, and every
    /// own acknowledged item already pulled back. `None` when not eligible now
    /// or when the state exceeds the inline limit (blobs, STO-06, not yet).
    pub fn compaction_snapshot(
        &mut self,
        id: DocumentId,
        amk: &[u8; 32],
        version: u32,
    ) -> Result<Option<EncryptedItem>, Error> {
        let keys = &Ring::new(amk, version, &self.keys).in_stream(self.stream);
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        let covers = cursor(&tx)?;
        let ack = number(
            tx.query_row("SELECT ack_seq FROM sync_control WHERE id=1", [], |r| {
                r.get(0)
            })
            .map_err(|_| Error::Database)?,
        )?;
        let busy: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sync_pending WHERE doc=?1) OR EXISTS(SELECT 1 FROM mailbox.outbox WHERE doc=?1) OR EXISTS(SELECT 1 FROM sync_forget WHERE doc=?1)",
                [id.as_slice()],
                |r| r.get(0),
            )
            .map_err(|_| Error::Database)?;
        if covers == 0
            || ack > covers
            || busy
            || is_retired(&tx, id)?
            || unseen_here(&tx, id, keys)?
        {
            return Ok(None);
        }
        let Some((epoch, bytes, _)) = row(&tx, id)? else {
            return Ok(None);
        };
        let mut item = [0; 16];
        getrandom::fill(&mut item).map_err(|_| Error::EntropyUnavailable)?;
        if item == [0; 16] {
            return Err(Error::EntropyUnavailable);
        }
        let context = sync_item_v1::Context {
            owner_id: self.store.owner,
            doc_id: id,
            item_id: item,
            device_id: self.store.replica.device_id,
            key_version: version,
            kind: sync_item_v1::Kind::Snapshot,
            epoch,
            covers_up_to_seq: Some(covers),
        };
        if bytes.len() > keys.body_limit(&context)? {
            return Ok(None);
        }
        let ciphertext = keys.seal(&context, &bytes)?;
        // CONF-10: kept until its response is seen, so a lost one is sent
        // again and its seq counted as this device's ([`Self::snapshot_settled`]).
        tx.execute(
            "INSERT INTO mailbox.snapshot_inflight VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![
                item.as_slice(),
                id.as_slice(),
                context.device_id.as_slice(),
                version,
                epoch.to_be_bytes().as_slice(),
                covers.to_be_bytes().as_slice(),
                &ciphertext
            ],
        )
        .map_err(|_| Error::Database)?;
        tx.commit().map_err(|_| Error::Database)?;
        Ok(Some(EncryptedItem {
            context,
            ciphertext,
        }))
    }
    pub fn initial_snapshot(&self) -> Result<Option<EncryptedItem>, Error> {
        Ok(self.read_snapshots(true)?.pop())
    }

    /// Compaction snapshots sent without a seen response (CONF-10): the caller
    /// sends each again (the server answers `duplicate` with its seq if it had
    /// stored it) and then settles it.
    pub fn inflight_snapshots(&self) -> Result<Vec<EncryptedItem>, Error> {
        self.read_snapshots(false)
    }
    fn read_snapshots(&self, initial: bool) -> Result<Vec<EncryptedItem>, Error> {
        let query = if initial {
            "SELECT item,doc,device,version,epoch,covers,ciphertext FROM mailbox.snapshot_inflight WHERE covers=zeroblob(8) ORDER BY item LIMIT 1"
        } else {
            "SELECT item,doc,device,version,epoch,covers,ciphertext FROM mailbox.snapshot_inflight WHERE covers<>zeroblob(8) ORDER BY item"
        };
        let mut s = self.store.db.prepare(query).map_err(|_| Error::Database)?;
        let rows = s
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, u32>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                    r.get::<_, Vec<u8>>(6)?,
                ))
            })
            .map_err(|_| Error::Database)?;
        let mut out = Vec::new();
        for row in rows {
            let (item, doc, device, version, epoch, covers, ciphertext) =
                row.map_err(|_| Error::Database)?;
            out.push(EncryptedItem {
                context: sync_item_v1::Context {
                    owner_id: self.store.owner,
                    doc_id: array(doc)?,
                    item_id: array(item)?,
                    device_id: array(device)?,
                    key_version: version,
                    kind: sync_item_v1::Kind::Snapshot,
                    epoch: number(epoch)?,
                    covers_up_to_seq: Some(number(covers)?),
                },
                ciphertext,
            });
        }
        Ok(out)
    }
    /// The response to a compaction snapshot was seen: `Some(seq)` when the
    /// server stored it (counted as this device's, CONF-10), `None` when it
    /// refused it (purged document, newer epoch).
    pub fn snapshot_settled(&mut self, item: [u8; 16], seq: Option<u64>) -> Result<(), Error> {
        if let Some(seq) = seq {
            valid_seq(seq)?;
        }
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        tx.execute(
            "DELETE FROM mailbox.snapshot_inflight WHERE item=?1",
            [item.as_slice()],
        )
        .map_err(|_| Error::Database)?;
        if let Some(seq) = seq {
            tx.execute(
                "UPDATE sync_control SET ack_seq=max(ack_seq,?1) WHERE id=1",
                [seq.to_be_bytes().as_slice()],
            )
            .map_err(|_| Error::Database)?;
        }
        tx.commit().map_err(|_| Error::Database)
    }
    /// Own-device progress outside the outbox, such as a snapshot this device
    /// uploaded (CONF-10): raises the receipt high-water that
    /// [`Self::verify_device_progress`] compares with the server's.
    pub fn record_own_seq(&mut self, seq: u64) -> Result<(), Error> {
        valid_seq(seq)?;
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        tx.execute(
            "UPDATE sync_control SET ack_seq=max(ack_seq,?1) WHERE id=1",
            [seq.to_be_bytes().as_slice()],
        )
        .map_err(|_| Error::Database)?;
        tx.commit().map_err(|_| Error::Database)
    }
    /// Caller supplies authenticated own-device server progress. Suspicion requires
    /// Store::restore and a new peer; it is not repaired by guessing a cursor.
    pub fn verify_device_progress(&mut self, server_seq: u64) -> Result<(), Error> {
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        let local = number(
            tx.query_row("SELECT ack_seq FROM sync_control WHERE id=1", [], |r| {
                r.get(0)
            })
            .map_err(|_| Error::Database)?,
        )?;
        // After Store::restore the flag names the retired peer: what the server
        // holds from this device was written by it, so it is adopted once.
        // The same for an item dropped from the queue with its outcome
        // unknown (Н24, `note_unsettled`).
        let retired: Option<Vec<u8>> = tx
            .query_row("SELECT suspect FROM sync_control WHERE id=1", [], |r| {
                r.get(0)
            })
            .map_err(|_| Error::Database)?;
        if retired.is_some() {
            tx.execute(
                "UPDATE sync_control SET ack_seq=max(ack_seq,?1),suspect=NULL WHERE id=1",
                [server_seq.to_be_bytes().as_slice()],
            )
            .map_err(|_| Error::Database)?;
            return tx.commit().map_err(|_| Error::Database);
        }
        let suspect = server_seq > local;
        if suspect {
            tx.execute(
                "UPDATE sync_control SET suspect=?1 WHERE id=1",
                [self.store.replica.peer_id.to_be_bytes().as_slice()],
            )
            .map_err(|_| Error::Database)?;
        }
        tx.commit().map_err(|_| Error::Database)?;
        if suspect {
            Err(Error::RestoreRequired)
        } else {
            Ok(())
        }
    }
    /// Caller-authenticated append ack. Out-of-order acks advance only the
    /// own-device receipt high-water (ack_seq); the per-document recovery base
    /// never advances across an earlier unacked local dependency.
    pub fn acknowledge(&mut self, item: [u8; 16], seq: u64) -> Result<(), Error> {
        self.ack_hook(item, seq, None)
    }
    /// [`Self::acknowledge`] that can also complete a forget request whose
    /// document was edited after its epoch was made (an interrupted round): the
    /// later edits are carried onto the stored epoch and queued with the current
    /// AMK version.
    pub fn acknowledge_at(
        &mut self,
        item: [u8; 16],
        seq: u64,
        amk: &[u8; 32],
        version: u32,
    ) -> Result<(), Error> {
        self.ack_hook(item, seq, Some((amk, version)))
    }
    fn ack_hook(
        &mut self,
        item: [u8; 16],
        seq: u64,
        keys: Option<(&[u8; 32], u32)>,
    ) -> Result<(), Error> {
        valid_seq(seq)?;
        let ring =
            keys.map(|(amk, version)| Ring::new(amk, version, &self.keys).in_stream(self.stream));
        let keys = ring.as_ref();
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        let parts = (self.store.replica, self.store.budget, self.store.owner);
        if complete_forget(&tx, item, seq, parts, keys, false)? != OwnEpoch::NotOwn {
            return tx.commit().map_err(|_| Error::Database);
        }
        let doc: Option<Vec<u8>> = tx
            .query_row(
                "SELECT doc FROM sync_pending WHERE item=?1",
                [item.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| Error::Database)?;
        let Some(doc) = doc else {
            // A queued purge marker has no recovery row; its ack still removes
            // it from the outbox and records own-device progress.
            let queued = tx
                .execute(
                    "DELETE FROM mailbox.outbox WHERE item=?1",
                    [item.as_slice()],
                )
                .map_err(|_| Error::Database)?;
            if queued > 0 {
                unqueue(&tx, &item)?;
                tx.execute(
                    "UPDATE sync_control SET ack_seq=max(ack_seq,?1) WHERE id=1",
                    [seq.to_be_bytes().as_slice()],
                )
                .map_err(|_| Error::Database)?;
                tx.commit().map_err(|_| Error::Database)?;
            }
            return Ok(());
        };
        tx.execute(
            "UPDATE sync_pending SET acked=1 WHERE item=?1",
            [item.as_slice()],
        )
        .map_err(|_| Error::Database)?;
        unqueue(&tx, &item)?;
        let old = number(
            tx.query_row("SELECT ack_seq FROM sync_control WHERE id=1", [], |r| {
                r.get(0)
            })
            .map_err(|_| Error::Database)?,
        )?;
        tx.execute(
            "UPDATE sync_control SET ack_seq=?1 WHERE id=1",
            [old.max(seq).to_be_bytes().as_slice()],
        )
        .map_err(|_| Error::Database)?;
        loop {
            let head:Option<AckRow>=tx.query_row("SELECT item,epoch,snapshot,acked FROM sync_pending WHERE doc=?1 ORDER BY revision LIMIT 1",[&doc],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(|_|Error::Database)?;
            let Some((item, epoch, bytes, true)) = head else {
                break;
            };
            set_base(
                &tx,
                &Packet {
                    doc_id: array(doc.clone())?,
                    epoch: number(epoch)?,
                    bytes,
                },
            )?;
            tx.execute("DELETE FROM sync_pending WHERE item=?1", [item])
                .map_err(|_| Error::Database)?;
        }
        tx.commit().map_err(|_| Error::Database)
    }
    /// Server-attested empty numbers (SYNC-03). An authenticated pull page for
    /// `(since, through]` lists every visible item, so a number in that range
    /// without a received inbox row was removed or never assigned. Call only
    /// after the page's items were durably received. Advances the cursor across
    /// such numbers, stopping before the first received item and never past
    /// `through`; a later delivery of a skipped number is refused. Returns the
    /// new cursor.
    pub fn skip_empty(&mut self, through: u64) -> Result<u64, Error> {
        if through > i64::MAX as u64 {
            return Err(Error::InvalidSequence);
        }
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        let current = cursor(&tx)?;
        if through <= current {
            return Ok(current);
        }
        let next: Option<Vec<u8>> = tx
            .query_row(
                "SELECT min(seq) FROM mailbox.inbox WHERE seq>?1",
                [current.to_be_bytes().as_slice()],
                |r| r.get(0),
            )
            .map_err(|_| Error::Database)?;
        let target = match next.map(number).transpose()? {
            Some(n) => through.min(n - 1),
            None => through,
        };
        if target > current {
            tx.execute(
                "UPDATE identity SET cursor=?1 WHERE id=1",
                [target.to_be_bytes().as_slice()],
            )
            .map_err(|_| Error::Database)?;
            tx.execute(
                "UPDATE mailbox.transport SET floor=?1 WHERE id=1",
                [target.to_be_bytes().as_slice()],
            )
            .map_err(|_| Error::Database)?;
        }
        tx.commit().map_err(|_| Error::Database)?;
        Ok(target.max(current))
    }
    /// Applies the next contiguous item. A pulled epoch or purge transition
    /// needs `apply_next_at` (it may create a conflict copy) and fails here.
    pub fn apply_next(&mut self, amk: &[u8; 32], version: u32) -> Result<ApplyResult, Error> {
        self.apply_hook(amk, version, None, |_| {})
    }
    /// Like `apply_next`, and also applies a pulled `epoch` (CONF-08) or
    /// `purge` marker (CONF-06) the way a checkpoint does: unsent work of the
    /// old epoch is rebased or moved into a notified conflict copy created at
    /// `created_at`; a purged document is retired. A change of a newer epoch
    /// whose epoch item was compacted away waits for its covering snapshot.
    pub fn apply_next_at(
        &mut self,
        amk: &[u8; 32],
        version: u32,
        created_at: u64,
    ) -> Result<ApplyResult, Error> {
        self.apply_hook(amk, version, Some(created_at), |_| {})
    }
    fn apply_hook(
        &mut self,
        amk: &[u8; 32],
        version: u32,
        created_at: Option<u64>,
        mut hook: impl FnMut(u8),
    ) -> Result<ApplyResult, Error> {
        self.apply_at_hook(amk, version, created_at, ReadPosition::Next, &mut hook)
    }

    /// Apply one authenticated transition ahead of the blocked inbox head.
    /// Its receipt and effects commit together without advancing the floor.
    pub fn relieve_waiting(
        &mut self,
        amk: &[u8; 32],
        version: u32,
        at: u64,
        through: u64,
    ) -> Result<bool, Error> {
        let head = self
            .cursor()?
            .checked_add(1)
            .ok_or(Error::CounterExhausted)?;
        let mut after = head;
        loop {
            let seq: Option<Vec<u8>> = self.store.db.query_row(
                "SELECT MIN(i.seq) FROM mailbox.inbox i WHERE i.seq>?1 AND i.seq<=?2 AND (i.doc=(SELECT doc FROM mailbox.inbox WHERE seq=?3) OR EXISTS(SELECT 1 FROM mailbox.waiting w WHERE w.doc=i.doc))",
                params![after.to_be_bytes().as_slice(), through.to_be_bytes().as_slice(),head.to_be_bytes().as_slice()], |r| r.get(0)).map_err(|_| Error::Database)?;
            let Some(seq) = seq else { return Ok(false) };
            after = number(seq)?;
            match self.apply_at_hook(
                amk,
                version,
                Some(at),
                ReadPosition::Ahead(after),
                &mut |_| {},
            )? {
                ApplyResult::PendingDependencies | ApplyResult::Gap => continue,
                _ => return Ok(true),
            }
        }
    }
    fn apply_at_hook(
        &mut self,
        amk: &[u8; 32],
        version: u32,
        created_at: Option<u64>,
        position: ReadPosition,
        mut hook: impl FnMut(u8),
    ) -> Result<ApplyResult, Error> {
        let keys = &Ring::new(amk, version, &self.keys).in_stream(self.stream);
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        let seq = match position {
            ReadPosition::Next => cursor(&tx)?.checked_add(1).ok_or(Error::CounterExhausted)?,
            ReadPosition::Ahead(seq) => seq,
            ReadPosition::Parked(doc) => {
                let head: Option<Vec<u8>> = tx
                    .query_row(
                        "SELECT min(seq) FROM mailbox.waiting WHERE doc=?1 AND reason=?2",
                        params![doc.as_slice(), WAIT_PARKED],
                        |r| r.get(0),
                    )
                    .map_err(|_| Error::Database)?;
                let Some(head) = head else {
                    return Ok(ApplyResult::Gap);
                };
                number(head)?
            }
        };
        let replay = matches!(position, ReadPosition::Parked(_));
        let item = if replay {
            queued_row(&tx, "mailbox.waiting", seq, self.store.owner)?
        } else {
            inbox_row(&tx, seq, self.store.owner)?
        };
        let Some(item) = item else {
            return Ok(ApplyResult::Gap);
        };
        let kind = item.context.kind;
        // KEY-03: an item that does not decrypt (or is not a valid epoch) is
        // kept aside with a notice and the queue moves on; a missing AMK
        // version is `MissingKey` (the caller fetches it, nothing moves).
        let opened = keys.open(&item.context, &item.ciphertext);
        let doc = item.context.doc_id;
        if kind != sync_item_v1::Kind::Purge
            && (opened == Err(Error::UnsupportedBody)
                || (!replay && opened.is_ok() && has_parked(&tx, doc)?))
            && !is_retired(&tx, doc)?
        {
            if !matches!(position, ReadPosition::Next)
                || !keep_waiting(&tx, seq, &item, WAIT_PARKED, false)?
            {
                return Ok(ApplyResult::PendingDependencies);
            }
            return finish(tx, seq, &item, Step::Waiting, &mut hook);
        }
        if replay {
            // Replace the parked row and its receipt together with the ordinary apply outcome.
            drop_waiting(&tx, seq)?;
            let removed = tx
                .execute(
                    "DELETE FROM mailbox.handled WHERE seq=?1 AND digest=?2",
                    params![seq.to_be_bytes().as_slice(), fingerprint(&item)?],
                )
                .map_err(|_| Error::Database)?;
            if removed != 1 {
                return Err(Error::InvalidSequence);
            }
        }
        let bytes = match opened {
            Ok(b) if kind == sync_item_v1::Kind::Epoch && !is_shallow(&b) => None,
            Ok(b) => Some(b),
            Err(Error::Crypto | Error::InvalidDocument | Error::UnsupportedBody) => None,
            Err(e) => return Err(e),
        };
        let Some(bytes) = bytes else {
            unverified(&tx, seq, &item)?;
            return finish(tx, seq, &item, Step::Quarantined, &mut hook);
        };
        let packet = Packet {
            doc_id: item.context.doc_id,
            epoch: item.context.epoch,
            bytes,
        };
        let parts = (self.store.replica, self.store.budget, self.store.owner);
        let doc = packet.doc_id;
        let change = kind == sync_item_v1::Kind::Change;
        // A document that waits for a transition (an epoch or purge under
        // review, or a newer epoch whose start has not arrived) takes its
        // later items in order, behind it. A purge and the start of a newer
        // epoch are transitions themselves and are handled below.
        if kind != sync_item_v1::Kind::Purge && queues(&tx, doc)? {
            // Rows a finished transition left behind go first.
            settle_quietly(&tx, doc, None, parts, keys, created_at)?;
            let newer = !change && row(&tx, doc)?.is_some_and(|x| x.0 < packet.epoch);
            if !newer && queues(&tx, doc)? {
                if !keep_waiting(&tx, seq, &item, WAIT_BEHIND, !change)? {
                    return Ok(ApplyResult::PendingDependencies);
                }
                if let Some(covers) = item.context.covers_up_to_seq {
                    // One snapshot waits per document, not one for every
                    // compaction another device makes meanwhile.
                    shelve(
                        &tx,
                        &format!(
                            "doc=?1 AND reason={WAIT_BEHIND} AND kind={} AND epoch<=?2 AND seq<=?3",
                            sync_item_v1::Kind::Snapshot as u8
                        ),
                        &[&doc, &packet.epoch.to_be_bytes(), &covers.to_be_bytes()],
                    )?;
                }
                return finish(tx, seq, &item, Step::Waiting, &mut hook);
            }
        }
        let old = row(&tx, doc)?;
        let retired = is_retired(&tx, doc)?;
        if kind == sync_item_v1::Kind::Purge
            && created_at.is_some()
            && !retired
            && let Some((n, true)) = purge_review_row(&tx, doc)?
        {
            // The checkpoint already asked for this decision. Keep its
            // position and notice, and replace the itemless row in place.
            // As on ordinary purge delivery, the authenticated kind is the marker.
            let c = &item.context;
            tx.execute(
                "UPDATE mailbox.waiting SET seq=?2,origin=0,item=?3,device=?4,version=?5,epoch=?6,ciphertext=?7 WHERE n=?1",
                params![n, seq.to_be_bytes().as_slice(), c.item_id.as_slice(), c.device_id.as_slice(), c.key_version, c.epoch.to_be_bytes().as_slice(), &item.ciphertext],
            ).map_err(|_| Error::Database)?;
            return finish(tx, seq, &item, Step::Review, &mut hook);
        }
        // The item's own content, merged into its document: applied, kept
        // apart, or (`None`, no room) left in the inbox. `aside`: waiting is
        // pointless for a document with an unverified item, because what the
        // item would have provided never arrives (a later snapshot does).
        let absorb = |tx: &Connection, aside: bool| -> Result<Option<Step>, Error> {
            match merge_whole(tx, &packet, parts, keys, seq) {
                Ok(true) => Ok(Some(Step::Applied)),
                Ok(false) if aside && blocked(tx, doc)? => {
                    unverified(tx, seq, &item)?;
                    Ok(Some(Step::Quarantined))
                }
                // Only this item waits: the cursor passes it and the other
                // documents, and the independent items of this one, go on.
                Ok(false) if keep_waiting(tx, seq, &item, WAIT_DEPENDENCIES, false)? => {
                    Ok(Some(Step::Waiting))
                }
                Ok(false) => Ok(None),
                // Refused, and the fault is the item's own: it is kept and
                // marked. Any other failure (this device's document, its
                // recovery base, a limit) says nothing about the item and
                // stays an error, so the item is tried again.
                Err(Error::InvalidDocument) if undecodable(&packet) => {
                    if !keep_waiting(tx, seq, &item, WAIT_UNAPPLIED, false)? {
                        return Ok(None);
                    }
                    unapplied(tx, &item)?;
                    Ok(Some(Step::Waiting))
                }
                Err(e) => Err(e),
            }
        };
        // sync-v1 §5.7: this device's own forget epoch, pulled back before its
        // answer was seen (lost, or held back with its record): it completes the
        // request; it is never a conflict with this device's own work.
        let own_epoch = if kind == sync_item_v1::Kind::Epoch {
            complete_forget(&tx, item.context.item_id, seq, parts, Some(keys), true)?
        } else {
            OwnEpoch::NotOwn
        };
        // The document's epoch moved although the item itself waits.
        let mut moved = false;
        let step = if own_epoch == OwnEpoch::Completed {
            Step::Applied
        } else if own_epoch == OwnEpoch::Review {
            Step::Review
        } else if kind == sync_item_v1::Kind::Purge {
            let at = created_at.ok_or(Error::WrongEpoch)?;
            if retired {
                // Purged here too: a retired document queues nothing but its
                // own purge marker, which is now redundant (sync-v1 §5.7).
                note_dropped(&tx, doc)?;
                for sql in [
                    "DELETE FROM mailbox.outbox_kind WHERE item IN (SELECT item FROM mailbox.outbox WHERE doc=?1)",
                    "DELETE FROM mailbox.outbox_order WHERE item IN (SELECT item FROM mailbox.outbox WHERE doc=?1)",
                    "DELETE FROM mailbox.outbox WHERE doc=?1",
                ] {
                    tx.execute(sql, [doc.as_slice()])
                        .map_err(|_| Error::Database)?;
                }
                Step::Applied
            } else if purge_received(&tx, doc, old, parts, keys, at)? {
                Step::Applied
            } else {
                Step::Review
            }
        } else if retired || old.as_ref().is_some_and(|x| x.0 > packet.epoch) {
            // CONF-08/CONF-06: superseded or purged text is not kept.
            tx.execute(
                "INSERT INTO mailbox.quarantine(doc,item,device,version,kind,epoch,covers,ciphertext) VALUES(?1,?2,?3,?4,?5,?6,?7,X'')",
                params![
                    doc.as_slice(),
                    item.context.item_id.as_slice(),
                    item.context.device_id.as_slice(),item.context.key_version,item.context.kind as u8,item.context.epoch.to_be_bytes().as_slice(),item.context.covers_up_to_seq.map(|v|v.to_be_bytes().to_vec()),
                ],
            )
            .map_err(|_| Error::Database)?;
            notice(
                &tx,
                doc,
                None,
                packet.epoch,
                old.as_ref().map_or(packet.epoch, |x| x.0),
                Some(RecoveryReason::UnavailableBase),
                &[],
            )?;
            Step::Quarantined
        } else if let Some(current) = old.filter(|x| x.0 < packet.epoch) {
            let at = created_at.ok_or(Error::WrongEpoch)?;
            let start = if change {
                epoch_start(&tx, &packet, seq, self.store.owner, keys)?
            } else {
                Some(packet.clone())
            };
            match start {
                None if blocked(&tx, doc)? => {
                    unverified(&tx, seq, &item)?;
                    Step::Quarantined
                }
                // The start of its epoch has not arrived: it waits for it.
                None if keep_waiting(&tx, seq, &item, WAIT_START, false)? => Step::Waiting,
                None => return Ok(ApplyResult::PendingDependencies),
                Some(start) => {
                    if !install_epoch(&tx, &start, current, parts, keys, at)? {
                        if !change {
                            Step::Review
                        } else if keep_waiting(&tx, seq, &item, WAIT_START, false)? {
                            // Its start is still in the inbox and asks for
                            // the review itself when its turn comes.
                            Step::Waiting
                        } else {
                            return Ok(ApplyResult::PendingDependencies);
                        }
                    } else if change {
                        moved = true;
                        match absorb(&tx, false)? {
                            Some(step) => step,
                            None => return Ok(ApplyResult::PendingDependencies),
                        }
                    } else {
                        Step::Applied
                    }
                }
            }
        } else {
            match absorb(&tx, true)? {
                Some(step) => step,
                None => return Ok(ApplyResult::PendingDependencies),
            }
        };
        if step == Step::Review {
            // The item is kept and the cursor passes it: only this document
            // waits for the user. A transition is never refused for room.
            keep_waiting(&tx, seq, &item, WAIT_REVIEW, true)?;
            if kind != sync_item_v1::Kind::Purge {
                // One start waits per document: this one, an epoch or a
                // later snapshot of it, replaces an earlier one.
                shelve(
                    &tx,
                    &format!(
                        "doc=?1 AND reason={WAIT_REVIEW} AND kind<>{} AND epoch<=?2 AND seq<>?3",
                        sync_item_v1::Kind::Purge as u8
                    ),
                    &[&doc, &packet.epoch.to_be_bytes(), &seq.to_be_bytes()],
                )?;
            }
        }
        if step == Step::Applied {
            count_for_compaction(&tx, doc, kind, item.ciphertext.len())?;
        }
        if step == Step::Applied && kind == sync_item_v1::Kind::Purge {
            clear_retired_waiting(&tx, doc)?;
        } else if step == Step::Applied || moved {
            let covers = (kind == sync_item_v1::Kind::Snapshot && step == Step::Applied)
                .then_some(item.context.covers_up_to_seq)
                .flatten();
            settle_quietly(&tx, doc, covers, parts, keys, created_at)?;
        }
        finish(tx, seq, &item, step, &mut hook)
    }
    /// KEY-03 quarantine: received items that did not decrypt or verify, kept
    /// whole for review. Never applied or deleted by sync.
    pub fn unverified(&self) -> Result<Vec<EncryptedItem>, Error> {
        let mut s = self
            .store
            .db
            .prepare("SELECT seq FROM mailbox.unverified ORDER BY seq")
            .map_err(|_| Error::Database)?;
        let seqs: Vec<Vec<u8>> = s
            .query_map([], |r| r.get(0))
            .map_err(|_| Error::Database)?
            .collect::<Result<_, _>>()
            .map_err(|_| Error::Database)?;
        let mut out = Vec::new();
        for seq in seqs {
            out.push(
                unverified_row(&self.store.db, number(seq)?, self.store.owner)?
                    .ok_or(Error::InvalidSchema)?,
            );
        }
        Ok(out)
    }
    /// KEY-03 for an item whose AMK version cannot be obtained authentically
    /// (its envelope failed verification): quarantine the next queued item as
    /// unverified and move on. None when nothing is queued.
    pub fn quarantine_next(&mut self) -> Result<Option<u64>, Error> {
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        let seq = cursor(&tx)?.checked_add(1).ok_or(Error::CounterExhausted)?;
        let Some(item) = inbox_row(&tx, seq, self.store.owner)? else {
            return Ok(None);
        };
        unverified(&tx, seq, &item)?;
        finish(tx, seq, &item, Step::Quarantined, &mut |_| {})?;
        Ok(Some(seq))
    }
}
/// Why a row of `mailbox.waiting` waits.
const WAIT_DEPENDENCIES: u8 = 1;
/// An epoch or purge that needs the user's review.
const WAIT_REVIEW: u8 = 2;
/// Queued, in order, behind a transition of its document.
const WAIT_BEHIND: u8 = 3;
/// A change of a newer epoch whose start has not arrived.
const WAIT_START: u8 = 4;
const WAIT_PARKED: u8 = 5;
fn has_parked(tx: &Connection, doc: DocumentId) -> Result<bool, Error> {
    tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM mailbox.waiting WHERE doc=?1 AND reason=?2)",
        params![doc.as_slice(), WAIT_PARKED],
        |row| row.get(0),
    )
    .map_err(|_| Error::Database)
}
const WAIT_UNAPPLIED: u8 = 6;
/// Room for received items that wait: rows, and their ciphertext in total.
const WAITING_ROWS: i64 = 1024;
const WAITING_BYTES: i64 = 64 << 20;

// A row queued behind a transition can survive the head being resolved.
// Such rows preserve inbound order but are not themselves push holds.
const OUTBOX_TRANSITION: &str = "EXISTS(SELECT 1 FROM mailbox.waiting w
                                       WHERE w.doc=o.doc AND (w.reason IN (:review,:start) OR (w.reason=7 AND w.epoch>coalesce((SELECT epoch FROM documents WHERE id=w.doc),X'0000000000000000'))))";
/// Run `f` so that it leaves nothing behind when it fails.
fn whole<T>(tx: &Connection, f: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
    tx.execute_batch("SAVEPOINT item")
        .map_err(|_| Error::Database)?;
    let done = f();
    tx.execute_batch(if done.is_ok() {
        "RELEASE item"
    } else {
        "ROLLBACK TO item; RELEASE item"
    })
    .map_err(|_| Error::Database)?;
    done
}
/// [`merge`], leaving nothing behind when the item's content is refused.
fn merge_whole(
    tx: &Connection,
    packet: &Packet,
    parts: Parts,
    keys: &Ring,
    seq: u64,
) -> Result<bool, Error> {
    whole(tx, || merge(tx, packet, parts, keys, seq))
}
/// True when the item's bytes are not a document update at all. Only then
/// is a refused merge the item's own fault.
fn undecodable(packet: &Packet) -> bool {
    loro::LoroDoc::new().import(&packet.bytes).is_err()
}
/// Keep a received item apart until it can be applied. False when there is
/// no room (never when `must`). The first kept item moves both layout versions to 2, in the
/// caller's transaction: a build from before this table reads the cursor as
/// "applied up to here" and must not open such a store.
fn keep_waiting(
    tx: &Connection,
    seq: u64,
    item: &EncryptedItem,
    reason: u8,
    must: bool,
) -> Result<bool, Error> {
    // An epoch, snapshot or purge that can resolve a hold must fit.
    if !must && !has_waiting_space(tx, item)? {
        return Ok(false);
    }
    insert_waiting(tx, seq, item, reason, 0)?;
    Ok(true)
}
fn has_waiting_space(tx: &Connection, item: &EncryptedItem) -> Result<bool, Error> {
    let (rows, bytes): (i64, i64) = tx
        .query_row(
            "SELECT count(*),coalesce(sum(length(ciphertext)),0) FROM mailbox.waiting WHERE reason<>7",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| Error::Database)?;
    let size = i64::try_from(item.ciphertext.len()).map_err(|_| Error::Database)?;
    Ok(rows < WAITING_ROWS && bytes.saturating_add(size) <= WAITING_BYTES)
}
fn insert_waiting(
    tx: &Connection,
    seq: u64,
    item: &EncryptedItem,
    reason: u8,
    origin: u8,
) -> Result<i64, Error> {
    let c = &item.context;
    tx.execute(
        "INSERT INTO mailbox.waiting(doc,seq,reason,origin,item,device,version,kind,epoch,covers,ciphertext) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        params![
            c.doc_id.as_slice(), seq.to_be_bytes().as_slice(), reason, origin,
            c.item_id.as_slice(), c.device_id.as_slice(), c.key_version, c.kind as u8,
            c.epoch.to_be_bytes().as_slice(),
            c.covers_up_to_seq.map(|v| v.to_be_bytes().to_vec()),
            &item.ciphertext
        ],
    )
    .map_err(|_| Error::Database)?;
    waiting_version(tx)?;
    Ok(tx.last_insert_rowid())
}
fn waiting_version(tx: &Connection) -> Result<(), Error> {
    if schema_version(tx, "main")? == 1 {
        tx.execute_batch("PRAGMA main.user_version=2; PRAGMA mailbox.user_version=2;")
            .map_err(|_| Error::Database)?;
    }
    Ok(())
}
fn unapplied(tx: &Connection, item: &EncryptedItem) -> Result<(), Error> {
    let c = &item.context;
    notice(
        tx,
        c.doc_id,
        None,
        c.epoch,
        c.epoch,
        Some(RecoveryReason::Unapplied),
        &[],
    )
}
/// Waiting rows a newer state has replaced leave without their text, as
/// superseded items do.
fn shelve(tx: &Connection, rule: &str, bounds: &[&[u8]]) -> Result<(), Error> {
    tx.execute(
        &format!("INSERT INTO mailbox.quarantine(doc,item,device,version,kind,epoch,covers,ciphertext) SELECT doc,item,device,version,kind,epoch,covers,X'' FROM mailbox.waiting WHERE item IS NOT NULL AND {rule}"),
        rusqlite::params_from_iter(bounds),
    )
    .map_err(|_| Error::Database)?;
    tx.execute(
        &format!("DELETE FROM mailbox.waiting WHERE {rule}"),
        rusqlite::params_from_iter(bounds),
    )
    .map_err(|_| Error::Database)?;
    Ok(())
}
/// True while the document waits for a transition: its later items queue.
fn queues(tx: &Connection, doc: DocumentId) -> Result<bool, Error> {
    tx.query_row(
        &format!("SELECT EXISTS(SELECT 1 FROM mailbox.waiting WHERE doc=?1 AND reason IN ({WAIT_REVIEW},{WAIT_BEHIND},{WAIT_START}))"),
        [doc.as_slice()],
        |r| r.get(0),
    )
    .map_err(|_| Error::Database)
}
fn waiting_seqs(tx: &Connection, doc: DocumentId, rule: &str) -> Result<Vec<u64>, Error> {
    let rows: Vec<Vec<u8>> = tx
        .prepare(&format!(
            "SELECT seq FROM mailbox.waiting WHERE doc=?1 AND seq IS NOT NULL AND {rule}"
        ))
        .map_err(|_| Error::Database)?
        .query_map([doc.as_slice()], |r| r.get(0))
        .map_err(|_| Error::Database)?
        .collect::<Result<_, _>>()
        .map_err(|_| Error::Database)?;
    rows.into_iter().map(number).collect()
}
fn set_reason(tx: &Connection, seq: u64, reason: u8) -> Result<(), Error> {
    tx.execute(
        "UPDATE mailbox.waiting SET reason=?2 WHERE seq=?1",
        params![seq.to_be_bytes().as_slice(), reason],
    )
    .map_err(|_| Error::Database)?;
    Ok(())
}
fn drop_waiting(tx: &Connection, seq: u64) -> Result<(), Error> {
    tx.execute(
        "DELETE FROM mailbox.waiting WHERE seq=?1",
        [seq.to_be_bytes().as_slice()],
    )
    .map_err(|_| Error::Database)?;
    Ok(())
}
/// The published purge review, if any. Its sequence is absent for a purge
/// known only from the authenticated checkpoint's list of retired records.
fn purge_review_row(tx: &Connection, doc: DocumentId) -> Result<Option<(i64, bool)>, Error> {
    tx.query_row(
        "SELECT w.n,w.seq IS NULL FROM mailbox.waiting w LEFT JOIN sync_checkpoint_pending p USING(n)
         WHERE w.doc=?1 AND w.reason=?2 AND w.kind=?3 AND p.n IS NULL ORDER BY w.n LIMIT 1",
        params![doc.as_slice(), WAIT_REVIEW, sync_item_v1::Kind::Purge as u8],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
    .map_err(|_| Error::Database)
}
fn clear_retired_waiting(tx: &Connection, doc: DocumentId) -> Result<(), Error> {
    for sql in [
        "DELETE FROM mailbox.waiting WHERE doc=?1",
        "DELETE FROM mailbox.unverified WHERE doc=?1",
    ] {
        tx.execute(sql, [doc.as_slice()])
            .map_err(|_| Error::Database)?;
    }
    Ok(())
}
/// [`settle`] for a caller whose own work must not fail with it: a full
/// queue (a transition has unsent work to carry) leaves the rows as they
/// were, to be tried again.
fn settle_quietly(
    tx: &Connection,
    doc: DocumentId,
    covers: Option<u64>,
    parts: Parts,
    keys: &Ring,
    at: Option<u64>,
) -> Result<(), Error> {
    tx.execute_batch("SAVEPOINT settle")
        .map_err(|_| Error::Database)?;
    let done = settle(tx, doc, covers, parts, keys, at);
    tx.execute_batch(if done.is_ok() {
        "RELEASE settle"
    } else {
        "ROLLBACK TO settle; RELEASE settle"
    })
    .map_err(|_| Error::Database)?;
    match done {
        Err(Error::QueueFull) => Ok(()),
        other => other,
    }
}
/// After the document changed, or when asked to try again: apply the waiting
/// items that now can be applied and drop the ones the new state replaced.
/// `covers` is the `coversUpToSeq` of a snapshot that was just applied; `at`
/// is the clock a transition needs (without one, transitions are left).
///
/// Order within the document: a purge, then an epoch under review, then the
/// rest as they arrived. While a transition still needs the user, nothing
/// behind it is touched. Each row is tried alone against the stored
/// document, so memory does not grow with the number of rows. An item of
/// another epoch never reaches `merge`, which would refuse it as invalid.
fn settle(
    tx: &Connection,
    doc: DocumentId,
    covers: Option<u64>,
    parts: Parts,
    keys: &Ring,
    at: Option<u64>,
) -> Result<(), Error> {
    if !has_waiting(tx, doc)? {
        return Ok(());
    }
    let purge = sync_item_v1::Kind::Purge as u8;
    let open = |seq: u64| -> Result<Option<(EncryptedItem, Packet)>, Error> {
        let Some(item) = queued_row(tx, "mailbox.waiting", seq, parts.2)? else {
            return Ok(None);
        };
        let Ok(bytes) = keys.open(&item.context, &item.ciphertext) else {
            return Ok(None);
        };
        let packet = Packet {
            doc_id: doc,
            epoch: item.context.epoch,
            bytes,
        };
        Ok(Some((item, packet)))
    };
    // A row whose content is refused is kept, marked, and not tried again.
    let refuse = |seq: u64, item: &EncryptedItem| -> Result<(), Error> {
        set_reason(tx, seq, WAIT_UNAPPLIED)?;
        unapplied(tx, item)
    };
    let epoch = loop {
        if is_retired(tx, doc)? {
            return clear_retired_waiting(tx, doc);
        }
        if let Some((_, true)) = purge_review_row(tx, doc)? {
            if let Some(at) = at {
                match whole(tx, || {
                    purge_received(tx, doc, row(tx, doc)?, parts, keys, at)
                }) {
                    Ok(true) => return clear_retired_waiting(tx, doc),
                    Ok(false) | Err(Error::InvalidDocument) => (),
                    Err(e) => return Err(e),
                }
            }
            // A pending purge is first, even without its own delivery.
            return Ok(());
        }
        if has_parked(tx, doc)? {
            return Ok(());
        }
        let Some((epoch, _, _)) = row(tx, doc)? else {
            return Ok(());
        };
        let e = epoch.to_be_bytes();
        // The server deletes the items of an older epoch (sync-v1 §5.1), and
        // the epoch item of the installed epoch has nothing left to do.
        shelve(
            tx,
            &format!("doc=?1 AND epoch<?2 AND kind<>{purge}"),
            &[&doc, &e],
        )?;
        shelve(
            tx,
            &format!(
                "doc=?1 AND epoch=?2 AND kind={}",
                sync_item_v1::Kind::Epoch as u8
            ),
            &[&doc, &e],
        )?;
        let mut again = false;
        for seq in waiting_seqs(
            tx,
            doc,
            &format!("reason={WAIT_REVIEW} ORDER BY kind<>{purge},n"),
        )? {
            let (Some(at), Some((item, packet))) = (at, open(seq)?) else {
                return Ok(());
            };
            let current = row(tx, doc)?;
            let done = whole(tx, || {
                if item.context.kind == sync_item_v1::Kind::Purge {
                    purge_received(tx, doc, current, parts, keys, at)
                } else {
                    let current = current.ok_or(Error::InvalidDocument)?;
                    install_epoch(tx, &packet, current, parts, keys, at)
                }
            });
            match done {
                Ok(true) => {
                    drop_waiting(tx, seq)?;
                    count_for_compaction(tx, doc, item.context.kind, item.ciphertext.len())?;
                    again = true;
                    break;
                }
                // Still the user's call: nothing behind it moves.
                Ok(false) => return Ok(()),
                Err(Error::InvalidDocument) if undecodable(&packet) => refuse(seq, &item)?,
                // Not the item's fault: it stays as it is, to be tried again.
                Err(Error::InvalidDocument) => return Ok(()),
                Err(e) => return Err(e),
            }
        }
        if again {
            continue;
        }
        for seq in waiting_seqs(
            tx,
            doc,
            &format!("reason IN ({WAIT_DEPENDENCIES},{WAIT_BEHIND},{WAIT_START}) ORDER BY n"),
        )? {
            let Some((item, packet)) = open(seq)? else {
                continue;
            };
            let kind = item.context.kind;
            if packet.epoch > epoch {
                // A change waits for the start of its epoch; a start that
                // queued behind another transition is one itself.
                let (false, Some(at)) = (kind == sync_item_v1::Kind::Change, at) else {
                    continue;
                };
                let current = row(tx, doc)?.ok_or(Error::InvalidDocument)?;
                match whole(tx, || install_epoch(tx, &packet, current, parts, keys, at)) {
                    Ok(true) => {
                        drop_waiting(tx, seq)?;
                        count_for_compaction(tx, doc, kind, item.ciphertext.len())?;
                        again = true;
                        break;
                    }
                    Ok(false) => {
                        set_reason(tx, seq, WAIT_REVIEW)?;
                        return Ok(());
                    }
                    Err(Error::InvalidDocument) if undecodable(&packet) => refuse(seq, &item)?,
                    Err(Error::InvalidDocument) => return Ok(()),
                    Err(e) => return Err(e),
                }
                continue;
            }
            match merge_whole(tx, &packet, parts, keys, seq) {
                Ok(true) => {
                    drop_waiting(tx, seq)?;
                    count_for_compaction(tx, doc, kind, item.ciphertext.len())?;
                    again = true;
                }
                // It no longer queues behind anything: it waits alone.
                Ok(false) => set_reason(tx, seq, WAIT_DEPENDENCIES)?,
                Err(Error::InvalidDocument) if undecodable(&packet) => refuse(seq, &item)?,
                Err(Error::InvalidDocument) => {}
                Err(e) => return Err(e),
            }
        }
        if !again {
            break e;
        }
    };
    // A snapshot replaces the refused items it covers. It does not replace
    // a change that still waits for another: a snapshot that holds the
    // change made the try above succeed, and one that does not (its author
    // put the change aside) proves nothing, so the change stays until what
    // it needs arrives or an epoch or purge of the document replaces it.
    if let Some(covers) = covers {
        shelve(
            tx,
            &format!("doc=?1 AND epoch<=?2 AND seq<=?3 AND reason IN ({WAIT_UNAPPLIED},7)"),
            &[&doc, &epoch, &covers.to_be_bytes()],
        )?;
    }
    Ok(())
}
fn blocked(tx: &Connection, doc: DocumentId) -> Result<bool, Error> {
    tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM mailbox.unverified WHERE doc=?1)",
        [doc.as_slice()],
        |r| r.get(0),
    )
    .map_err(|_| Error::Database)
}
fn unverified(tx: &Connection, seq: u64, item: &EncryptedItem) -> Result<(), Error> {
    let c = &item.context;
    tx.execute(
        "INSERT OR IGNORE INTO mailbox.unverified(seq,item,doc,device,version,kind,epoch,covers,ciphertext) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![
            seq.to_be_bytes().as_slice(),
            c.item_id.as_slice(),
            c.doc_id.as_slice(),
            c.device_id.as_slice(),
            c.key_version,
            c.kind as u8,
            c.epoch.to_be_bytes().as_slice(),
            c.covers_up_to_seq.map(|v| v.to_be_bytes().to_vec()),
            &item.ciphertext
        ],
    )
    .map_err(|_| Error::Database)?;
    notice(
        tx,
        c.doc_id,
        None,
        c.epoch,
        c.epoch,
        Some(RecoveryReason::Unverified),
        &[],
    )
}
fn unverified_row(
    db: &Connection,
    seq: u64,
    owner: [u8; 16],
) -> Result<Option<EncryptedItem>, Error> {
    queued_row(db, "mailbox.unverified", seq, owner)
}
/// Mark `seq` handled and move the cursor past it (one transaction).
fn finish(
    tx: rusqlite::Transaction<'_>,
    seq: u64,
    item: &EncryptedItem,
    step: Step,
    hook: &mut dyn FnMut(u8),
) -> Result<ApplyResult, Error> {
    {
        hook(1);
        tx.execute(
            "INSERT INTO mailbox.handled VALUES(?1,?2)",
            params![seq.to_be_bytes().as_slice(), fingerprint(item)?],
        )
        .map_err(|_| Error::Database)?;
        tx.execute(
            "DELETE FROM mailbox.inbox WHERE seq=?1",
            [seq.to_be_bytes().as_slice()],
        )
        .map_err(|_| Error::Database)?;
        hook(2);
        if cursor(&tx)?.checked_add(1) == Some(seq) {
            tx.execute(
                "UPDATE identity SET cursor=?1 WHERE id=1",
                [seq.to_be_bytes().as_slice()],
            )
            .map_err(|_| Error::Database)?;
            tx.execute(
                "UPDATE mailbox.transport SET floor=?1 WHERE id=1",
                [seq.to_be_bytes().as_slice()],
            )
            .map_err(|_| Error::Database)?;
        }
        hook(3);
        tx.commit().map_err(|_| Error::Database)?;
        hook(4);
        Ok(match step {
            Step::Quarantined => ApplyResult::Quarantined(seq),
            Step::Waiting => ApplyResult::Waiting(seq),
            Step::Review => ApplyResult::NeedsReview(seq),
            Step::Applied => ApplyResult::Applied(seq),
        })
    }
}
impl SyncStore {
    pub fn acknowledge_notice(&mut self, token: NoticeToken) -> Result<(), Error> {
        if token.peer != self.store.replica.peer_id {
            return Err(Error::RestoreRequired);
        }
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        tx.execute("DELETE FROM sync_notices WHERE token=?1", [token.id])
            .map_err(|_| Error::Database)?;
        tx.commit().map_err(|_| Error::Database)
    }
    /// Caller authenticates an entire owner checkpoint, including purged markers.
    /// A NeedsReview saves notices only: no cursor/epoch/queue transition completes.
    pub fn install_checkpoint(
        &mut self,
        c: &Checkpoint,
        amk: &[u8; 32],
        version: u32,
        created_at: u64,
    ) -> Result<ResetResult, Error> {
        self.reset_hook(c, amk, version, created_at, |_| {})
    }
    fn reset_hook(
        &mut self,
        c: &Checkpoint,
        amk: &[u8; 32],
        version: u32,
        created_at: u64,
        mut hook: impl FnMut(u8),
    ) -> Result<ResetResult, Error> {
        let keys = &Ring::new(amk, version, &self.keys).in_stream(self.stream);
        if c.owner != self.store.owner {
            return Err(Error::WrongOwner);
        }
        if c.covers > i64::MAX as u64 {
            return Err(Error::InvalidSequence);
        }
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        if c.covers < cursor(&tx)? {
            return Err(Error::CursorRewind);
        }
        let mut seen = BTreeSet::new();
        for p in &c.snapshots {
            if !seen.insert(p.doc_id) || c.purged.contains(&p.doc_id) {
                return Err(Error::InvalidDocument);
            }
        }
        for id in &c.purged {
            if !seen.insert(*id) {
                return Err(Error::InvalidDocument);
            }
        }
        // sync-v1 §5.3: a document the checkpoint omits has no snapshot in its
        // current epoch, so every retained item of it is after `covers`; its
        // local state is kept and those items are pulled again. Queued items at
        // or below `covers` were removed by the server and are quarantined below.
        let parts = (self.store.replica, self.store.budget, self.store.owner);
        let mut plans = Vec::new();
        let mut blocked = false;
        let mut generated = BTreeSet::new();
        for id in &seen {
            let packet = c.snapshots.iter().find(|p| p.doc_id == *id);
            if is_retired(&tx, *id)? {
                if packet.is_some() {
                    return Err(Error::WrongEpoch);
                } else {
                    continue;
                }
            }
            // This older bulk API has plaintext packets only. Never overwrite a parked
            // predecessor: the paged API can retain the original encrypted snapshot.
            if packet.is_some() && has_parked(&tx, *id)? {
                return Err(Error::UnsupportedBody);
            }
            let p = plan_reset(&tx, *id, packet, parts, created_at, &seen, &mut generated)?;
            blocked |= p.blocked;
            plans.push(p);
        }
        if blocked {
            for p in plans {
                if let Some(n) = p.notice {
                    notice(
                        &tx,
                        p.id,
                        None,
                        n.old_epoch,
                        n.new_epoch,
                        n.reason,
                        &n.edits,
                    )?;
                }
            }
            tx.commit().map_err(|_| Error::Database)?;
            return Ok(ResetResult::NeedsReview);
        }
        for p in plans {
            let id = p.id;
            apply_reset(&tx, p, keys, self.store.owner)?;
            settle_quietly(&tx, id, Some(c.covers), parts, keys, Some(created_at))?;
        }
        hook(1);
        finish_reset(&tx, c.covers, self.store.owner, &mut hook)?;
        hook(3);
        tx.commit().map_err(|_| Error::Database)?;
        hook(4);
        Ok(ResetResult::Installed)
    }
    /// Discard provisional reviews left by an incomplete paged checkpoint.
    /// Installed snapshots and reviews published by a completed checkpoint
    /// keep their replay receipts, even above the current cursor.
    pub fn begin_checkpoint(&mut self) -> Result<(), Error> {
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        let current = cursor(&tx)?.to_be_bytes();
        for sql in [
            "DELETE FROM mailbox.handled WHERE seq IN (
                SELECT w.seq FROM mailbox.waiting w JOIN sync_checkpoint_pending p USING(n)
                WHERE w.origin=1 AND w.seq>?1)",
            "DELETE FROM sync_notices WHERE token IN (
                SELECT p.notice FROM sync_checkpoint_pending p JOIN mailbox.waiting w USING(n)
                WHERE p.owned AND w.origin=1 AND (w.seq IS NULL OR w.seq>?1))",
            "DELETE FROM mailbox.waiting WHERE origin=1 AND (seq IS NULL OR seq>?1)
                AND n IN (SELECT n FROM sync_checkpoint_pending)",
        ] {
            tx.execute(sql, [current.as_slice()])
                .map_err(|_| Error::Database)?;
        }
        tx.execute(
            "DELETE FROM sync_checkpoint_pending WHERE n NOT IN (
            SELECT n FROM mailbox.waiting WHERE origin=1 AND (seq IS NULL OR seq>?1))",
            [current.as_slice()],
        )
        .map_err(|_| Error::Database)?;
        tx.commit().map_err(|_| Error::Database)
    }

    /// One document of an authenticated paged full sync, in its own transaction.
    /// `snapshot` includes its server sequence; `None` is an itemless purge.
    /// Call `begin_checkpoint` before the first page and `finish_checkpoint`
    /// after the last consistent page. KEY-03: an unreadable snapshot is left
    /// for the next pull; a missing AMK version returns `MissingKey`.
    pub fn checkpoint_document(
        &mut self,
        covers: u64,
        snapshot: Option<&Delivery>,
        id: DocumentId,
        amk: &[u8; 32],
        version: u32,
        created_at: u64,
    ) -> Result<DocumentReset, Error> {
        self.checkpoint_document_hook(covers, snapshot, id, (amk, version), created_at, |_| {})
    }
    fn checkpoint_document_hook(
        &mut self,
        covers: u64,
        snapshot: Option<&Delivery>,
        id: DocumentId,
        (amk, version): (&[u8; 32], u32),
        created_at: u64,
        mut hook: impl FnMut(u8),
    ) -> Result<DocumentReset, Error> {
        let keys = &Ring::new(amk, version, &self.keys).in_stream(self.stream);
        if covers > i64::MAX as u64 {
            return Err(Error::InvalidSequence);
        }
        let packet = match snapshot {
            None => None,
            Some(d) => {
                valid_seq(d.seq)?;
                let item = &d.item;
                let c = &item.context;
                if c.owner_id != self.store.owner {
                    return Err(Error::WrongOwner);
                }
                if c.doc_id != id
                    || c.kind != sync_item_v1::Kind::Snapshot
                    || c.covers_up_to_seq.is_none_or(|v| v < covers || v >= d.seq)
                {
                    return Err(Error::InvalidSequence);
                }
                match keys.open(c, &item.ciphertext) {
                    Ok(bytes) => Some(Packet {
                        doc_id: id,
                        epoch: c.epoch,
                        bytes,
                    }),
                    Err(Error::UnsupportedBody) => None, // Retain this snapshot after replay checks below.
                    Err(Error::Crypto | Error::InvalidDocument) => {
                        return Ok(DocumentReset::Unverified);
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        if covers < cursor(&tx)? {
            return Err(Error::CursorRewind);
        }
        let digest = if let Some(d) = snapshot {
            let digest = fingerprint(&d.item)?;
            let seq = d.seq.to_be_bytes();
            let handled: Option<(Vec<u8>, Option<u8>)> = tx
                .query_row(
                    "SELECT digest,(SELECT reason FROM mailbox.waiting WHERE seq=?1)
                     FROM mailbox.handled WHERE seq=?1",
                    [seq.as_slice()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|_| Error::Database)?;
            if let Some((old, reason)) = handled {
                return if old != digest {
                    Err(Error::InvalidSequence)
                } else if reason == Some(WAIT_PARKED) {
                    Ok(DocumentReset::Parked)
                } else if reason == Some(WAIT_REVIEW) {
                    Ok(DocumentReset::NeedsReview)
                } else {
                    Ok(DocumentReset::Installed)
                };
            }
            if let Some(pending) = inbox_row(&tx, d.seq, self.store.owner)?
                && fingerprint(&pending)? != digest
            {
                return Err(Error::InvalidSequence);
            }
            Some((seq, digest))
        } else {
            None
        };
        if is_retired(&tx, id)? {
            if snapshot.is_none() {
                // The server also retired it; our queued purge is redundant.
                quarantine(&tx, id)?;
                clear_retired_waiting(&tx, id)?;
                tx.commit().map_err(|_| Error::Database)?;
            }
            return Ok(DocumentReset::Installed);
        }
        if let Some(d) = snapshot
            && (packet.is_none() || has_parked(&tx, id)?)
        {
            if !has_waiting_space(&tx, &d.item)? {
                return Err(Error::QueueFull);
            }
            insert_waiting(&tx, d.seq, &d.item, WAIT_PARKED, 1)?;
            let seq = d.seq.to_be_bytes();
            tx.execute(
                "INSERT INTO mailbox.handled VALUES(?1,?2)",
                params![seq.as_slice(), fingerprint(&d.item)?],
            )
            .map_err(|_| Error::Database)?;
            tx.execute("DELETE FROM mailbox.inbox WHERE seq=?1", [seq.as_slice()])
                .map_err(|_| Error::Database)?;
            tx.commit().map_err(|_| Error::Database)?;
            return Ok(DocumentReset::Parked);
        }
        if snapshot.is_none() && purge_review_row(&tx, id)?.is_some() {
            return Ok(DocumentReset::NeedsReview);
        }
        let parts = (self.store.replica, self.store.budget, self.store.owner);
        let seen = BTreeSet::from([id]);
        let p = plan_reset(
            &tx,
            id,
            packet.as_ref(),
            parts,
            created_at,
            &seen,
            &mut BTreeSet::new(),
        )?;
        let result = if p.blocked {
            let n = p.notice.ok_or(Error::InvalidDocument)?;
            let (token, owned) =
                write_notice(&tx, id, None, n.old_epoch, n.new_epoch, n.reason, &n.edits)?;
            let waiting = if let Some(d) = snapshot {
                insert_waiting(&tx, d.seq, &d.item, WAIT_REVIEW, 1)?
            } else {
                tx.execute(
                    "INSERT INTO mailbox.waiting(doc,reason,origin,kind,epoch,ciphertext)
                     VALUES(?1,?2,1,?3,?4,X'')",
                    params![
                        id.as_slice(),
                        WAIT_REVIEW,
                        sync_item_v1::Kind::Purge as u8,
                        n.old_epoch.to_be_bytes().as_slice()
                    ],
                )
                .map_err(|_| Error::Database)?;
                waiting_version(&tx)?;
                tx.last_insert_rowid()
            };
            // Keep an earlier durable review until this attempt completes:
            // a restarted attempt may omit this document entirely.
            tx.execute(
                "INSERT INTO sync_checkpoint_pending VALUES(?1,?2,?3)",
                params![waiting, token, owned],
            )
            .map_err(|_| Error::Database)?;
            DocumentReset::NeedsReview
        } else {
            apply_reset(&tx, p, keys, self.store.owner)?;
            if let Some(d) = snapshot {
                let c = &d.item.context;
                shelve(
                    &tx,
                    &format!(
                        "doc=?1 AND reason={WAIT_REVIEW} AND kind<>{} AND epoch<=?2 AND seq<=?3",
                        sync_item_v1::Kind::Purge as u8
                    ),
                    &[&id, &c.epoch.to_be_bytes(), &d.seq.to_be_bytes()],
                )?;
                settle_quietly(&tx, id, c.covers_up_to_seq, parts, keys, Some(created_at))?;
            } else {
                clear_retired_waiting(&tx, id)?;
            }
            DocumentReset::Installed
        };
        hook(1);
        if let Some((seq, digest)) = digest {
            tx.execute(
                "INSERT INTO mailbox.handled VALUES(?1,?2)",
                params![seq.as_slice(), digest],
            )
            .map_err(|_| Error::Database)?;
            if result == DocumentReset::Installed {
                tx.execute("DELETE FROM mailbox.inbox WHERE seq=?1", [seq.as_slice()])
                    .map_err(|_| Error::Database)?;
            }
        }
        hook(2);
        tx.commit().map_err(|_| Error::Database)?;
        hook(3);
        Ok(result)
    }
    /// After every document of a full sync is in (sync-v1 §5.3): received
    /// items at or below `covers` are superseded, and the cursor moves there.
    pub fn finish_checkpoint(&mut self, covers: u64) -> Result<(), Error> {
        if covers > i64::MAX as u64 {
            return Err(Error::InvalidSequence);
        }
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        if covers < cursor(&tx)? {
            return Err(Error::CursorRewind);
        }
        // Publish only this attempt's heads; keep work for omitted records.
        // A notice reused by the new head must not be removed with the old.
        tx.execute_batch(&format!(
            "DELETE FROM sync_notices WHERE copy IS NULL AND reason BETWEEN 1 AND 6 AND EXISTS (
                 SELECT 1 FROM mailbox.waiting w JOIN mailbox.waiting newer ON newer.doc=w.doc
                 JOIN sync_checkpoint_pending p ON p.n=newer.n JOIN documents d ON d.id=w.doc
                 WHERE w.reason={WAIT_REVIEW} AND w.n<newer.n AND source=w.doc AND old_epoch=d.epoch
                   AND new_epoch=CASE WHEN w.kind={} THEN d.epoch ELSE w.epoch END AND token<>p.notice);",
            sync_item_v1::Kind::Purge as u8,
        )).map_err(|_| Error::Database)?;
        shelve(&tx, &format!(
            "reason={WAIT_REVIEW} AND EXISTS (SELECT 1 FROM mailbox.waiting newer
              JOIN sync_checkpoint_pending p USING(n) WHERE newer.doc=waiting.doc AND newer.n>waiting.n)"
        ), &[])?;
        tx.execute_batch(
            "DELETE FROM mailbox.inbox WHERE seq IN (SELECT w.seq FROM mailbox.waiting w JOIN sync_checkpoint_pending p USING(n));
             DELETE FROM sync_checkpoint_pending WHERE n IN (SELECT n FROM mailbox.waiting WHERE origin=1);"
        ).map_err(|_| Error::Database)?;
        finish_reset(&tx, covers, self.store.owner, &mut |_| {})?;
        tx.commit().map_err(|_| Error::Database)
    }
}
/// What [`SyncStore::checkpoint_document`] did with one document.
#[derive(Debug, PartialEq, Eq)]
pub enum DocumentReset {
    Installed,
    /// Authenticated ciphertext retained for a future reader.
    Parked,
    /// The document is unchanged; its review does not block the checkpoint.
    NeedsReview,
    /// The snapshot did not decrypt (KEY-03); nothing changed.
    Unverified,
}
/// Preserve replay evidence for every received item superseded by a checkpoint,
/// quarantine it, and move the cursor to `covers` (same transaction).
fn finish_reset(
    tx: &Connection,
    covers: u64,
    owner: [u8; 16],
    hook: &mut dyn FnMut(u8),
) -> Result<(), Error> {
    let covered: Vec<Vec<u8>> = tx
        .prepare("SELECT seq FROM mailbox.inbox WHERE seq<=?1 ORDER BY seq")
        .map_err(|_| Error::Database)?
        .query_map([covers.to_be_bytes().as_slice()], |r| r.get(0))
        .map_err(|_| Error::Database)?
        .collect::<Result<_, _>>()
        .map_err(|_| Error::Database)?;
    for raw in covered {
        let seq = number(raw)?;
        let item = inbox_row(tx, seq, owner)?.ok_or(Error::InvalidSchema)?;
        let digest = fingerprint(&item)?;
        let old: Option<Vec<u8>> = tx
            .query_row(
                "SELECT digest FROM mailbox.handled WHERE seq=?1",
                [seq.to_be_bytes().as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| Error::Database)?;
        if old.as_ref().is_some_and(|old| old != &digest) {
            return Err(Error::InvalidSequence);
        }
        tx.execute(
            "INSERT OR IGNORE INTO mailbox.handled VALUES(?1,?2)",
            params![seq.to_be_bytes().as_slice(), digest],
        )
        .map_err(|_| Error::Database)?;
    }
    tx.execute("INSERT INTO mailbox.quarantine(doc,item,device,version,kind,epoch,covers,ciphertext) SELECT doc,item,device,version,kind,epoch,covers,X'' FROM mailbox.inbox WHERE seq<=?1",[covers.to_be_bytes().as_slice()]).map_err(|_|Error::Database)?;
    tx.execute(
        "DELETE FROM mailbox.inbox WHERE seq<=?1",
        [covers.to_be_bytes().as_slice()],
    )
    .map_err(|_| Error::Database)?;
    hook(2);
    tx.execute(
        "UPDATE identity SET cursor=?1 WHERE id=1",
        [covers.to_be_bytes().as_slice()],
    )
    .map_err(|_| Error::Database)?;
    tx.execute(
        "UPDATE sync_control SET ack_seq=max(ack_seq,?1) WHERE id=1",
        [covers.to_be_bytes().as_slice()],
    )
    .map_err(|_| Error::Database)?;
    tx.execute(
        "UPDATE mailbox.transport SET floor=?1 WHERE id=1",
        [covers.to_be_bytes().as_slice()],
    )
    .map_err(|_| Error::Database)?;
    Ok(())
}
type Parts = (Replica, Budget, [u8; 16]);
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Applied,
    Quarantined,
    Review,
    Waiting,
}
/// The state that starts `packet`'s newer epoch, when its `epoch` item was
/// compacted into a later snapshot of that epoch (seq order then puts newer
/// changes first). Only already received, authenticated inbox items count.
fn epoch_start(
    tx: &Connection,
    packet: &Packet,
    seq: u64,
    owner: [u8; 16],
    keys: &Ring,
) -> Result<Option<Packet>, Error> {
    let next: Option<Vec<u8>> = tx
        .query_row(
            "SELECT seq FROM mailbox.inbox WHERE doc=?1 AND epoch=?2 AND seq>?3 AND kind IN (2,3) ORDER BY seq LIMIT 1",
            params![packet.doc_id.as_slice(), packet.epoch.to_be_bytes().as_slice(), seq.to_be_bytes().as_slice()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| Error::Database)?;
    let Some(next) = next else { return Ok(None) };
    let item = inbox_row(tx, number(next)?, owner)?.ok_or(Error::InvalidSchema)?;
    let bytes = match keys.open(&item.context, &item.ciphertext) {
        Ok(bytes) => bytes,
        // A future or malformed snapshot cannot supply a usable epoch start.
        // Let the current change wait; classify the snapshot at its own sequence.
        Err(Error::UnsupportedBody | Error::InvalidDocument) => return Ok(None),
        Err(e) => return Err(e),
    };
    Ok(Some(Packet {
        doc_id: packet.doc_id,
        epoch: packet.epoch,
        bytes,
    }))
}
/// sync-v1 §5.7: the epoch item of a forget request was stored (its answer, or
/// the item itself pulled back). Replace the document by the epoch's state.
/// Edits made after the item was built (an interrupted round) are carried onto
/// it as local edits: the epoch is this device's own, made from exactly the
/// state they follow, so there is no conflict to detect (text, metadata and
/// attachments alike). False: `item` is no such epoch.
/// What [`complete_forget`] did with an acknowledged or pulled epoch.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OwnEpoch {
    /// Not the epoch of a forget request.
    NotOwn,
    Completed,
    /// Its later edits could not be carried: notices only, the document stays
    /// as it is (a pulled epoch must not move the cursor).
    Review,
}
fn retire(tx: &Connection, id: DocumentId) -> Result<(), Error> {
    scrub_local_history(tx, id)?;
    discard_inflight_snapshots(tx, id, None)?;
    tx.execute("DELETE FROM documents WHERE id=?1", [id.as_slice()])
        .map_err(|_| Error::Database)?;
    tx.execute(
        "INSERT OR IGNORE INTO sync_retired VALUES(?1)",
        [id.as_slice()],
    )
    .map_err(|_| Error::Database)?;
    tx.execute("DELETE FROM sync_compaction WHERE doc=?1", [id.as_slice()])
        .map_err(|_| Error::Database)?;
    Ok(())
}
/// STO-05 bookkeeping: a snapshot or a new epoch restarts the count.
fn count_for_compaction(
    tx: &Connection,
    id: DocumentId,
    kind: sync_item_v1::Kind,
    bytes: usize,
) -> Result<(), Error> {
    match kind {
        sync_item_v1::Kind::Change => {
            tx.execute("INSERT INTO sync_compaction VALUES(?1,1,?2) ON CONFLICT(doc) DO UPDATE SET changes=changes+1,bytes=bytes+excluded.bytes",params![id.as_slice(), bytes as i64]).map_err(|_| Error::Database)?;
        }
        _ => {
            tx.execute("DELETE FROM sync_compaction WHERE doc=?1", [id.as_slice()])
                .map_err(|_| Error::Database)?;
        }
    }
    Ok(())
}
fn inbox_row(db: &Connection, seq: u64, owner: [u8; 16]) -> Result<Option<EncryptedItem>, Error> {
    queued_row(db, "mailbox.inbox", seq, owner)
}
/// `table` is an internal constant, never caller-controlled SQL.
fn queued_row(
    db: &Connection,
    table: &str,
    seq: u64,
    owner: [u8; 16],
) -> Result<Option<EncryptedItem>, Error> {
    let raw=db.query_row(&format!("SELECT item,doc,device,version,kind,epoch,covers,ciphertext FROM {table} WHERE seq=?1"),[seq.to_be_bytes().as_slice()],|r|Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,Vec<u8>>(2)?,r.get::<_,u32>(3)?,r.get::<_,u8>(4)?,r.get::<_,Vec<u8>>(5)?,r.get::<_,Option<Vec<u8>>>(6)?,r.get::<_,Vec<u8>>(7)?))).optional().map_err(|_|Error::Database)?;
    raw.map(
        |(item, doc, device, key_version, kind, epoch, covers, ciphertext)| {
            Ok(EncryptedItem {
                context: sync_item_v1::Context {
                    owner_id: owner,
                    item_id: array(item)?,
                    doc_id: array(doc)?,
                    device_id: array(device)?,
                    key_version,
                    kind: sync_item_v1::Kind::try_from(kind).map_err(|_| Error::InvalidSchema)?,
                    epoch: number(epoch)?,
                    covers_up_to_seq: covers.map(number).transpose()?,
                },
                ciphertext,
            })
        },
    )
    .transpose()
}
impl MailboxTransport {
    pub fn open(dir: &Path, owner: [u8; 16]) -> Result<Self, Error> {
        check_paths(dir)?;
        let db = Connection::open_with_flags(
            dir.join("mailbox.db"),
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| Error::Database)?;
        check_mailbox(&db, "main", owner)?;
        db.execute_batch(
            "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;",
        )
        .map_err(|_| Error::Database)?;
        db.query_row("SELECT floor FROM transport WHERE id=1", [], |r| {
            r.get::<_, Vec<u8>>(0)
        })
        .map_err(|_| Error::InvalidSchema)?;
        Ok(Self { db, owner })
    }
    /// True if newly persisted. Replay is harmless; conflicting seq/item is refused.
    pub fn receive(&mut self, d: &Delivery) -> Result<bool, Error> {
        valid_seq(d.seq)?;
        let c = &d.item.context;
        if c.owner_id != self.owner {
            return Err(Error::WrongOwner);
        }
        if !matches!(
            c.kind,
            sync_item_v1::Kind::Change
                | sync_item_v1::Kind::Snapshot
                | sync_item_v1::Kind::Epoch
                | sync_item_v1::Kind::Purge
        ) || !well_formed(&d.item.ciphertext)
        {
            return Err(Error::InvalidDocument);
        }
        let hash = fingerprint(&d.item)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        // This handle sees only the mailbox file: a layout it does not know
        // must stop it even when the file changed after it was opened.
        schema_version(&tx, "main")?;
        let handled: Option<Vec<u8>> = tx
            .query_row(
                "SELECT digest FROM handled WHERE seq=?1",
                [d.seq.to_be_bytes().as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| Error::Database)?;
        if let Some(old) = handled {
            return if old == hash {
                Ok(false)
            } else {
                Err(Error::InvalidSequence)
            };
        }
        let floor = number(
            tx.query_row("SELECT floor FROM transport WHERE id=1", [], |r| r.get(0))
                .map_err(|_| Error::Database)?,
        )?;
        if d.seq <= floor {
            // A checkpoint may cover records never observed here. Without a
            // retained fingerprint we cannot claim equivalence/idempotence.
            return Err(Error::InvalidSequence);
        }
        // Read via the same decoder using a temporary schema alias is unnecessary:
        // the stored digest is reconstructed from all routing columns below.
        let old: Option<Vec<u8>> = tx
            .query_row(
                "SELECT ciphertext FROM inbox WHERE seq=?1",
                [d.seq.to_be_bytes().as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| Error::Database)?;
        if let Some(old) = old {
            let stored: RoutingRow = tx
                .query_row(
                    "SELECT item,doc,device,version,kind,epoch,covers FROM inbox WHERE seq=?1",
                    [d.seq.to_be_bytes().as_slice()],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                        ))
                    },
                )
                .map_err(|_| Error::Database)?;
            let ctx = sync_item_v1::Context {
                owner_id: self.owner,
                item_id: array(stored.0)?,
                doc_id: array(stored.1)?,
                device_id: array(stored.2)?,
                key_version: stored.3,
                kind: sync_item_v1::Kind::try_from(stored.4).map_err(|_| Error::InvalidSchema)?,
                epoch: number(stored.5)?,
                covers_up_to_seq: stored.6.map(number).transpose()?,
            };
            return if fingerprint(&EncryptedItem {
                context: ctx,
                ciphertext: old,
            })? == hash
            {
                Ok(false)
            } else {
                Err(Error::InvalidSequence)
            };
        }
        let n: i64 = tx
            .query_row("SELECT count(*) FROM inbox", [], |r| r.get(0))
            .map_err(|_| Error::Database)?;
        let bytes: i64 = tx
            .query_row(
                "SELECT coalesce(sum(length(ciphertext)),0) FROM inbox",
                [],
                |r| r.get(0),
            )
            .map_err(|_| Error::Database)?;
        if n >= QUEUE_LIMIT || bytes + d.item.ciphertext.len() as i64 > QUEUE_BYTES {
            return Err(Error::QueueFull);
        }
        tx.execute(
            "INSERT INTO inbox VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                d.seq.to_be_bytes().as_slice(),
                c.item_id.as_slice(),
                c.doc_id.as_slice(),
                c.device_id.as_slice(),
                c.key_version,
                c.kind as u8,
                c.epoch.to_be_bytes().as_slice(),
                c.covers_up_to_seq.map(|x| x.to_be_bytes().to_vec()),
                &d.item.ciphertext
            ],
        )
        .map_err(|_| Error::InvalidSequence)?;
        tx.commit().map_err(|_| Error::Database)?;
        Ok(true)
    }
    pub fn pending(&self) -> Result<i64, Error> {
        self.db
            .query_row("SELECT count(*) FROM inbox", [], |r| r.get(0))
            .map_err(|_| Error::Database)
    }
    /// Opaque records for a review surface. Never auto-import these old epochs
    /// or derive a conflict copy from their entire visible head.
    pub fn quarantined(&self) -> Result<Vec<EncryptedItem>, Error> {
        let mut s=self.db.prepare("SELECT item,doc,device,version,kind,epoch,covers,ciphertext FROM quarantine ORDER BY token").map_err(|_|Error::Database)?;
        let rows = s
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, u32>(3)?,
                    r.get::<_, u8>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                    r.get::<_, Option<Vec<u8>>>(6)?,
                    r.get::<_, Vec<u8>>(7)?,
                ))
            })
            .map_err(|_| Error::Database)?;
        let mut out = Vec::new();
        for row in rows {
            let (item, doc, device, key_version, kind, epoch, covers, ciphertext) =
                row.map_err(|_| Error::Database)?;
            out.push(EncryptedItem {
                context: sync_item_v1::Context {
                    owner_id: self.owner,
                    item_id: array(item)?,
                    doc_id: array(doc)?,
                    device_id: array(device)?,
                    key_version,
                    kind: sync_item_v1::Kind::try_from(kind).map_err(|_| Error::InvalidSchema)?,
                    epoch: number(epoch)?,
                    covers_up_to_seq: covers.map(number).transpose()?,
                },
                ciphertext,
            });
        }
        Ok(out)
    }
    pub fn quarantine_count(&self) -> Result<i64, Error> {
        self.db
            .query_row("SELECT count(*) FROM quarantine", [], |r| r.get(0))
            .map_err(|_| Error::Database)
    }
}
/// Deterministic single-owner relay model. No authentication/server claim.
/// Arrival order assigns seq; retry itemId returns the SAME record. No gaps.
pub struct MemoryRelay {
    owner: [u8; 16],
    items: Vec<Delivery>,
    ids: BTreeMap<[u8; 16], usize>,
    latest: BTreeMap<DocumentId, (u64, u64)>,
    floor: u64,
}
impl MemoryRelay {
    pub fn new(owner: [u8; 16]) -> Self {
        Self {
            owner,
            items: Vec::new(),
            ids: BTreeMap::new(),
            latest: BTreeMap::new(),
            floor: 0,
        }
    }
    pub fn push(&mut self, item: EncryptedItem) -> Result<u64, Error> {
        if !well_formed(&item.ciphertext) {
            return Err(Error::Crypto);
        }
        fingerprint(&item)?;
        if item.context.owner_id != self.owner {
            return Err(Error::WrongOwner);
        }
        if let Some(i) = self.ids.get(&item.context.item_id) {
            return if fingerprint(&self.items[*i].item)? == fingerprint(&item)? {
                Ok(self.items[*i].seq)
            } else {
                Err(Error::InvalidSequence)
            };
        }
        let seq = (self.items.len() as u64)
            .checked_add(1)
            .ok_or(Error::CounterExhausted)?;
        valid_seq(seq)?;
        if item.context.kind == sync_item_v1::Kind::Snapshot {
            let covers = item
                .context
                .covers_up_to_seq
                .ok_or(Error::InvalidSequence)?;
            if covers >= seq {
                return Err(Error::InvalidSequence);
            }
            let old = self.latest.get(&item.context.doc_id).copied();
            if old.is_none_or(|x| covers > x.0) {
                self.latest.insert(item.context.doc_id, (covers, seq));
            }
        }
        fingerprint(&item)?;
        self.ids.insert(item.context.item_id, self.items.len());
        self.items.push(Delivery { seq, item });
        Ok(seq)
    }
    pub fn pull(&self, after: u64) -> Result<Vec<Delivery>, Error> {
        if after < self.floor {
            return Err(Error::InvalidSequence);
        }
        Ok(self
            .items
            .iter()
            .filter(|d| d.seq > after)
            .cloned()
            .collect())
    }
    pub fn latest_snapshot_seq(&self, id: DocumentId) -> Option<u64> {
        self.latest.get(&id).map(|x| x.1)
    }
    /// Test-only compaction seam; caller retains/provides a COMPLETE checkpoint.
    pub fn compact_through(&mut self, seq: u64) -> Result<(), Error> {
        if seq < self.floor || seq > self.items.len() as u64 {
            return Err(Error::InvalidSequence);
        }
        self.floor = seq;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
