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
use crate::documents::{
    CopyIdentity, EpochRecovery, PurgeRecovery, RecoveryNotice, RecoveryReason, TextEdit,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
mod keys;
pub(super) use keys::seal_item;
pub(super) use keys::well_formed;
pub use keys::{LARGE_MAGIC, MAX_LARGE_BODY as MAX_LARGE_ITEM_BODY, large_join, large_parts};
use keys::{MAX_LARGE_BODY, Ring};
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
fn unseen_here(db: &Connection, id: DocumentId, keys: &Ring) -> Result<bool, Error> {
    let versions: Vec<u32> = db
        .prepare("SELECT DISTINCT version FROM mailbox.unverified WHERE doc=?1")
        .map_err(|_| Error::Database)?
        .query_map([id.as_slice()], |r| r.get(0))
        .map_err(|_| Error::Database)?
        .collect::<Result<_, _>>()
        .map_err(|_| Error::Database)?;
    Ok(versions.into_iter().any(|v| !keys.holds(v)))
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
    PendingDependencies,
    /// A pulled epoch or purge needs the user's review; notices were saved and
    /// the cursor did not move.
    NeedsReview(u64),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoticeToken {
    id: i64,
    peer: u64,
}
#[derive(Debug)]
pub struct DurableNotice {
    pub token: NoticeToken,
    pub source: DocumentId,
    pub copy: Option<DocumentId>,
    pub old_epoch: u64,
    pub new_epoch: u64,
    pub reason: Option<RecoveryReason>,
    pub edits: Vec<TextEdit>,
}
// Epoch recovery has a required conflict reason; successful purge has none.
// Preserve that distinction while planning the shared atomic publication.
struct PlannedNotice {
    old_epoch: u64,
    new_epoch: u64,
    reason: Option<RecoveryReason>,
    edits: Vec<TextEdit>,
}
impl From<RecoveryNotice> for PlannedNotice {
    fn from(n: RecoveryNotice) -> Self {
        Self {
            old_epoch: n.old_epoch,
            new_epoch: n.new_epoch,
            reason: Some(n.reason),
            edits: n.edits,
        }
    }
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
pub struct SyncStore {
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
fn base(
    db: &Connection,
    id: DocumentId,
    replica: Replica,
    budget: Budget,
) -> Result<Option<crate::documents::RecoveryBase>, Error> {
    let raw: Option<(Vec<u8>, Vec<u8>)> = db
        .query_row(
            "SELECT epoch,snapshot FROM sync_bases WHERE doc=?1",
            [id.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|_| Error::Database)?;
    raw.map(|(epoch, bytes)| {
        Entry::from_snapshot(
            &Packet {
                doc_id: id,
                epoch: number(epoch)?,
                bytes,
            },
            replica,
            budget,
        )
        .map(|e| e.recovery_base())
        .map_err(|_| Error::InvalidDocument)
    })
    .transpose()
}
fn save(db: &Connection, e: &Entry, revision: u64) -> Result<(), Error> {
    let p = e.snapshot().map_err(|_| Error::InvalidDocument)?;
    db.execute("INSERT INTO documents VALUES(?1,?2,?3,?4) ON CONFLICT(id) DO UPDATE SET epoch=excluded.epoch,snapshot=excluded.snapshot,revision=excluded.revision",params![e.id().as_slice(),e.epoch().to_be_bytes().as_slice(),p.bytes,revision.to_be_bytes().as_slice()]).map_err(|_|Error::Database)?;
    Ok(())
}
fn set_base(db: &Connection, p: &Packet) -> Result<(), Error> {
    let old: Option<(Vec<u8>, Vec<u8>)> = db
        .query_row(
            "SELECT epoch,snapshot FROM sync_bases WHERE doc=?1",
            [p.doc_id.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|_| Error::Database)?;
    let bytes = if let Some((epoch, bytes)) = old {
        if number(epoch)? != p.epoch {
            return Err(Error::WrongEpoch);
        }
        let doc = loro::LoroDoc::new();
        doc.import(&bytes).map_err(|_| Error::InvalidDocument)?;
        doc.import(&p.bytes).map_err(|_| Error::InvalidDocument)?;
        if doc
            .export_pending_updates()
            .map_err(|_| Error::InvalidDocument)?
            .is_some()
        {
            return Err(Error::InvalidDocument);
        }
        doc.export(loro::ExportMode::Snapshot)
            .map_err(|_| Error::InvalidDocument)?
    } else {
        p.bytes.clone()
    };
    db.execute("INSERT INTO sync_bases VALUES(?1,?2,?3) ON CONFLICT(doc) DO UPDATE SET epoch=excluded.epoch,snapshot=excluded.snapshot",params![p.doc_id.as_slice(),p.epoch.to_be_bytes().as_slice(),bytes]).map_err(|_|Error::Database)?;
    Ok(())
}
fn enqueue(
    db: &Connection,
    e: &Entry,
    owner: [u8; 16],
    keys: &Ring,
    revision: u64,
    kind: sync_item_v1::Kind,
) -> Result<(), Error> {
    enqueue_based(db, e, owner, keys, revision, kind, None)
}
fn enqueue_based(
    db: &Connection,
    e: &Entry,
    owner: [u8; 16],
    keys: &Ring,
    revision: u64,
    kind: sync_item_v1::Kind,
    base: Option<u64>,
) -> Result<(), Error> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| Error::EntropyUnavailable)?;
    if id == [0; 16] {
        return Err(Error::EntropyUnavailable);
    }
    let p = e.snapshot().map_err(|_| Error::InvalidDocument)?;
    let c = sync_item_v1::Context {
        owner_id: owner,
        doc_id: e.id(),
        item_id: id,
        device_id: e.replica().device_id,
        key_version: keys.version,
        kind,
        epoch: e.epoch(),
        covers_up_to_seq: None,
    };
    let cipher = keys.seal(&c, &p.bytes)?;
    db.execute(
        "INSERT INTO mailbox.outbox VALUES(?1,?2,?3,?4,?5,?6)",
        params![
            id.as_slice(),
            e.id().as_slice(),
            e.replica().device_id.as_slice(),
            keys.version,
            e.epoch().to_be_bytes().as_slice(),
            cipher
        ],
    )
    .map_err(|_| Error::Database)?;
    db.execute(
        "INSERT INTO mailbox.outbox_kind VALUES(?1,?2)",
        params![id.as_slice(), kind as u8],
    )
    .map_err(|_| Error::Database)?;
    order(db, id, base)?;
    check_outbox(db)?;
    db.execute(
        "INSERT INTO sync_pending VALUES(?1,?2,?3,?4,?5,0)",
        params![
            id.as_slice(),
            e.id().as_slice(),
            revision.to_be_bytes().as_slice(),
            e.epoch().to_be_bytes().as_slice(),
            p.bytes
        ],
    )
    .map_err(|_| Error::Database)?;
    Ok(())
}
fn reason_code(reason: Option<RecoveryReason>) -> i64 {
    match reason {
        None => 0,
        Some(RecoveryReason::MissingBase) => 1,
        Some(RecoveryReason::UnavailableBase) => 2,
        Some(RecoveryReason::MetadataNeedsReview) => 3,
        Some(RecoveryReason::ConflictingText) => 4,
        Some(RecoveryReason::DeletedTarget) => 5,
        Some(RecoveryReason::ResourceLimit) => 6,
        Some(RecoveryReason::Unverified) => 7,
    }
}
fn reason(code: i64) -> Result<Option<RecoveryReason>, Error> {
    Ok(match code {
        0 => None,
        1 => Some(RecoveryReason::MissingBase),
        2 => Some(RecoveryReason::UnavailableBase),
        3 => Some(RecoveryReason::MetadataNeedsReview),
        4 => Some(RecoveryReason::ConflictingText),
        5 => Some(RecoveryReason::DeletedTarget),
        6 => Some(RecoveryReason::ResourceLimit),
        7 => Some(RecoveryReason::Unverified),
        _ => return Err(Error::InvalidSchema),
    })
}
fn notice(
    db: &Connection,
    source: DocumentId,
    copy: Option<DocumentId>,
    old: u64,
    new: u64,
    why: Option<RecoveryReason>,
    edits: &[TextEdit],
) -> Result<(), Error> {
    let mut bytes = Vec::new();
    for e in edits {
        bytes.extend_from_slice(&(e.position as u64).to_be_bytes());
        bytes.extend_from_slice(&(e.delete as u64).to_be_bytes());
        bytes.extend_from_slice(&(e.insert.len() as u64).to_be_bytes());
        bytes.extend_from_slice(e.insert.as_bytes());
    }
    let duplicate:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM sync_notices WHERE source=?1 AND copy IS ?2 AND old_epoch=?3 AND new_epoch=?4 AND reason=?5 AND edits=?6)",params![source.as_slice(),copy.map(|x|x.to_vec()),old.to_be_bytes().as_slice(),new.to_be_bytes().as_slice(),reason_code(why),&bytes],|r|r.get(0)).map_err(|_|Error::Database)?;
    if duplicate {
        return Ok(());
    }
    let count: i64 = db
        .query_row("SELECT count(*) FROM sync_notices", [], |r| r.get(0))
        .map_err(|_| Error::Database)?;
    if count >= QUEUE_LIMIT {
        return Err(Error::QueueFull);
    }
    db.execute("INSERT INTO sync_notices(source,copy,old_epoch,new_epoch,reason,edits) VALUES(?1,?2,?3,?4,?5,?6)",params![source.as_slice(),copy.map(|x|x.to_vec()),old.to_be_bytes().as_slice(),new.to_be_bytes().as_slice(),reason_code(why),bytes]).map_err(|_|Error::Database)?;
    Ok(())
}
fn quarantine(db: &Connection, id: DocumentId) -> Result<(), Error> {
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
impl SyncStore {
    /// Opt-in additive schema. Never invent ack bases for legacy pending work.
    pub fn new(mut store: Store) -> Result<Self, Error> {
        let tx = store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, store.owner, store.replica)?;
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
        tx.execute_batch("CREATE TABLE IF NOT EXISTS sync_compaction(doc BLOB PRIMARY KEY,changes INTEGER NOT NULL,bytes INTEGER NOT NULL) WITHOUT ROWID;").map_err(|_| Error::Database)?;
        // Additive (P4.7): the order and `baseSeq` of queued items (sync-v1
        // §3), forget-history requests waiting for the server (§5.7) and
        // compaction snapshots whose response was not seen (CONF-10).
        tx.execute_batch("CREATE TABLE IF NOT EXISTS mailbox.outbox_order(n INTEGER PRIMARY KEY AUTOINCREMENT,item BLOB UNIQUE NOT NULL,base BLOB,sent INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS sync_forget(doc BLOB PRIMARY KEY,item BLOB,epoch BLOB,revision BLOB,frontiers BLOB,snapshot BLOB) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS mailbox.snapshot_inflight(item BLOB PRIMARY KEY,doc BLOB NOT NULL,device BLOB NOT NULL,version INTEGER NOT NULL,epoch BLOB NOT NULL,covers BLOB NOT NULL,ciphertext BLOB NOT NULL) WITHOUT ROWID;
    DELETE FROM mailbox.outbox_order WHERE item NOT IN (SELECT item FROM mailbox.outbox);").map_err(|_| Error::Database)?;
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
            keys: BTreeMap::new(),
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
        let keys = Ring::new(amk, version, &self.keys);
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
    /// Local UI discovery, not an account-completeness/sync assertion.
    pub fn document_ids(&self, limit: usize) -> Result<Vec<DocumentId>, Error> {
        self.store.document_ids(limit)
    }
    pub fn protect_memory(&self) -> Result<(), Error> {
        self.store.protect_memory()
    }
    pub fn load(&self, id: DocumentId) -> Result<Option<StoredEntry>, Error> {
        self.store.load(id)
    }
    /// True once the document is purged here (locally or by a pulled purge
    /// marker): final, unlike a document this store has simply not seen.
    pub fn is_retired(&self, id: DocumentId) -> Result<bool, Error> {
        is_retired(&self.store.db, id)
    }
    pub fn cursor(&self) -> Result<u64, Error> {
        self.store.cursor()
    }
    pub fn local_commit(
        &mut self,
        e: &Entry,
        expected: Option<u64>,
        amk: &[u8; 32],
        version: u32,
    ) -> Result<Commit, Error> {
        self.store
            .commit(e, expected, amk, version, self.store.cursor()?)
    }
    /// Atomically publish the user's own forget-history operation at once, for
    /// a store that has no server (yet). Unlike a recovered server checkpoint,
    /// this creates an Epoch item. Visible work is preserved in the shallow
    /// replacement; old-epoch queued items are fenced.
    ///
    /// **Never on a store that syncs:** the document is replaced before the
    /// server decides, so a refused epoch (`stale_base`) can never be made
    /// again and an edit another device stored meanwhile would be lost there.
    /// A synced store uses [`Self::request_forget`] (sync-v1 §5.7).
    pub fn forget_history(
        &mut self,
        id: DocumentId,
        expected: u64,
        amk: &[u8; 32],
        version: u32,
    ) -> Result<Packet, Error> {
        self.forget_hook(id, expected, amk, version, |_| {})
    }
    fn forget_hook(
        &mut self,
        id: DocumentId,
        expected: u64,
        amk: &[u8; 32],
        version: u32,
        mut hook: impl FnMut(u8),
    ) -> Result<Packet, Error> {
        let keys = &Ring::new(amk, version, &self.keys);
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        if is_retired(&tx, id)? {
            return Err(Error::WrongEpoch);
        }
        let (epoch, bytes, revision) = row(&tx, id)?.ok_or(Error::StaleRevision)?;
        if revision != expected {
            return Err(Error::StaleRevision);
        }
        let next = revision.checked_add(1).ok_or(Error::CounterExhausted)?;
        let mut entry = Entry::from_snapshot(
            &Packet {
                doc_id: id,
                epoch,
                bytes,
            },
            self.store.replica,
            self.store.budget,
        )
        .map_err(|_| Error::InvalidDocument)?;
        let packet = entry.forget_history().map_err(|_| Error::InvalidDocument)?;
        let base = cursor(&tx)?;
        quarantine(&tx, id)?;
        save(&tx, &entry, next)?;
        hook(1);
        enqueue_based(
            &tx,
            &entry,
            self.store.owner,
            keys,
            next,
            sync_item_v1::Kind::Epoch,
            Some(base),
        )?;
        hook(2);
        hook(3);
        tx.commit().map_err(|_| Error::Database)?;
        hook(4);
        Ok(packet)
    }
    /// Permanently delete a trashed document (CONF-06, explicit empty-trash):
    /// its local data, queued work and quarantined copies are erased, the
    /// document is retired so it cannot return, and a `purge` marker carrying
    /// only the document id is queued.
    pub fn purge(
        &mut self,
        id: DocumentId,
        expected: u64,
        amk: &[u8; 32],
        version: u32,
        now_unix_seconds: u64,
    ) -> Result<(), Error> {
        let keys = &Ring::new(amk, version, &self.keys);
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        if is_retired(&tx, id)? {
            return Err(Error::WrongEpoch);
        }
        let (epoch, bytes, revision) = row(&tx, id)?.ok_or(Error::StaleRevision)?;
        if revision != expected {
            return Err(Error::StaleRevision);
        }
        let entry = Entry::from_snapshot(
            &Packet {
                doc_id: id,
                epoch,
                bytes,
            },
            self.store.replica,
            self.store.budget,
        )
        .map_err(|_| Error::InvalidDocument)?;
        if !matches!(
            entry
                .purge_eligibility(now_unix_seconds, true)
                .map_err(|_| Error::InvalidDocument)?,
            crate::documents::PurgeEligibility::Ready(_)
        ) {
            return Err(Error::InvalidDocument);
        }
        // Н17: a purge deletes the record for every device. An item this
        // device put aside without its key, or one still in its inbox, may be
        // another device's restore or edit that it has never seen.
        let waiting: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM mailbox.inbox WHERE doc=?1)",
                [id.as_slice()],
                |r| r.get(0),
            )
            .map_err(|_| Error::Database)?;
        if waiting || unseen_here(&tx, id, keys)? {
            return Err(Error::Unseen);
        }
        note_dropped(&tx, id)?;
        for sql in [
            "DELETE FROM mailbox.outbox_kind WHERE item IN (SELECT item FROM mailbox.outbox WHERE doc=?1)",
            "DELETE FROM mailbox.outbox_order WHERE item IN (SELECT item FROM mailbox.outbox WHERE doc=?1)",
            "DELETE FROM mailbox.outbox WHERE doc=?1",
            "DELETE FROM mailbox.quarantine WHERE doc=?1",
            "DELETE FROM mailbox.unverified WHERE doc=?1",
            "DELETE FROM sync_pending WHERE doc=?1",
            "DELETE FROM sync_bases WHERE doc=?1",
            "DELETE FROM sync_forget WHERE doc=?1",
        ] {
            tx.execute(sql, [id.as_slice()])
                .map_err(|_| Error::Database)?;
        }
        retire(&tx, id)?;
        let mut item = [0; 16];
        getrandom::fill(&mut item).map_err(|_| Error::EntropyUnavailable)?;
        if item == [0; 16] {
            return Err(Error::EntropyUnavailable);
        }
        let c = sync_item_v1::Context {
            owner_id: self.store.owner,
            doc_id: id,
            item_id: item,
            device_id: self.store.replica.device_id,
            key_version: version,
            kind: sync_item_v1::Kind::Purge,
            epoch,
            covers_up_to_seq: None,
        };
        let cipher = keys.seal(&c, &[])?;
        tx.execute(
            "INSERT INTO mailbox.outbox VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                item.as_slice(),
                id.as_slice(),
                c.device_id.as_slice(),
                version,
                epoch.to_be_bytes().as_slice(),
                cipher
            ],
        )
        .map_err(|_| Error::Database)?;
        tx.execute(
            "INSERT INTO mailbox.outbox_kind VALUES(?1,?2)",
            params![item.as_slice(), sync_item_v1::Kind::Purge as u8],
        )
        .map_err(|_| Error::Database)?;
        order(&tx, item, None)?;
        check_outbox(&tx)?;
        tx.commit().map_err(|_| Error::Database)
    }
    /// sync-v1 §5.7 (CONF-08): forget the document's history once the server
    /// has ordered it. Until its epoch is stored the document keeps its history
    /// and its changes stay on this device: queued ones are fenced now, later
    /// ones are not queued, and the epoch carries their result instead. The
    /// epoch item is made after a pull ([`Self::prepare_forgets`]). Asking
    /// again while a request waits changes nothing.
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
        if !forget_pending(&tx, id)? {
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
    /// sync-v1 §5.7: make the `epoch` item of every waiting forget request,
    /// with `baseSeq` = the cursor. Call after pulling, so the epoch covers
    /// what this device has seen; the document itself changes only once the
    /// item is stored ([`Self::acknowledge_at`]). Returns how many were made.
    pub fn prepare_forgets(&mut self, amk: &[u8; 32], version: u32) -> Result<u64, Error> {
        let keys = &Ring::new(amk, version, &self.keys);
        let docs: Vec<Vec<u8>> = self
            .store
            .db
            .prepare("SELECT doc FROM sync_forget WHERE item IS NULL ORDER BY doc")
            .map_err(|_| Error::Database)?
            .query_map([], |r| r.get(0))
            .map_err(|_| Error::Database)?
            .collect::<Result<_, _>>()
            .map_err(|_| Error::Database)?;
        let mut made = 0;
        // One transaction per document: a full queue (Н15) stops here, and the
        // remaining requests wait for a later round instead of failing this one.
        for raw in docs {
            let id: DocumentId = array(raw)?;
            let tx = self
                .store
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|_| Error::Database)?;
            fence(&tx, self.store.owner, self.store.replica)?;
            let waiting: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sync_forget WHERE doc=?1 AND item IS NULL)",
                    [id.as_slice()],
                    |r| r.get(0),
                )
                .map_err(|_| Error::Database)?;
            if !waiting {
                continue;
            }
            let retired = is_retired(&tx, id)?;
            let Some((epoch, bytes, revision)) = row(&tx, id)?.filter(|_| !retired) else {
                tx.execute("DELETE FROM sync_forget WHERE doc=?1", [id.as_slice()])
                    .map_err(|_| Error::Database)?;
                tx.commit().map_err(|_| Error::Database)?;
                continue;
            };
            // Н11: an item put aside without its key is not seen: the epoch
            // would delete it for every device. The request waits.
            if unseen_here(&tx, id, keys)? {
                continue;
            }
            let base = cursor(&tx)?;
            let mut entry = Entry::from_snapshot(
                &Packet {
                    doc_id: id,
                    epoch,
                    bytes,
                },
                self.store.replica,
                self.store.budget,
            )
            .map_err(|_| Error::InvalidDocument)?;
            let frontiers = entry.recovery_base().frontiers_bytes();
            entry.forget_history().map_err(|_| Error::InvalidDocument)?;
            let snapshot = entry.snapshot().map_err(|_| Error::InvalidDocument)?;
            let mut item = [0; 16];
            getrandom::fill(&mut item).map_err(|_| Error::EntropyUnavailable)?;
            if item == [0; 16] {
                return Err(Error::EntropyUnavailable);
            }
            let c = sync_item_v1::Context {
                owner_id: self.store.owner,
                doc_id: id,
                item_id: item,
                device_id: self.store.replica.device_id,
                key_version: keys.version,
                kind: sync_item_v1::Kind::Epoch,
                epoch: entry.epoch(),
                covers_up_to_seq: None,
            };
            let cipher = keys.seal(&c, &snapshot.bytes)?;
            tx.execute(
                "INSERT INTO mailbox.outbox VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    item.as_slice(),
                    id.as_slice(),
                    c.device_id.as_slice(),
                    keys.version,
                    c.epoch.to_be_bytes().as_slice(),
                    cipher
                ],
            )
            .map_err(|_| Error::Database)?;
            tx.execute(
                "INSERT INTO mailbox.outbox_kind VALUES(?1,?2)",
                params![item.as_slice(), sync_item_v1::Kind::Epoch as u8],
            )
            .map_err(|_| Error::Database)?;
            order(&tx, item, Some(base))?;
            tx.execute(
                "UPDATE sync_forget SET item=?2,epoch=?3,revision=?4,frontiers=?5,snapshot=?6 WHERE doc=?1",
                params![
                    id.as_slice(),
                    item.as_slice(),
                    c.epoch.to_be_bytes().as_slice(),
                    revision.to_be_bytes().as_slice(),
                    frontiers,
                    snapshot.bytes
                ],
            )
            .map_err(|_| Error::Database)?;
            match check_outbox(&tx) {
                Err(Error::QueueFull) => break,
                other => other?,
            }
            tx.commit().map_err(|_| Error::Database)?;
            made += 1;
        }
        Ok(made)
    }
    /// Forget requests still waiting for their epoch to be stored (sync-v1
    /// §5.7): not made yet (no pull since, a document holding an item this
    /// device cannot read, a full queue) or sent and not answered.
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
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        // Sent before this push too: that time it may have been stored (and
        // deleted since by what refuses it now).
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
        if done && resent {
            note_unsettled(&tx)?;
        }
        tx.commit().map_err(|_| Error::Database)?;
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
        let keys = &Ring::new(amk, version, &self.keys);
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
        if bytes.len() > MAX_LARGE_BODY {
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
    /// Compaction snapshots sent without a seen response (CONF-10): the caller
    /// sends each again (the server answers `duplicate` with its seq if it had
    /// stored it) and then settles it.
    pub fn inflight_snapshots(&self) -> Result<Vec<EncryptedItem>, Error> {
        let mut s = self
            .store
            .db
            .prepare("SELECT item,doc,device,version,epoch,covers,ciphertext FROM mailbox.snapshot_inflight ORDER BY item")
            .map_err(|_| Error::Database)?;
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
        let ring = keys.map(|(amk, version)| Ring::new(amk, version, &self.keys));
        let keys = ring.as_ref();
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        let parts = (self.store.replica, self.store.budget, self.store.owner);
        if complete_forget(&tx, item, seq, parts, keys)? != OwnEpoch::NotOwn {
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
        let keys = &Ring::new(amk, version, &self.keys);
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        let seq = cursor(&tx)?.checked_add(1).ok_or(Error::CounterExhausted)?;
        let Some(item) = inbox_row(&tx, seq, self.store.owner)? else {
            return Ok(ApplyResult::Gap);
        };
        let kind = item.context.kind;
        // KEY-03: an item that does not decrypt (or is not a valid epoch) is
        // kept aside with a notice and the queue moves on; a missing AMK
        // version is `MissingKey` (the caller fetches it, nothing moves).
        let bytes = match keys.open(&item.context, &item.ciphertext) {
            Ok(b) if kind == sync_item_v1::Kind::Epoch && !is_shallow(&b) => None,
            Ok(b) => Some(b),
            Err(Error::Crypto) => None,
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
        let old = row(&tx, packet.doc_id)?;
        let retired = is_retired(&tx, packet.doc_id)?;
        // Waiting is pointless for a document with an unverified item: what
        // the item would have provided never arrives (a later snapshot does).
        let pending = |tx: rusqlite::Transaction<'_>, hook: &mut dyn FnMut(u8)| {
            if blocked(&tx, packet.doc_id)? {
                unverified(&tx, seq, &item)?;
                return finish(tx, seq, &item, Step::Quarantined, hook);
            }
            Ok(ApplyResult::PendingDependencies)
        };
        // sync-v1 §5.7: this device's own forget epoch, pulled back before its
        // answer was seen (lost, or held back with its record): it completes the
        // request; it is never a conflict with this device's own work.
        let own_epoch = if kind == sync_item_v1::Kind::Epoch {
            complete_forget(&tx, item.context.item_id, seq, parts, Some(keys))?
        } else {
            OwnEpoch::NotOwn
        };
        let step = if own_epoch == OwnEpoch::Completed {
            Step::Applied
        } else if own_epoch == OwnEpoch::Review {
            // Н18: not installed, so the cursor must not pass it.
            Step::Review
        } else if kind == sync_item_v1::Kind::Purge {
            let at = created_at.ok_or(Error::WrongEpoch)?;
            if retired {
                // Purged here too: a retired document queues nothing but its
                // own purge marker, which is now redundant (sync-v1 §5.7).
                note_dropped(&tx, packet.doc_id)?;
                for sql in [
                    "DELETE FROM mailbox.outbox_kind WHERE item IN (SELECT item FROM mailbox.outbox WHERE doc=?1)",
                    "DELETE FROM mailbox.outbox_order WHERE item IN (SELECT item FROM mailbox.outbox WHERE doc=?1)",
                    "DELETE FROM mailbox.outbox WHERE doc=?1",
                ] {
                    tx.execute(sql, [packet.doc_id.as_slice()])
                        .map_err(|_| Error::Database)?;
                }
                Step::Applied
            } else if purge_received(&tx, packet.doc_id, old, parts, keys, at)? {
                Step::Applied
            } else {
                Step::Review
            }
        } else if retired || old.as_ref().is_some_and(|x| x.0 > packet.epoch) {
            // CONF-08/CONF-06: superseded or purged text is not kept.
            tx.execute(
                "INSERT INTO mailbox.quarantine(doc,item,device,version,kind,epoch,covers,ciphertext) VALUES(?1,?2,?3,?4,?5,?6,?7,X'')",
                params![
                    packet.doc_id.as_slice(),
                    item.context.item_id.as_slice(),
                    item.context.device_id.as_slice(),item.context.key_version,item.context.kind as u8,item.context.epoch.to_be_bytes().as_slice(),item.context.covers_up_to_seq.map(|v|v.to_be_bytes().to_vec()),
                ],
            )
            .map_err(|_| Error::Database)?;
            notice(
                &tx,
                packet.doc_id,
                None,
                packet.epoch,
                old.as_ref().map_or(packet.epoch, |x| x.0),
                Some(RecoveryReason::UnavailableBase),
                &[],
            )?;
            Step::Quarantined
        } else if let Some(current) = old.filter(|x| x.0 < packet.epoch) {
            let at = created_at.ok_or(Error::WrongEpoch)?;
            let start = if kind == sync_item_v1::Kind::Change {
                epoch_start(&tx, &packet, seq, self.store.owner, keys)?
            } else {
                Some(packet.clone())
            };
            let Some(start) = start else {
                return pending(tx, &mut hook);
            };
            if !install_epoch(&tx, &start, current, parts, keys, at)? {
                Step::Review
            } else if kind == sync_item_v1::Kind::Change && !merge(&tx, &packet, parts, keys, seq)?
            {
                return Ok(ApplyResult::PendingDependencies);
            } else {
                Step::Applied
            }
        } else if merge(&tx, &packet, parts, keys, seq)? {
            Step::Applied
        } else {
            return pending(tx, &mut hook);
        };
        if step == Step::Review {
            // Notices only; the cursor stays so nothing is skipped (as a
            // NeedsReview checkpoint).
            tx.commit().map_err(|_| Error::Database)?;
            return Ok(ApplyResult::NeedsReview(seq));
        }
        if step == Step::Applied {
            count_for_compaction(&tx, packet.doc_id, kind, item.ciphertext.len())?;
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
fn is_shallow(bytes: &[u8]) -> bool {
    let shallow = loro::LoroDoc::new();
    shallow.import(bytes).is_ok() && shallow.is_shallow()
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
        hook(3);
        tx.commit().map_err(|_| Error::Database)?;
        hook(4);
        Ok(if step == Step::Quarantined {
            ApplyResult::Quarantined(seq)
        } else {
            ApplyResult::Applied(seq)
        })
    }
}
impl SyncStore {
    pub fn notices(&self) -> Result<Vec<DurableNotice>, Error> {
        let mut s=self.store.db.prepare("SELECT token,source,copy,old_epoch,new_epoch,reason,edits FROM sync_notices ORDER BY token").map_err(|_|Error::Database)?;
        let rows = s
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, Vec<u8>>(6)?,
                ))
            })
            .map_err(|_| Error::Database)?;
        let mut out = Vec::new();
        for row in rows {
            let (token, source, copy, old, new, why, bytes) = row.map_err(|_| Error::Database)?;
            let mut input = bytes.as_slice();
            let mut edits = Vec::new();
            while !input.is_empty() {
                if input.len() < 24 {
                    return Err(Error::InvalidSchema);
                }
                let p =
                    u64::from_be_bytes(input[..8].try_into().map_err(|_| Error::InvalidSchema)?);
                let d =
                    u64::from_be_bytes(input[8..16].try_into().map_err(|_| Error::InvalidSchema)?);
                let n =
                    u64::from_be_bytes(input[16..24].try_into().map_err(|_| Error::InvalidSchema)?);
                input = &input[24..];
                let n = usize::try_from(n).map_err(|_| Error::InvalidSchema)?;
                if n > input.len() {
                    return Err(Error::InvalidSchema);
                }
                let text = std::str::from_utf8(&input[..n])
                    .map_err(|_| Error::InvalidSchema)?
                    .to_owned();
                input = &input[n..];
                edits.push(TextEdit {
                    position: usize::try_from(p).map_err(|_| Error::InvalidSchema)?,
                    delete: usize::try_from(d).map_err(|_| Error::InvalidSchema)?,
                    insert: text,
                });
            }
            out.push(DurableNotice {
                token: NoticeToken {
                    id: token,
                    peer: self.store.replica.peer_id,
                },
                source: array(source)?,
                copy: copy.map(array).transpose()?,
                old_epoch: number(old)?,
                new_epoch: number(new)?,
                reason: reason(why)?,
                edits,
            });
        }
        Ok(out)
    }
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
        let keys = &Ring::new(amk, version, &self.keys);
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
            apply_reset(&tx, p, keys, self.store.owner)?;
        }
        hook(1);
        finish_reset(&tx, c.covers, self.store.owner, &mut hook)?;
        hook(3);
        tx.commit().map_err(|_| Error::Database)?;
        hook(4);
        Ok(ResetResult::Installed)
    }
    /// One document of a full sync (sync-v1 §5.3), in its own transaction, so
    /// a device holds one document at a time however large the account is.
    /// Installs `snapshot`'s document (`Some`) or retires the purged `id`
    /// (`None`) the way [`Self::install_checkpoint`] does. The cursor does not
    /// move: once every page is in, [`Self::finish_checkpoint`] sets it to
    /// `covers`; installing a document again (a restarted full sync) is
    /// harmless. KEY-03: a snapshot that does not decrypt is left alone
    /// (`Unverified`): it is after `covers`, so the next pull brings it again
    /// and puts it aside. A version this store lacks is `MissingKey`.
    pub fn checkpoint_document(
        &mut self,
        covers: u64,
        snapshot: Option<&EncryptedItem>,
        id: DocumentId,
        amk: &[u8; 32],
        version: u32,
        created_at: u64,
    ) -> Result<DocumentReset, Error> {
        let keys = &Ring::new(amk, version, &self.keys);
        if covers > i64::MAX as u64 {
            return Err(Error::InvalidSequence);
        }
        let packet = match snapshot {
            None => None,
            Some(item) => {
                let c = &item.context;
                if c.owner_id != self.store.owner {
                    return Err(Error::WrongOwner);
                }
                if c.doc_id != id
                    || c.kind != sync_item_v1::Kind::Snapshot
                    || c.covers_up_to_seq.is_none_or(|v| v < covers)
                {
                    return Err(Error::InvalidSequence);
                }
                match keys.open(c, &item.ciphertext) {
                    Ok(bytes) => Some(Packet {
                        doc_id: id,
                        epoch: c.epoch,
                        bytes,
                    }),
                    Err(Error::Crypto) => return Ok(DocumentReset::Unverified),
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
        if is_retired(&tx, id)? {
            // Purged here: this device's queued marker purges it on the server.
            return Ok(DocumentReset::Installed);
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
        if p.blocked {
            if let Some(n) = p.notice {
                notice(&tx, id, None, n.old_epoch, n.new_epoch, n.reason, &n.edits)?;
            }
            tx.commit().map_err(|_| Error::Database)?;
            return Ok(DocumentReset::NeedsReview);
        }
        apply_reset(&tx, p, keys, self.store.owner)?;
        tx.commit().map_err(|_| Error::Database)?;
        Ok(DocumentReset::Installed)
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
        finish_reset(&tx, covers, self.store.owner, &mut |_| {})?;
        tx.commit().map_err(|_| Error::Database)
    }
}
/// What [`SyncStore::checkpoint_document`] did with one document.
#[derive(Debug, PartialEq, Eq)]
pub enum DocumentReset {
    Installed,
    /// Notices only; the document is unchanged and the full sync must not
    /// finish (as a `NeedsReview` checkpoint).
    NeedsReview,
    /// The snapshot did not decrypt (KEY-03); nothing changed.
    Unverified,
}
/// The planned reset of one document (`install_checkpoint`).
struct ResetPlan {
    id: DocumentId,
    entry: Option<Entry>,
    copy: Option<Box<Entry>>,
    notice: Option<PlannedNotice>,
    revision: u64,
    replace: bool,
    send: bool,
    baseline: Option<Packet>,
    blocked: bool,
}
/// Plan one document of a checkpoint without writing anything: install the
/// snapshot (merge, or replace by a newer epoch with its local work rebased or
/// copied), or retire a purged document.
fn plan_reset(
    tx: &Connection,
    id: DocumentId,
    packet: Option<&Packet>,
    (replica, budget, _): Parts,
    created_at: u64,
    seen: &BTreeSet<DocumentId>,
    generated: &mut BTreeSet<DocumentId>,
) -> Result<ResetPlan, Error> {
    let existing = row(tx, id)?;
    let revision = existing
        .as_ref()
        .map_or(0, |x| x.2)
        .checked_add(1)
        .ok_or(Error::CounterExhausted)?;
    let mut copyid = [0; 16];
    getrandom::fill(&mut copyid).map_err(|_| Error::EntropyUnavailable)?;
    if copyid == [0; 16]
        || seen.contains(&copyid)
        || !generated.insert(copyid)
        || row(tx, copyid)?.is_some()
        || is_retired(tx, copyid)?
    {
        return Err(Error::InvalidIdentity);
    }
    let copy_identity = CopyIdentity {
        id: copyid,
        created_at,
    };
    let mut p = ResetPlan {
        id,
        entry: None,
        copy: None,
        notice: None,
        revision,
        replace: false,
        send: false,
        baseline: None,
        blocked: false,
    };
    match (existing, packet) {
        (None, Some(packet)) => {
            p.entry = Some(
                Entry::from_snapshot(packet, replica, budget)
                    .map_err(|_| Error::InvalidDocument)?,
            );
            p.baseline = Some(Packet {
                doc_id: packet.doc_id,
                epoch: packet.epoch,
                bytes: packet.bytes.clone(),
            });
        }
        (Some((epoch, bytes, _)), Some(packet)) => {
            let mut e = Entry::from_snapshot(
                &Packet {
                    doc_id: id,
                    epoch,
                    bytes,
                },
                replica,
                budget,
            )
            .map_err(|_| Error::InvalidDocument)?;
            if packet.epoch < epoch {
                return Err(Error::WrongEpoch);
            }
            if packet.epoch == epoch {
                e.apply(packet).map_err(|_| Error::InvalidDocument)?;
            } else {
                let b = base(tx, id, replica, budget)?;
                match e
                    .recover_epoch(packet, b.as_ref(), copy_identity)
                    .map_err(|_| Error::InvalidDocument)?
                {
                    EpochRecovery::Installed => {}
                    EpochRecovery::Rebased => {
                        p.send = true;
                    }
                    EpochRecovery::ConflictCopy { copy, notice } => {
                        p.copy = Some(copy);
                        p.notice = Some(notice.into())
                    }
                    EpochRecovery::NeedsReview(n) => {
                        p.blocked = true;
                        p.notice = Some(n.into())
                    }
                }
                p.replace = true;
            }
            p.entry = Some(e);
            p.baseline = Some(Packet {
                doc_id: packet.doc_id,
                epoch: packet.epoch,
                bytes: packet.bytes.clone(),
            });
        }
        (Some((epoch, bytes, _)), None) => {
            let mut e = Entry::from_snapshot(
                &Packet {
                    doc_id: id,
                    epoch,
                    bytes,
                },
                replica,
                budget,
            )
            .map_err(|_| Error::InvalidDocument)?;
            let b = base(tx, id, replica, budget)?;
            match e
                .recover_purged(id, b.as_ref(), copy_identity)
                .map_err(|_| Error::InvalidDocument)?
            {
                PurgeRecovery::Retired { notice: n } => {
                    p.notice = Some(PlannedNotice {
                        old_epoch: epoch,
                        new_epoch: epoch,
                        reason: n.reason,
                        edits: n.edits,
                    })
                }
                PurgeRecovery::ConflictCopy { copy, notice: n } => {
                    p.copy = Some(copy);
                    p.notice = Some(PlannedNotice {
                        old_epoch: epoch,
                        new_epoch: epoch,
                        reason: n.reason,
                        edits: n.edits,
                    })
                }
                PurgeRecovery::NeedsReview(n) => {
                    p.blocked = true;
                    p.notice = Some(PlannedNotice {
                        old_epoch: epoch,
                        new_epoch: epoch,
                        reason: n.reason,
                        edits: n.edits,
                    })
                }
                PurgeRecovery::AlreadyPurged => {}
            }
            p.replace = true;
        }
        (None, None) => {
            p.replace = true;
        }
    }
    Ok(p)
}
/// Write one planned document reset (`install_checkpoint`).
fn apply_reset(tx: &Connection, p: ResetPlan, keys: &Ring, owner: [u8; 16]) -> Result<(), Error> {
    if p.replace {
        quarantine(tx, p.id)?;
    }
    if let Some(e) = p.entry {
        save(tx, &e, p.revision)?;
        if p.send {
            enqueue(tx, &e, owner, keys, p.revision, sync_item_v1::Kind::Change)?;
        }
    } else {
        tx.execute("DELETE FROM documents WHERE id=?1", [p.id.as_slice()])
            .map_err(|_| Error::Database)?;
        tx.execute(
            "INSERT OR IGNORE INTO sync_retired VALUES(?1)",
            [p.id.as_slice()],
        )
        .map_err(|_| Error::Database)?;
    }
    tx.execute(
        "DELETE FROM sync_compaction WHERE doc=?1",
        [p.id.as_slice()],
    )
    .map_err(|_| Error::Database)?;
    // A same-epoch snapshot is an observed causal checkpoint, not the merged
    // local head. Old pending rows must not regress it when later acknowledged.
    if let Some(ref b) = p.baseline {
        set_base(tx, b)?;
    }
    let copy_id = p.copy.as_ref().map(|e| e.id());
    if let Some(copy) = p.copy {
        save(tx, &copy, 1)?;
        enqueue(tx, &copy, owner, keys, 1, sync_item_v1::Kind::Change)?;
    }
    if let Some(n) = p.notice {
        notice(
            tx,
            p.id,
            copy_id,
            n.old_epoch,
            n.new_epoch,
            n.reason,
            &n.edits,
        )?;
    }
    Ok(())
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
}
/// Same-epoch CRDT merge of one pulled item. False: causal dependencies are
/// still missing (nothing was written).
fn merge(
    tx: &Connection,
    packet: &Packet,
    (replica, budget, owner): Parts,
    keys: &Ring,
    seq: u64,
) -> Result<bool, Error> {
    let old = row(tx, packet.doc_id)?;
    let revision = old
        .as_ref()
        .map_or(0, |x| x.2)
        .checked_add(1)
        .ok_or(Error::CounterExhausted)?;
    let decoded = if let Some((epoch, bytes, _)) = old {
        let mut e = Entry::from_snapshot(
            &Packet {
                doc_id: packet.doc_id,
                epoch,
                bytes,
            },
            replica,
            budget,
        )
        .map_err(|_| Error::InvalidDocument)?;
        e.apply(packet).map(|()| e)
    } else {
        // The dependency check decodes into its own document, dropped before
        // the entry is decoded: two decoded copies of a large record at once
        // cost the agent's locked memory (Н7).
        let pending = {
            let doc = loro::LoroDoc::new();
            doc.import(&packet.bytes)
                .map_err(|_| Error::InvalidDocument)?;
            doc.export_pending_updates()
                .map_err(|_| Error::InvalidDocument)?
                .is_some()
        };
        if pending {
            Err(crate::documents::Error::PendingDependencies)
        } else {
            Entry::from_snapshot(packet, replica, budget)
        }
    };
    let e = match decoded {
        Ok(e) => e,
        Err(crate::documents::Error::PendingDependencies) => {
            match resolve_pending(tx, packet, (replica, budget, owner), keys, seq)? {
                Some(e) => e,
                None => return Ok(false),
            }
        }
        Err(_) => return Err(Error::InvalidDocument),
    };
    save(tx, &e, revision)?;
    let pending: i64 = tx
        .query_row(
            "SELECT count(*) FROM sync_pending WHERE doc=?1",
            [e.id().as_slice()],
            |r| r.get(0),
        )
        .map_err(|_| Error::Database)?;
    if forget_pending(tx, e.id())? {
        // The document holds local work that is not queued (sync-v1 §5.7):
        // the base takes in only the pulled item, so a later epoch of another
        // device rebases exactly that work.
        advance_base(tx, packet)?;
    } else if pending == 0 {
        set_base(tx, &e.snapshot().map_err(|_| Error::InvalidDocument)?)?;
    }
    Ok(true)
}
/// Merge one pulled item into the document's recovery base. A base that lacks
/// the item's dependencies (it lagged behind earlier local work) stays as it
/// is: recovery then treats a little more as local, never less.
fn advance_base(tx: &Connection, packet: &Packet) -> Result<(), Error> {
    let old: Option<(Vec<u8>, Vec<u8>)> = tx
        .query_row(
            "SELECT epoch,snapshot FROM sync_bases WHERE doc=?1",
            [packet.doc_id.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|_| Error::Database)?;
    let Some((epoch, bytes)) = old else {
        return Ok(());
    };
    if number(epoch)? != packet.epoch {
        return Ok(());
    }
    let doc = loro::LoroDoc::new();
    doc.import(&bytes).map_err(|_| Error::InvalidDocument)?;
    if doc.import(&packet.bytes).is_err()
        || doc
            .export_pending_updates()
            .map_err(|_| Error::InvalidDocument)?
            .is_some()
    {
        return Ok(());
    }
    let merged = doc
        .export(loro::ExportMode::Snapshot)
        .map_err(|_| Error::InvalidDocument)?;
    tx.execute(
        "UPDATE sync_bases SET snapshot=?2 WHERE doc=?1",
        params![packet.doc_id.as_slice(), merged],
    )
    .map_err(|_| Error::Database)?;
    Ok(())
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
    let bytes = keys.open(&item.context, &item.ciphertext)?;
    Ok(Some(Packet {
        doc_id: packet.doc_id,
        epoch: packet.epoch,
        bytes,
    }))
}
fn fresh_copy(tx: &Connection, created_at: u64) -> Result<CopyIdentity, Error> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| Error::EntropyUnavailable)?;
    if id == [0; 16] || row(tx, id)?.is_some() || is_retired(tx, id)? {
        return Err(Error::InvalidIdentity);
    }
    Ok(CopyIdentity { id, created_at })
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
fn complete_forget(
    tx: &Connection,
    item: [u8; 16],
    seq: u64,
    (replica, budget, owner): Parts,
    keys: Option<&Ring>,
) -> Result<OwnEpoch, Error> {
    type ForgetRow = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);
    let f: Option<ForgetRow> = tx
        .query_row(
            "SELECT doc,epoch,revision,frontiers,snapshot FROM sync_forget WHERE item=?1",
            [item.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(|_| Error::Database)?;
    let Some((doc, new_epoch, built, frontiers, snapshot)) = f else {
        return Ok(OwnEpoch::NotOwn);
    };
    let id: DocumentId = array(doc)?;
    unqueue(tx, &item)?;
    tx.execute(
        "UPDATE sync_control SET ack_seq=max(ack_seq,?1) WHERE id=1",
        [seq.to_be_bytes().as_slice()],
    )
    .map_err(|_| Error::Database)?;
    let Some((epoch, bytes, revision)) = row(tx, id)? else {
        tx.execute("DELETE FROM sync_forget WHERE doc=?1", [id.as_slice()])
            .map_err(|_| Error::Database)?;
        return Ok(OwnEpoch::Completed);
    };
    let start = Packet {
        doc_id: id,
        epoch: number(new_epoch)?,
        bytes: snapshot,
    };
    let mut entry =
        Entry::from_snapshot(&start, replica, budget).map_err(|_| Error::InvalidDocument)?;
    let send = revision != number(built)?;
    if send {
        let current = Entry::from_snapshot(
            &Packet {
                doc_id: id,
                epoch,
                bytes,
            },
            replica,
            budget,
        )
        .map_err(|_| Error::InvalidDocument)?;
        let base = crate::documents::RecoveryBase::from_frontiers(id, epoch, &frontiers)
            .map_err(|_| Error::InvalidDocument)?;
        if current.carry_onto(&base, &mut entry).is_err() {
            // A change it cannot replay: as for any epoch, the user decides.
            // The document stays in its epoch; the pulled item asks again.
            notice(
                tx,
                id,
                None,
                epoch,
                start.epoch,
                Some(RecoveryReason::MetadataNeedsReview),
                &[],
            )?;
            tx.execute("DELETE FROM sync_forget WHERE doc=?1", [id.as_slice()])
                .map_err(|_| Error::Database)?;
            return Ok(OwnEpoch::Review);
        }
    }
    let revision = revision.checked_add(1).ok_or(Error::CounterExhausted)?;
    quarantine(tx, id)?;
    save(tx, &entry, revision)?;
    if send {
        let keys = keys.ok_or(Error::WrongEpoch)?;
        enqueue(
            tx,
            &entry,
            owner,
            keys,
            revision,
            sync_item_v1::Kind::Change,
        )?;
    }
    set_base(tx, &start)?;
    tx.execute("DELETE FROM sync_compaction WHERE doc=?1", [id.as_slice()])
        .map_err(|_| Error::Database)?;
    Ok(OwnEpoch::Completed)
}
/// Replace a document by a newer epoch's shallow state, as `install_checkpoint`
/// does: old-epoch queued work is quarantined, a clean local edit is rebased and
/// re-sent, anything else becomes a notified conflict copy. False: review is
/// needed; only the notice was written.
fn install_epoch(
    tx: &Connection,
    start: &Packet,
    (epoch, bytes, revision): DocumentRow,
    (replica, budget, owner): Parts,
    keys: &Ring,
    created_at: u64,
) -> Result<bool, Error> {
    let id = start.doc_id;
    let mut e = Entry::from_snapshot(
        &Packet {
            doc_id: id,
            epoch,
            bytes,
        },
        replica,
        budget,
    )
    .map_err(|_| Error::InvalidDocument)?;
    let b = base(tx, id, replica, budget)?;
    let (send, copy, planned) = match e
        .recover_epoch(start, b.as_ref(), fresh_copy(tx, created_at)?)
        .map_err(|_| Error::InvalidDocument)?
    {
        EpochRecovery::Installed => (false, None, None),
        EpochRecovery::Rebased => (true, None, None),
        EpochRecovery::ConflictCopy { copy, notice } => (false, Some(copy), Some(notice)),
        EpochRecovery::NeedsReview(n) => {
            notice(
                tx,
                id,
                None,
                n.old_epoch,
                n.new_epoch,
                Some(n.reason),
                &n.edits,
            )?;
            return Ok(false);
        }
    };
    let revision = revision.checked_add(1).ok_or(Error::CounterExhausted)?;
    quarantine(tx, id)?;
    save(tx, &e, revision)?;
    if send {
        enqueue(tx, &e, owner, keys, revision, sync_item_v1::Kind::Change)?;
    }
    set_base(tx, start)?;
    let copy_id = copy.as_ref().map(|c| c.id());
    if let Some(copy) = copy {
        save(tx, &copy, 1)?;
        enqueue(tx, &copy, owner, keys, 1, sync_item_v1::Kind::Change)?;
    }
    if let Some(n) = planned {
        notice(
            tx,
            id,
            copy_id,
            n.old_epoch,
            n.new_epoch,
            Some(n.reason),
            &n.edits,
        )?;
    }
    Ok(true)
}
/// A pulled purge marker retires the document. Unsent local edits become a
/// notified conflict copy (CONF-06). False: review is needed; only the notice
/// was written.
fn purge_received(
    tx: &Connection,
    id: DocumentId,
    old: Option<DocumentRow>,
    (replica, budget, owner): Parts,
    keys: &Ring,
    created_at: u64,
) -> Result<bool, Error> {
    let mut copy = None;
    let mut planned = None;
    if let Some((epoch, bytes, _)) = old {
        let mut e = Entry::from_snapshot(
            &Packet {
                doc_id: id,
                epoch,
                bytes,
            },
            replica,
            budget,
        )
        .map_err(|_| Error::InvalidDocument)?;
        let b = base(tx, id, replica, budget)?;
        match e
            .recover_purged(id, b.as_ref(), fresh_copy(tx, created_at)?)
            .map_err(|_| Error::InvalidDocument)?
        {
            PurgeRecovery::Retired { notice: n } => planned = Some((epoch, n)),
            PurgeRecovery::ConflictCopy { copy: c, notice: n } => {
                copy = Some(c);
                planned = Some((epoch, n));
            }
            PurgeRecovery::NeedsReview(n) => {
                notice(tx, id, None, epoch, epoch, n.reason, &n.edits)?;
                return Ok(false);
            }
            PurgeRecovery::AlreadyPurged => {}
        }
    }
    quarantine(tx, id)?;
    retire(tx, id)?;
    let copy_id = copy.as_ref().map(|c| c.id());
    if let Some(copy) = copy {
        save(tx, &copy, 1)?;
        enqueue(tx, &copy, owner, keys, 1, sync_item_v1::Kind::Change)?;
    }
    if let Some((epoch, n)) = planned {
        notice(tx, id, copy_id, epoch, epoch, n.reason, &n.edits)?;
    }
    Ok(true)
}
fn retire(tx: &Connection, id: DocumentId) -> Result<(), Error> {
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
fn resolve_pending(
    db: &Connection,
    p: &Packet,
    (replica, budget, owner): (Replica, Budget, [u8; 16]),
    keys: &Ring,
    seq: u64,
) -> Result<Option<Entry>, Error> {
    let doc = loro::LoroDoc::new();
    let old = row(db, p.doc_id)?;
    if let Some((_, ref bytes, _)) = old {
        doc.import(bytes).map_err(|_| Error::InvalidDocument)?;
    }
    doc.import(&p.bytes).map_err(|_| Error::InvalidDocument)?;
    let seqs:Vec<Vec<u8>>=db.prepare("SELECT seq FROM mailbox.inbox WHERE doc=?1 AND epoch=?2 AND seq>?3 AND kind IN (1,2) ORDER BY seq LIMIT 64").map_err(|_|Error::Database)?.query_map(params![p.doc_id.as_slice(),p.epoch.to_be_bytes().as_slice(),seq.to_be_bytes().as_slice()],|r|r.get(0)).map_err(|_|Error::Database)?.collect::<Result<_,_>>().map_err(|_|Error::Database)?;
    for s in seqs {
        let item = inbox_row(db, number(s)?, owner)?.ok_or(Error::InvalidSchema)?;
        if !keys.holds(item.context.key_version) {
            continue;
        }
        // An item that does not open is quarantined when its turn comes.
        let Ok(bytes) = keys.open(&item.context, &item.ciphertext) else {
            continue;
        };
        if doc.import(&bytes).is_err() {
            continue;
        }
        if doc
            .export_pending_updates()
            .map_err(|_| Error::InvalidDocument)?
            .is_none()
        {
            let aggregate = Packet {
                doc_id: p.doc_id,
                epoch: p.epoch,
                bytes: doc
                    .export(loro::ExportMode::Snapshot)
                    .map_err(|_| Error::InvalidDocument)?,
            };
            let e = if let Some((epoch, bytes, _)) = old {
                let mut e = Entry::from_snapshot(
                    &Packet {
                        doc_id: p.doc_id,
                        epoch,
                        bytes,
                    },
                    replica,
                    budget,
                )
                .map_err(|_| Error::InvalidDocument)?;
                e.apply(&aggregate).map_err(|_| Error::InvalidDocument)?;
                e
            } else {
                Entry::from_snapshot(&aggregate, replica, budget)
                    .map_err(|_| Error::InvalidDocument)?
            };
            return Ok(Some(e));
        }
    }
    Ok(None)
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
