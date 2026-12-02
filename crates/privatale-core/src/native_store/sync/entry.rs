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
//! The diary entry's rules inside the sync store: what is built from, or
//! decided by, a decoded entry. The queues, the inbox, the cursor and the
//! checkpoint walk are in the parent module.
use super::*;
use crate::documents::{
    AttachmentSpec, CopyIdentity, EpochRecovery, PurgeRecovery, RecoveryNotice, RecoveryReason,
    TextEdit,
};

/// Fold the never-attempted suffix of ordinary edits in a paused stream.
/// The encrypted delta records the first operation it carries for each peer.
/// Rewinding just those counters preserves dependencies on already sent work.
pub(in crate::native_store) fn fold_paused_changes(
    db: &Connection,
    keys: &Ring,
    next: &sync_item_v1::Context,
    entry: &Entry,
    previous: &loro::VersionVector,
) -> Result<Option<Packet>, Error> {
    if stream_selected(db)? {
        return Ok(None);
    }
    let mut base = previous.clone();
    let mut stmt = db
        .prepare(
            "SELECT o.item, o.key_version, o.ciphertext,
                q.sent=0 AND o.device=?2 AND o.epoch=?3 AND p.acked=0
                AND k.item IS NULL AND h.item IS NULL
         FROM mailbox.outbox o JOIN mailbox.outbox_order q USING(item)
         LEFT JOIN sync_pending p USING(item)
         LEFT JOIN mailbox.outbox_kind k USING(item)
         LEFT JOIN mailbox.outbox_held h USING(item)
         WHERE o.doc=?1 ORDER BY q.n DESC",
        )
        .map_err(|_| Error::Database)?;
    let mut rows = stmt
        .query(params![
            next.doc_id.as_slice(),
            next.device_id.as_slice(),
            next.epoch.to_be_bytes().as_slice()
        ])
        .map_err(|_| Error::Database)?;
    let mut replaced = Vec::new();
    while let Some(row) = rows.next().map_err(|_| Error::Database)? {
        if row.get::<_, Option<bool>>(3).map_err(|_| Error::Database)? != Some(true) {
            break;
        }
        let item_id = row.get(0).map_err(|_| Error::Database)?;
        let key_version = row.get(1).map_err(|_| Error::Database)?;
        if !keys.holds(key_version) {
            break;
        }
        let context = sync_item_v1::Context {
            item_id,
            key_version,
            ..next.clone()
        };
        let ciphertext: Vec<u8> = row.get(2).map_err(|_| Error::Database)?;
        let bytes = keys.open(&context, &ciphertext)?;
        let meta = loro::LoroDoc::decode_import_blob_meta(&bytes, true)
            .map_err(|_| Error::InvalidDocument)?;
        if !matches!(meta.mode, loro::EncodedBlobMode::Updates) {
            break;
        }
        for (peer, start) in meta.partial_start_vv.iter() {
            if meta.partial_end_vv.get(peer) > base.get(peer) {
                return Err(Error::InvalidDocument);
            }
            base.insert(*peer, *start);
        }
        replaced.push(item_id);
    }
    drop(rows);
    drop(stmt);
    if replaced.is_empty() {
        return Ok(None);
    }
    let combined = match entry.changes_since(&base) {
        Ok(packet) => packet,
        // An individual edit can fit even when the combined encoding cannot.
        // Keep the earlier queue intact in that case.
        Err(crate::documents::Error::TooLarge) => return Ok(None),
        Err(_) => return Err(Error::InvalidDocument),
    };
    for item in replaced {
        unqueue(db, &item)?;
        db.execute("DELETE FROM sync_pending WHERE item=?1", [item.as_slice()])
            .map_err(|_| Error::Database)?;
    }
    Ok(Some(combined))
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
pub(super) struct PlannedNotice {
    pub(super) old_epoch: u64,
    pub(super) new_epoch: u64,
    pub(super) reason: Option<RecoveryReason>,
    pub(super) edits: Vec<TextEdit>,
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
/// A record ready for [`SyncStore::purge`].
pub struct PurgeDue {
    pub revision: u64,
    /// Its attached blobs ([`SyncStore::attached_blobs`]); None when they
    /// cannot be listed.
    pub blobs: Option<Vec<[u8; 16]>>,
}
pub(super) fn base(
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
pub(super) fn save(db: &Connection, e: &Entry, revision: u64) -> Result<(), Error> {
    let p = e.snapshot().map_err(|_| Error::InvalidDocument)?;
    db.execute("INSERT INTO documents VALUES(?1,?2,?3,?4) ON CONFLICT(id) DO UPDATE SET epoch=excluded.epoch,snapshot=excluded.snapshot,revision=excluded.revision",params![e.id().as_slice(),e.epoch().to_be_bytes().as_slice(),p.bytes,revision.to_be_bytes().as_slice()]).map_err(|_|Error::Database)?;
    project_date(db, e)
}
pub(super) fn enqueue(
    db: &Connection,
    e: &Entry,
    owner: [u8; 16],
    keys: &Ring,
    revision: u64,
    kind: sync_item_v1::Kind,
) -> Result<(), Error> {
    enqueue_based(db, e, owner, keys, revision, kind, None)
}
pub(super) fn enqueue_based(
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
pub(super) fn reason_code(reason: Option<RecoveryReason>) -> i64 {
    match reason {
        None => 0,
        Some(RecoveryReason::MissingBase) => 1,
        Some(RecoveryReason::UnavailableBase) => 2,
        Some(RecoveryReason::MetadataNeedsReview) => 3,
        Some(RecoveryReason::ConflictingText) => 4,
        Some(RecoveryReason::DeletedTarget) => 5,
        Some(RecoveryReason::ResourceLimit) => 6,
        Some(RecoveryReason::Unverified) => 7,
        Some(RecoveryReason::Unapplied) => 8,
        Some(RecoveryReason::AttachmentsNotCopied) => 9,
    }
}
pub(super) fn reason(code: i64) -> Result<Option<RecoveryReason>, Error> {
    Ok(match code {
        0 => None,
        1 => Some(RecoveryReason::MissingBase),
        2 => Some(RecoveryReason::UnavailableBase),
        3 => Some(RecoveryReason::MetadataNeedsReview),
        4 => Some(RecoveryReason::ConflictingText),
        5 => Some(RecoveryReason::DeletedTarget),
        6 => Some(RecoveryReason::ResourceLimit),
        7 => Some(RecoveryReason::Unverified),
        8 => Some(RecoveryReason::Unapplied),
        9 => Some(RecoveryReason::AttachmentsNotCopied),
        _ => return Err(Error::InvalidSchema),
    })
}
pub(super) fn notice(
    db: &Connection,
    source: DocumentId,
    copy: Option<DocumentId>,
    old: u64,
    new: u64,
    why: Option<RecoveryReason>,
    edits: &[TextEdit],
) -> Result<(), Error> {
    write_notice(db, source, copy, old, new, why, edits).map(|_| ())
}

/// Return the token and whether this call owns the newly written notice.
pub(super) fn write_notice(
    db: &Connection,
    source: DocumentId,
    copy: Option<DocumentId>,
    old: u64,
    new: u64,
    why: Option<RecoveryReason>,
    edits: &[TextEdit],
) -> Result<(i64, bool), Error> {
    let mut bytes = Vec::new();
    for e in edits {
        bytes.extend_from_slice(&(e.position as u64).to_be_bytes());
        bytes.extend_from_slice(&(e.delete as u64).to_be_bytes());
        bytes.extend_from_slice(&(e.insert.len() as u64).to_be_bytes());
        bytes.extend_from_slice(e.insert.as_bytes());
    }
    let duplicate = db.query_row("SELECT token FROM sync_notices WHERE source=?1 AND copy IS ?2 AND old_epoch=?3 AND new_epoch=?4 AND reason=?5 AND edits=?6",params![source.as_slice(),copy.map(|x|x.to_vec()),old.to_be_bytes().as_slice(),new.to_be_bytes().as_slice(),reason_code(why),&bytes],|r|r.get(0)).optional().map_err(|_|Error::Database)?;
    if let Some(token) = duplicate {
        return Ok((token, false));
    }
    let count: i64 = db
        .query_row("SELECT count(*) FROM sync_notices", [], |r| r.get(0))
        .map_err(|_| Error::Database)?;
    if count >= QUEUE_LIMIT {
        return Err(Error::QueueFull);
    }
    db.execute("INSERT INTO sync_notices(source,copy,old_epoch,new_epoch,reason,edits) VALUES(?1,?2,?3,?4,?5,?6)",params![source.as_slice(),copy.map(|x|x.to_vec()),old.to_be_bytes().as_slice(),new.to_be_bytes().as_slice(),reason_code(why),bytes]).map_err(|_|Error::Database)?;
    Ok((db.last_insert_rowid(), true))
}
/// The planned reset of one document (`install_checkpoint`).
pub(super) struct ResetPlan {
    pub(super) id: DocumentId,
    pub(super) entry: Option<Entry>,
    pub(super) copy: Option<Box<Entry>>,
    pub(super) notice: Option<PlannedNotice>,
    pub(super) revision: u64,
    pub(super) replace: bool,
    pub(super) send: bool,
    pub(super) baseline: Option<Packet>,
    pub(super) blocked: bool,
}
/// Plan one document of a checkpoint without writing anything: install the
/// snapshot (merge, or replace by a newer epoch with its local work rebased or
/// copied), or retire a purged document.
pub(super) fn plan_reset(
    tx: &Connection,
    id: DocumentId,
    packet: Option<&Packet>,
    (replica, budget, _): Parts,
    created_at: u64,
    seen: &BTreeSet<DocumentId>,
    generated: &mut BTreeSet<DocumentId>,
) -> Result<ResetPlan, Error> {
    let existing = row(tx, id)?;
    let source_revision = existing.as_ref().map_or(0, |row| row.2);
    let revision = source_revision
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
        source_revision,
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
pub(super) fn apply_reset(
    tx: &Connection,
    p: ResetPlan,
    keys: &Ring,
    owner: [u8; 16],
) -> Result<(), Error> {
    if p.replace {
        quarantine(tx, p.id)?;
    }
    if let Some(e) = p.entry {
        if p.replace {
            discard_old_epoch_payloads(tx, p.id, e.epoch())?;
        }
        save(tx, &e, p.revision)?;
        if p.send {
            enqueue(tx, &e, owner, keys, p.revision, sync_item_v1::Kind::Change)?;
        }
    } else {
        retire(tx, p.id)?;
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
/// Same-epoch CRDT merge of one pulled item. False: causal dependencies are
/// still missing (nothing was written).
pub(super) fn merge(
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
        // cost the agent's locked memory.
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
pub(super) fn fresh_copy(
    tx: &Connection,
    created_at: u64,
    source_revision: u64,
) -> Result<CopyIdentity, Error> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| Error::EntropyUnavailable)?;
    if id == [0; 16] || row(tx, id)?.is_some() || is_retired(tx, id)? {
        return Err(Error::InvalidIdentity);
    }
    Ok(CopyIdentity {
        id,
        created_at,
        source_revision,
    })
}
pub(super) fn complete_forget(
    tx: &Connection,
    item: [u8; 16],
    seq: u64,
    (replica, budget, owner): Parts,
    keys: Option<&Ring>,
    pulled: bool,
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
            // Until the pulled item is durably waiting for review, the
            // request keeps backups fenced even after an acknowledged push.
            if pulled {
                tx.execute("DELETE FROM sync_forget WHERE doc=?1", [id.as_slice()])
                    .map_err(|_| Error::Database)?;
            }
            return Ok(OwnEpoch::Review);
        }
    }
    let revision = revision.checked_add(1).ok_or(Error::CounterExhausted)?;
    quarantine(tx, id)?;
    discard_old_epoch_payloads(tx, id, start.epoch)?;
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
pub(super) fn install_epoch(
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
        .recover_epoch(start, b.as_ref(), fresh_copy(tx, created_at, revision)?)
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
    discard_old_epoch_payloads(tx, id, start.epoch)?;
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
pub(super) fn purge_received(
    tx: &Connection,
    id: DocumentId,
    old: Option<DocumentRow>,
    (replica, budget, owner): Parts,
    keys: &Ring,
    created_at: u64,
) -> Result<bool, Error> {
    let mut copy = None;
    let mut planned = None;
    if let Some((epoch, bytes, revision)) = old {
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
            .recover_purged(id, b.as_ref(), fresh_copy(tx, created_at, revision)?)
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
pub(super) fn resolve_pending(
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
/// A history-free diary copy prepared before the review transaction.
pub struct PreparedReviewCopy {
    pub(super) review: SyncReview,
    entry: Box<Entry>,
    owner: [u8; 16],
    omitted: Vec<OmittedAttachment>,
}

impl PreparedReviewCopy {
    pub(super) fn publish(
        self,
        tx: &Connection,
        parts: Parts,
        keys: &Ring,
    ) -> Result<(DocumentId, Vec<OmittedAttachment>), Error> {
        if self.owner != parts.2 || self.entry.replica() != parts.0 {
            return Err(Error::StaleRevision);
        }
        let id = self.entry.id();
        if row(tx, id)?.is_some() || is_retired(tx, id)? {
            return Err(Error::InvalidIdentity);
        }
        save(tx, &self.entry, 1)?;
        enqueue(
            tx,
            &self.entry,
            parts.2,
            keys,
            1,
            sync_item_v1::Kind::Change,
        )?;
        Ok((id, self.omitted))
    }
}

pub(super) fn accept_review_epoch(
    tx: &Connection,
    start: &Packet,
    revision: u64,
    parts: Parts,
) -> Result<(), Error> {
    let (epoch, bytes, _) = row(tx, start.doc_id)?.ok_or(Error::StaleRevision)?;
    let current = Entry::from_snapshot(
        &Packet {
            doc_id: start.doc_id,
            epoch,
            bytes,
        },
        parts.0,
        parts.1,
    )
    .map_err(|_| Error::InvalidDocument)?;
    let entry = current
        .accept_sync_epoch(start)
        .map_err(|_| Error::InvalidDocument)?;
    drop(current);
    discard_old_epoch_payloads(tx, start.doc_id, start.epoch)?;
    save(
        tx,
        &entry,
        revision.checked_add(1).ok_or(Error::CounterExhausted)?,
    )?;
    set_base(tx, start)
}

/// Early mappings used an implicit rowid that VACUUM could renumber. Drop an
/// unsafe projection before a privacy transition can fire its old triggers.
pub(super) fn discard_legacy_search_projection(db: &Connection) -> Result<(), Error> {
    if !has_table(db, "main", "journal_search_ids")? {
        return Ok(());
    }
    let stable: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('journal_search_ids') WHERE name='search_id' AND pk=1)",
        [], |row| row.get(0),
    ).map_err(|_|Error::Database)?;
    let bounded: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('journal_search_ids') WHERE name='first_day')",[], |r|r.get(0)).map_err(|_|Error::Database)?;
    let protected = has_table(db, "main", "journal_fts_config")?
        && db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM journal_fts_config WHERE k='secure-delete' AND v=1)",
                [],
                |row| row.get::<_, bool>(0),
            )
            .map_err(|_| Error::Database)?;
    if !stable || !protected || !bounded {
        db.execute_batch(
            "DROP TRIGGER IF EXISTS invalidate_search_update;
             DROP TRIGGER IF EXISTS invalidate_search_delete;
             DROP TABLE IF EXISTS journal_fts; DROP TABLE journal_search_ids;",
        )
        .map_err(|_| Error::Database)?;
    }
    Ok(())
}

impl SyncStore {
    /// Local journal search. Only unlocked SQLCipher state holds the disposable
    /// projection. Document commits invalidate changed rows in the same transaction.
    pub fn search_journal(&self, phrase: &str) -> Result<Vec<DocumentId>, Error> {
        if phrase.trim().is_empty() || phrase.len() > 1024 || phrase.chars().any(char::is_control) {
            return Err(Error::InvalidDocument);
        }
        use crate::documents::query::{Predicate, Query, Term};
        self.search_query(
            &Query(vec![Term {
                negated: false,
                predicate: Predicate::Phrase(phrase.into()),
            }]),
            None,
        )
    }

    /// Return visible undated journal entries.
    pub fn search_undated(&self) -> Result<Vec<DocumentId>, Error> {
        use crate::documents::query::{Predicate, Query, Term};
        self.search_query(
            &Query(vec![Term {
                negated: false,
                predicate: Predicate::Date(None),
            }]),
            None,
        )
    }

    pub fn search_query(
        &self,
        query: &crate::documents::query::Query,
        catalog: Option<&crate::documents::tags::Catalog>,
    ) -> Result<Vec<DocumentId>, Error> {
        use crate::documents::{query::Predicate, tags::Filter};
        let tx = self
            .store
            .db
            .unchecked_transaction()
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        discard_legacy_search_projection(&tx)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS journal_search_ids(search_id INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE, first_day TEXT, last_day TEXT);
            CREATE VIRTUAL TABLE IF NOT EXISTS journal_fts USING fts5(body);
            CREATE TRIGGER IF NOT EXISTS invalidate_search_update AFTER UPDATE ON documents BEGIN
                DELETE FROM journal_fts WHERE rowid=(SELECT rowid FROM journal_search_ids WHERE id=old.id);
                DELETE FROM journal_search_ids WHERE id=old.id;
            END;
            CREATE TRIGGER IF NOT EXISTS invalidate_search_delete AFTER DELETE ON documents BEGIN
                DELETE FROM journal_fts WHERE rowid=(SELECT rowid FROM journal_search_ids WHERE id=old.id);
                DELETE FROM journal_search_ids WHERE id=old.id;
            END;").map_err(|_|Error::Database)?;
        tx.execute(
            "INSERT INTO journal_fts(journal_fts,rank) VALUES('secure-delete',1)",
            [],
        )
        .map_err(|_| Error::Database)?;
        loop {
            let mut query=tx.prepare("SELECT id FROM documents WHERE id NOT IN (SELECT id FROM journal_search_ids) LIMIT 64").map_err(|_|Error::Database)?;
            let ids = query
                .query_map([], |r| r.get::<_, DocumentId>(0))
                .map_err(|_| Error::Database)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| Error::Database)?;
            if ids.is_empty() {
                break;
            }
            for id in ids {
                tx.execute(
                    "INSERT INTO journal_search_ids(id) VALUES(?1)",
                    [id.as_slice()],
                )
                .map_err(|_| Error::Database)?;
                let rowid = tx.last_insert_rowid();
                if let Some(saved) = self.load(id)?
                    && saved.entry.kind().map_err(|_| Error::InvalidDocument)? == "entry"
                    && !saved
                        .entry
                        .is_deleted()
                        .map_err(|_| Error::InvalidDocument)?
                    && !saved
                        .entry
                        .privacy()
                        .map_err(|_| Error::InvalidDocument)?
                        .encrypted_only
                {
                    let date = saved
                        .entry
                        .entry_date()
                        .map_err(|_| Error::InvalidDocument)?;
                    let (first, last, _, _) = crate::documents::dates::order_key(&date, 0, id)
                        .map_err(|_| Error::InvalidDocument)?;
                    tx.execute(
                        "UPDATE journal_search_ids SET first_day=?1,last_day=?2 WHERE search_id=?3",
                        params![first, last, rowid],
                    )
                    .map_err(|_| Error::Database)?;
                    tx.execute(
                        "INSERT INTO journal_fts(rowid,body) VALUES(?1,?2)",
                        params![rowid, saved.entry.markdown()],
                    )
                    .map_err(|_| Error::Database)?;
                }
            }
        }
        let mut sql = String::from("SELECT id FROM journal_search_ids WHERE first_day IS NOT NULL");
        let mut params = Vec::<String>::new();
        let mut positive = Vec::new();
        let mut negative = Vec::new();
        let mut tags = Vec::new();
        let mut undated = false;
        for term in &query.0 {
            match &term.predicate {
                Predicate::Tag(name) => tags.push((term.negated, Filter::new(name, catalog))),
                Predicate::Date(None) => undated = true,
                Predicate::Date(Some(range)) => {
                    sql.push_str(" AND last_day >= ? AND first_day <= ?");
                    params.push(range.start.clone());
                    params.push(range.end.clone());
                }
                Predicate::Word(text) | Predicate::Phrase(text) | Predicate::Prefix(text) => {
                    let mut literal = format!("\"{}\"", text.replace('"', "\"\""));
                    if matches!(term.predicate, Predicate::Prefix(_)) {
                        literal.push('*');
                    }
                    if term.negated {
                        negative.push(literal);
                    } else {
                        positive.push(literal);
                    }
                }
            }
        }
        sql.push_str(if undated {
            " AND first_day = '~'"
        } else {
            " AND first_day <> '~'"
        });
        if !positive.is_empty() {
            sql.push_str(
                " AND search_id IN (SELECT rowid FROM journal_fts WHERE journal_fts MATCH ?)",
            );
            params.push(positive.join(" AND "));
        }
        if !negative.is_empty() {
            sql.push_str(
                " AND search_id NOT IN (SELECT rowid FROM journal_fts WHERE journal_fts MATCH ?)",
            );
            params.push(negative.join(" OR "));
        }
        sql.push_str(" ORDER BY id");
        let mut q = tx.prepare(&sql).map_err(|_| Error::Database)?;
        let rows = q
            .query_map(rusqlite::params_from_iter(params.iter()), |r| {
                r.get::<_, DocumentId>(0)
            })
            .map_err(|_| Error::Database)?;
        let mut results = Vec::new();
        'candidates: for row in rows {
            let id = row.map_err(|_| Error::Database)?;
            if !tags.is_empty() {
                let item = self.load(id)?.ok_or(Error::InvalidDocument)?;
                for (negated, tag) in &tags {
                    if tag
                        .matches(&item.entry)
                        .map_err(|_| Error::InvalidDocument)?
                        == *negated
                    {
                        continue 'candidates;
                    }
                }
            }
            results.push(id);
            if results.len() == 100 {
                break;
            }
        }
        drop(q);
        tx.commit().map_err(|_| Error::Database)?;
        Ok(results)
    }

    /// Insert a validated backup document into a new local staging store.
    /// Preserve its document ID and epoch while giving it a new local
    /// revision. The caller owns staging and publishes the profile after
    /// validating the entire archive. This operation never queues sync work.
    pub fn import_backup_entry(&mut self, entry: &Entry) -> Result<(), Error> {
        if !self.is_local() {
            return Err(Error::WrongOwner);
        }
        let packet = entry.snapshot().map_err(|_| Error::InvalidDocument)?;
        let bytes = zeroize::Zeroizing::new(packet.bytes);
        if bytes.len() > self.store.budget.encoded_bytes {
            return Err(Error::InvalidDocument);
        }
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        if is_retired(&tx, entry.id())? || row(&tx, entry.id())?.is_some() {
            return Err(Error::InvalidIdentity);
        }
        tx.execute(
            "INSERT INTO documents(id,epoch,snapshot,revision) VALUES(?1,?2,?3,?4)",
            params![
                entry.id().as_slice(),
                entry.epoch().to_be_bytes().as_slice(),
                bytes.as_slice(),
                1_u64.to_be_bytes().as_slice()
            ],
        )
        .map_err(|_| Error::Database)?;
        project_date(&tx, entry)?;
        tx.commit().map_err(|_| Error::Database)
    }

    /// Import a verified local snapshot into a fresh, paused staging store.
    /// The sealed initial item and the local record survive the same transaction.
    pub fn import_offline(
        &mut self,
        packet: &Packet,
        revision: u64,
        amk: &[u8; 32],
        version: u32,
    ) -> Result<(), Error> {
        let entry = Entry::from_snapshot(packet, self.store.replica, self.store.budget)
            .map_err(|_| Error::InvalidDocument)?;
        let mut item = [0; 16];
        getrandom::fill(&mut item).map_err(|_| Error::EntropyUnavailable)?;
        let context = sync_item_v1::Context {
            owner_id: self.store.owner,
            doc_id: packet.doc_id,
            item_id: item,
            device_id: self.store.replica.device_id,
            key_version: version,
            kind: sync_item_v1::Kind::Snapshot,
            epoch: packet.epoch,
            covers_up_to_seq: Some(0),
        };
        let ciphertext = Ring::new(amk, version, &self.keys)
            .in_stream(self.stream)
            .seal(&context, &packet.bytes)?;
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        if stream_selected(&tx)? || revision == 0 || item == [0; 16] {
            return Err(Error::InvalidSequence);
        }
        tx.execute(
            "INSERT INTO documents(id,epoch,snapshot,revision) VALUES(?1,?2,?3,?4)",
            params![
                packet.doc_id.as_slice(),
                packet.epoch.to_be_bytes().as_slice(),
                packet.bytes,
                revision.to_be_bytes().as_slice()
            ],
        )
        .map_err(|_| Error::Database)?;
        project_date(&tx, &entry)?;
        tx.execute(
            "INSERT INTO mailbox.snapshot_inflight VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![
                item.as_slice(),
                packet.doc_id.as_slice(),
                context.device_id.as_slice(),
                version,
                packet.epoch.to_be_bytes().as_slice(),
                0u64.to_be_bytes().as_slice(),
                ciphertext
            ],
        )
        .map_err(|_| Error::Database)?;
        tx.commit().map_err(|_| Error::Database)
    }

    /// Build a diary copy using fresh, already sealed blobs supplied by `reseal`.
    /// This performs no database writes. The host may report an absent blob,
    /// or an authenticated-stream failure only with explicit user opt-in.
    /// Environmental failures must abort preparation.
    pub fn prepare_review_copy(
        &self,
        review: SyncReview,
        now: u64,
        mut reseal: impl FnMut(
            DocumentId,
            &crate::record::AttachmentMetadata,
        ) -> Result<ReviewAttachment, Error>,
    ) -> Result<PreparedReviewCopy, Error> {
        if self.sync_review(review.document)? != Some(review) {
            return Err(Error::StaleRevision);
        }
        let current = self.load(review.document)?.ok_or(Error::StaleRevision)?;
        if current.revision != review.revision {
            return Err(Error::StaleRevision);
        }
        let identity = fresh_copy(&self.store.db, now, current.revision)?;
        let id = identity.id;
        let mut failure = None;
        let mut omitted = Vec::new();
        let entry = current
            .entry
            .copy_for_sync_review(identity, |m| {
                let spec = (|| {
                    let blob = match reseal(id, m)? {
                        ReviewAttachment::Resealed(blob) => blob,
                        ReviewAttachment::Omitted(reason) => {
                            omitted.push(OmittedAttachment { id: m.id, reason });
                            return Ok(None);
                        }
                    };
                    if blob.id == [0; 16]
                        || blob.id == m.blob_id
                        || blob.key.as_bytes() == m.file_key.as_bytes()
                    {
                        return Err(Error::InvalidDocument);
                    }
                    let mut aid = [0; 16];
                    getrandom::fill(&mut aid).map_err(|_| Error::EntropyUnavailable)?;
                    if aid == m.id {
                        return Err(Error::InvalidIdentity);
                    }
                    Ok(Some(AttachmentSpec {
                        id: aid,
                        blob_id: blob.id,
                        mime: m.mime.clone(),
                        size: m.size,
                        created_at: m.created_at,
                        caption: m.caption.clone(),
                        file_key: blob.key,
                    }))
                })();
                spec.map_err(|e| {
                    failure = Some(e);
                    crate::documents::Error::InvalidAttachment
                })
            })
            .map_err(|_| failure.unwrap_or(Error::InvalidDocument))?;
        Ok(PreparedReviewCopy {
            review,
            entry: Box::new(entry),
            owner: self.store.owner,
            omitted,
        })
    }

    pub fn load(&self, id: DocumentId) -> Result<Option<StoredEntry>, Error> {
        self.store.load(id)
    }
    /// Look up a document within this open owner/module store. A caller with no
    /// local store for the module has no observations and reports Unknown.
    pub fn reference_state(&self, id: DocumentId) -> Result<crate::references::TargetState, Error> {
        let deleted = self
            .load(id)?
            .map(|saved| saved.entry.is_deleted())
            .transpose()
            .map_err(|_| Error::InvalidDocument)?;
        let retired = deleted.is_none() && self.is_retired(id)?;
        Ok(crate::references::TargetState::from_local(deleted, retired))
    }
    /// The blob of every file attached to the record, removed attachments
    /// included. None: no such record here.
    pub fn attached_blobs(&self, id: DocumentId) -> Result<Option<Vec<[u8; 16]>>, Error> {
        self.load(id)?
            .map(|d| d.entry.attachment_blobs())
            .transpose()
            .map_err(|_| Error::InvalidDocument)
    }
    /// The record when its time in the trash is over at `now_unix_seconds`
    /// and nothing in it waits for a review. None: not there, or not yet.
    pub fn purge_due(
        &self,
        id: DocumentId,
        now_unix_seconds: u64,
    ) -> Result<Option<PurgeDue>, Error> {
        let Some(d) = self.load(id)? else {
            return Ok(None);
        };
        if d.entry.kind().map_err(|_| Error::InvalidDocument)? != "entry" {
            return Ok(None);
        }
        if !matches!(
            d.entry.purge_eligibility(now_unix_seconds, false),
            Ok(crate::documents::PurgeEligibility::Ready(_))
        ) {
            return Ok(None);
        }
        Ok(Some(PurgeDue {
            revision: d.revision,
            blobs: d.entry.attachment_blobs().ok(),
        }))
    }
    pub fn local_commit(
        &mut self,
        e: &Entry,
        expected: Option<u64>,
        amk: &[u8; 32],
        version: u32,
    ) -> Result<Commit, Error> {
        self.store.commit_staged(
            e,
            expected,
            &Ring::new(amk, version, &self.keys).in_stream(self.stream),
            self.store.cursor()?,
            |_| {},
        )
    }
    /// Atomically publish the user's own forget-history operation at once, for
    /// a store that has no server (yet). Unlike a recovered server checkpoint,
    /// this creates an Epoch item (none after [`Self::keep_local`]). Visible work is preserved in the shallow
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
    pub(super) fn forget_hook(
        &mut self,
        id: DocumentId,
        expected: u64,
        amk: &[u8; 32],
        version: u32,
        mut hook: impl FnMut(u8),
    ) -> Result<Packet, Error> {
        let keys = &Ring::new(amk, version, &self.keys).in_stream(self.stream);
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
        // The epoch below carries the cursor as its base: the server would
        // delete an item this device has stored but not applied, or put
        // aside without its key.
        if !self.store.local && unseen_here(&tx, id, keys)? {
            return Err(Error::Unseen);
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
        discard_old_epoch_payloads(&tx, id, entry.epoch())?;
        save(&tx, &entry, next)?;
        hook(1);
        if !self.store.local {
            enqueue_based(
                &tx,
                &entry,
                self.store.owner,
                keys,
                next,
                sync_item_v1::Kind::Epoch,
                Some(base),
            )?;
        }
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
        self.purge_confirmed(id, expected, amk, version, now_unix_seconds, false)
    }
    /// Separate explicit consent applies only to unapplied or abandoned changes.
    pub fn purge_confirmed(
        &mut self,
        id: DocumentId,
        expected: u64,
        amk: &[u8; 32],
        version: u32,
        now_unix_seconds: u64,
        discard_unapplied: bool,
    ) -> Result<(), Error> {
        let keys = &Ring::new(amk, version, &self.keys).in_stream(self.stream);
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
        if discard_unapplied && has_table(&tx, "mailbox", "waiting")? {
            // Other unseen inputs still veto the purge. A veto rolls back this deletion.
            tx.execute(
                "DELETE FROM mailbox.waiting WHERE doc=?1 AND reason IN (6,7)",
                [id.as_slice()],
            )
            .map_err(|_| Error::Database)?;
        }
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
        if self.store.local {
            return tx.commit().map_err(|_| Error::Database);
        }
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
    /// sync-v1 §5.7: make the `epoch` item of every waiting forget request,
    /// with `baseSeq` = the cursor. Call after pulling, so the epoch covers
    /// what this device has seen; the document itself changes only once the
    /// item is stored ([`Self::acknowledge_at`]). Returns how many were made.
    pub fn prepare_forgets(&mut self, amk: &[u8; 32], version: u32) -> Result<u64, Error> {
        let keys = &Ring::new(amk, version, &self.keys).in_stream(self.stream);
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
    pub fn notices(&self) -> Result<Vec<DurableNotice>, Error> {
        let mut s = self.store.db.prepare(
            "SELECT token,source,copy,old_epoch,new_epoch,reason,edits FROM sync_notices
             WHERE NOT EXISTS (SELECT 1 FROM sync_checkpoint_pending p WHERE p.notice=token AND p.owned)
             ORDER BY token",
        ).map_err(|_| Error::Database)?;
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
}
