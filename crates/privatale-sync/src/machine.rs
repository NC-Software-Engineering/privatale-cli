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

//! One sync round inside the unlocked agent: push the durable outbox, pull and
//! durably receive pages, apply them in order (including pulled epoch and
//! purge transitions, CONF-06/08), compact documents with a long log (STO-05)
//! and fall back to a full checkpoint reset after `cursor_expired` (CONF-09).
//! Every server item is verified by the store before it is applied.
//!
//! Items larger than the inline limit travel as blobs (STO-06): the stream is
//! uploaded and committed before the item that references it is pushed, and a
//! pulled reference is downloaded before the item is received. An item sealed
//! with an AMK version this device lacks makes it fetch its envelope first
//! (CONF-13); one that no genuine envelope delivers is put aside (KEY-03). New
//! items always use the newest version.
//!
//! A refused item never holds back other records (sync-v1 §5.1), and a
//! forget-history request becomes an epoch only after the pull, so its device
//! has seen everything the epoch replaces (§5.7).
//!
//! Attachment files (CONF-12) are uploaded before any push, so no item that
//! references one reaches the server first (a file that cannot be uploaded
//! holds back only its record); a purged record's files are deleted once its
//! purge marker is stored (sync-v1 §7.1).
use crate::sync_v1::client::{
    CHECKPOINT_ATTEMPTS, Client, Exchange, MAX_CHECKPOINT_PAGES, PushStatus, SyncError,
};
use privatale_core::{
    blob_v1,
    operations::store::{
        ApplyResult, ApplyStore, Delivery, DocumentReset, EncryptedItem, Error as StoreError,
        Inbox, MAX_LARGE_BODY as MAX_LARGE_ITEM_BODY, Outbox, Refusal, ReplicationStore,
        large_join, large_parts,
    },
    sync_item_v1::Kind,
};
use serde::Serialize;
use std::collections::BTreeSet;

use zeroize::Zeroizing;

const PUSH_BATCH: usize = 32;
/// Request body budget of one push (the server limit is 4 MiB, §5.1): inline
/// payloads travel as base64, blob-backed items as a short reference.
const PUSH_BUDGET: usize = (4 << 20) - (64 << 10);
const ITEM_OVERHEAD: usize = 512;

/// Wire size estimate of one queued item in a push body.
fn wire_size(ciphertext: &[u8]) -> usize {
    if large_parts(ciphertext).is_some() {
        ITEM_OVERHEAD
    } else {
        ciphertext.len().div_ceil(3) * 4 + ITEM_OVERHEAD
    }
}

/// Consecutive batches of at most `PUSH_BATCH` items and `PUSH_BUDGET` bytes.
fn batches(items: &[EncryptedItem]) -> Vec<&[EncryptedItem]> {
    let mut out = Vec::new();
    let (mut start, mut bytes) = (0, 0);
    for (i, item) in items.iter().enumerate() {
        let n = wire_size(&item.ciphertext);
        if i > start && (i - start == PUSH_BATCH || bytes + n > PUSH_BUDGET) {
            out.push(&items[start..i]);
            (start, bytes) = (i, 0);
        }
        bytes += n;
    }
    if start < items.len() {
        out.push(&items[start..]);
    }
    out
}
const PULL_LIMIT: u32 = 128;
const MAX_PAGES: usize = 10_000;
const CHUNK: u64 = crate::sync_v1::wire::MAX_CHUNK_BYTES as u64;
/// STO-05: compact after more than 200 changes or 256 KiB since the last snapshot.
pub const COMPACT_CHANGES: u64 = 200;
pub const COMPACT_BYTES: u64 = 256 * 1024;

#[derive(Default, Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unverified_revocations: Vec<String>,
    pub pushed: u64,
    pub duplicates: u64,
    /// Items the server refused (purged document, stale epoch, ...). A refused
    /// epoch of a forget request is made again, a refused purge marker of an
    /// already purged record is done; others stay queued until the pull
    /// converts them (rebase or conflict copy). Other records keep going.
    pub rejected: u64,
    /// Items still queued after the round: refused and not yet converted, or
    /// waiting for their record's attachment files.
    pub held: u64,
    /// Attachment files not uploaded (over the media quota, or unreadable
    /// here); their records' items wait, the rest of the round goes on.
    pub media_held: u64,
    /// Epochs made for forget-history requests (sync-v1 §5.7).
    pub forgets: u64,
    /// Forget requests still waiting for their epoch to be stored (not made
    /// yet, refused and to be made again, or a record holding an item this
    /// device cannot read: it has not seen it, Н11).
    pub forgets_waiting: u64,
    pub received: u64,
    pub applied: u64,
    pub quarantined: u64,
    /// Authenticated items waiting for a compatible reader in this stream.
    pub parked: u64,
    pub resets: u64,
    /// Snapshots uploaded by this round (STO-05).
    pub compacted: u64,
    /// Records purged by this round after 30 days in the trash (CONF-06).
    pub purged: u64,
    /// Attachment files uploaded by this round (CONF-12).
    pub media_uploaded: u64,
    /// Attachment files of purged records deleted on the server.
    pub media_released: u64,
    pub needs_review: bool,
    pub notices: u64,
    pub cursor: u64,
    pub pending_dependencies: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Sync(SyncError),
    Store,
    /// Applying a privacy transition requires removing the previous copy.
    MigrationBackup,
    /// Durable receipt continued, but the waiting limit prevented application.
    WaitingLimit,
    Crypto,
    /// An item needs an AMK version with no envelope for this device.
    MissingKey,
    RecoveryRecipientMissing,
    /// The server saw later items from this device than its local state
    /// knows: a restored or cloned database (CONF-10).
    RestoreRequired,
    /// A referenced attachment file is missing or unreadable here, so the
    /// item that adds it cannot be sent (CONF-12).
    Media,
}

impl From<crate::keyring::KeyError> for Failure {
    fn from(e: crate::keyring::KeyError) -> Self {
        use crate::keyring::KeyError;
        match e {
            KeyError::Sync(s) => s.into(),
            KeyError::Missing => Failure::MissingKey,
            KeyError::Crypto => Failure::Crypto,
            KeyError::RecoveryRecipientMissing => Failure::RecoveryRecipientMissing,
        }
    }
}
impl From<SyncError> for Failure {
    fn from(e: SyncError) -> Self {
        Failure::Sync(e)
    }
}

pub(crate) fn store_err<T>(r: Result<T, StoreError>) -> Result<T, Failure> {
    r.map_err(|e| match e {
        StoreError::Crypto => Failure::Crypto,
        StoreError::MissingKey => Failure::MissingKey,
        StoreError::RestoreRequired => Failure::RestoreRequired,
        StoreError::MigrationBackup => Failure::MigrationBackup,
        _ => Failure::Store,
    })
}

/// Exact `PTB1` stream length from its header, within the bounded profile.
fn stream_len(header: &[u8]) -> Option<u64> {
    if header.len() < 45 || &header[..4] != b"PTB1" {
        return None;
    }
    let padded = u64::from_le_bytes(header[37..45].try_into().ok()?);
    let max = blob_v1::sizes(MAX_LARGE_ITEM_BODY as u64).ok()?.0;
    (padded <= max).then(|| 45 + padded + 40 * padded.div_ceil(blob_v1::CHUNK as u64))
}

pub struct Machine<'a, E: Exchange, D: Driver<E>> {
    pub dir: &'a D::Dir,
    pub owner: [u8; 16],
    pub store: &'a mut D::Store,
    /// AMK version 1 (the profile AMK); newer versions are in `ring`.
    pub amk: &'a [u8; 32],
    pub ring: &'a mut D::Ring,
    pub client: &'a mut Client<E>,
    pub now: u64,
    /// Also purge records that spent 30 days in the trash (CONF-06); the
    /// caller limits how often, as it reads every record.
    pub purge_trash: bool,
    /// Local attachment files; `None` for a profile without media.
    pub media: Option<&'a D::Media>,
}

/// Host capabilities used at the edges of a replication round.
pub trait Driver<E: Exchange>: Sized {
    type Store: ReplicationStore;
    type Dir: ?Sized;
    type Ring;
    type Media;
    type Inbox: Inbox;
    type Outbox: Outbox;
    fn inbox(dir: &Self::Dir, owner: [u8; 16]) -> Result<Self::Inbox, StoreError>;
    fn outbox(dir: &Self::Dir, owner: [u8; 16]) -> Result<Self::Outbox, StoreError>;
    fn install(m: &mut Machine<'_, E, Self>) -> Result<(), Failure>;
    fn current(m: &Machine<'_, E, Self>) -> (Zeroizing<[u8; 32]>, u32);
    fn fetch_keys(m: &mut Machine<'_, E, Self>) -> Result<bool, Failure>;
    fn upload_media(
        m: &mut Machine<'_, E, Self>,
        s: &mut Summary,
    ) -> Result<BTreeSet<[u8; 16]>, Failure>;
    fn release_media(m: &mut Machine<'_, E, Self>, s: &mut Summary) -> Result<(), Failure>;
    fn purge_expired(m: &mut Machine<'_, E, Self>, s: &mut Summary) -> Result<(), Failure>;
    fn check_revocations(m: &mut Machine<'_, E, Self>) -> Result<Vec<String>, Failure>;
}
impl<'a, E: Exchange, D: Driver<E>> Machine<'a, E, D> {
    /// Replace a pulled blob reference by the downloaded stream.
    fn materialize(&mut self, d: &mut Delivery) -> Result<(), Failure> {
        let c = &d.item.ciphertext;
        if c.len() != 20 || &c[..4] != privatale_core::operations::store::LARGE_MAGIC {
            return Ok(());
        }
        let blob: [u8; 16] = c[4..20].try_into().expect("stub");
        let first = self.client.get_chunk(blob, 0)?;
        let total = stream_len(&first).ok_or(Failure::Sync(SyncError::Protocol))?;
        // Every chunk has its exact size (§7): an empty or short one is a
        // protocol error, never a reason to ask again.
        let chunk = |n: u64| (total - n * CHUNK).min(CHUNK) as usize;
        if first.len() != chunk(0) {
            return Err(Failure::Sync(SyncError::Protocol));
        }
        let mut stream = first;
        for n in 1..total.div_ceil(CHUNK) {
            let next = self.client.get_chunk(blob, n)?;
            if next.len() != chunk(n) {
                return Err(Failure::Sync(SyncError::Protocol));
            }
            stream.extend(next);
        }
        d.item.ciphertext = large_join(blob, &stream);
        Ok(())
    }

    fn upload(&mut self, ciphertext: &[u8]) -> Result<(), Failure> {
        if let Some((blob, stream)) = large_parts(ciphertext) {
            self.client.upload_blob(blob, stream)?;
        }
        Ok(())
    }

    /// Push the outbox in queue order (sync-v1 §5.1). The server stops at a
    /// refusal; the rest is sent again without the refused item's record, so
    /// one record never holds back the others. `held` records wait for their
    /// attachment files — but not what was already sent once (its files were
    /// there then, and its outcome must be learnt) nor a purge marker, which
    /// needs no file (Н22). A transition hold is separate and starts only once
    /// the transition has been pulled, so an earlier refusal can be followed
    /// by one more push to learn a definitive result under that hold. Returns
    /// the items refused by this push: still queued ones are known not to be stored.
    pub(crate) fn push(
        &mut self,
        s: &mut Summary,
        held: &BTreeSet<[u8; 16]>,
    ) -> Result<BTreeSet<[u8; 16]>, Failure> {
        let mailbox = store_err(D::outbox(self.dir, self.owner))?;
        let mut waiting: BTreeSet<[u8; 16]> = BTreeSet::new();
        let mut refused = BTreeSet::new();
        // Every request settles at least its first item, so this ends.
        loop {
            // Н16: an epoch queued before `baseSeq` existed claims nothing
            // seen (0), so the server never lets it delete an unseen item.
            let transition_holds = store_err(self.store.transition_holds())?;
            let (items, bases): (Vec<EncryptedItem>, Vec<Option<u64>>) =
                store_err(mailbox.queued())?
                    .into_iter()
                    .filter(|q| {
                        let doc = &q.item.context.doc_id;
                        !transition_holds.contains(&q.item.context.item_id)
                            && !waiting.contains(doc)
                            && (!held.contains(doc) || q.sent || q.item.context.kind == Kind::Purge)
                    })
                    .map(|q| {
                        let legacy = q.item.context.kind == Kind::Epoch && q.base_seq.is_none();
                        (q.item, if legacy { Some(0) } else { q.base_seq })
                    })
                    .unzip();
            if items.is_empty() {
                return Ok(refused);
            }
            let mut again = false;
            let mut start = 0;
            for batch in batches(&items) {
                for item in batch {
                    self.upload(&item.ciphertext)?;
                }
                let ids: Vec<[u8; 16]> = batch.iter().map(|i| i.context.item_id).collect();
                store_err(self.store.mark_sent(&ids))?;
                let (outcomes, _) = self
                    .client
                    .push_based(batch, &bases[start..start + batch.len()])?;
                for (o, item) in outcomes.into_iter().zip(batch) {
                    let why = match (o.status, o.seq) {
                        (PushStatus::Stored, Some(seq)) | (PushStatus::Duplicate, Some(seq)) => {
                            if o.status == PushStatus::Stored {
                                s.pushed += 1;
                            } else {
                                s.duplicates += 1;
                            }
                            let (amk, v) = D::current(self);
                            store_err(self.store.acknowledge_at(o.item_id, seq, &amk, v))?;
                            continue;
                        }
                        (PushStatus::NotProcessed, _) => {
                            again = true;
                            continue;
                        }
                        (PushStatus::DocPurged, _) => Refusal::DocPurged,
                        (PushStatus::StaleEpoch, _) => Refusal::StaleEpoch,
                        (PushStatus::StaleBase, _) => Refusal::StaleBase,
                        (PushStatus::EpochAhead, _) => Refusal::EpochAhead,
                        (PushStatus::ItemConflict, _) => Refusal::ItemConflict,
                        (PushStatus::BlobMissing, _) => Refusal::BlobMissing,
                        _ => return Err(Failure::Sync(SyncError::Protocol)),
                    };
                    s.rejected += 1;
                    refused.insert(o.item_id);
                    again = true;
                    if !store_err(self.store.refused(o.item_id, why))? {
                        waiting.insert(item.context.doc_id);
                    }
                }
                start += batch.len();
                if again {
                    break;
                }
            }
            if !again {
                return Ok(refused);
            }
        }
    }

    /// One document of a full sync. A snapshot sealed with a version this
    /// device has no envelope for is left like one that does not decrypt
    /// (KEY-03): the next pull brings it again and puts it aside.
    fn install_document(
        &mut self,
        covers: u64,
        snapshot: Option<&Delivery>,
        doc: [u8; 16],
    ) -> Result<DocumentReset, Failure> {
        let mut fetched = false;
        loop {
            let (amk, v) = D::current(self);
            match self
                .store
                .checkpoint_document(covers, snapshot, doc, &amk, v, self.now)
            {
                Err(StoreError::MissingKey) if !fetched => {
                    fetched = true;
                    match D::fetch_keys(self) {
                        Ok(_) | Err(Failure::Crypto) => continue,
                        Err(e) => return Err(e),
                    }
                }
                Err(StoreError::MissingKey) => return Ok(DocumentReset::Unverified),
                other => return store_err(other),
            }
        }
    }

    /// Full sync from the server checkpoint (CONF-09), page by page and one
    /// document at a time, so memory holds one page and one document however
    /// large the account is (STO-06). The cursor moves to `covers` only after
    /// the last page; a `covers` that changes between pages (a compaction ran)
    /// starts it over. Review holds only the affected record.
    fn reset(&mut self, s: &mut Summary, rebuilding: bool) -> Result<(), Failure> {
        s.resets += 1;
        let cursor = store_err(self.store.cursor())?;
        'attempt: for _ in 0..CHECKPOINT_ATTEMPTS {
            store_err(self.store.begin_checkpoint())?;
            let mut after = None;
            let mut covers = None;
            for _ in 0..MAX_CHECKPOINT_PAGES {
                let page = self.client.checkpoint_page_checked(after)?;
                let c = page.covers;
                match covers {
                    // Inactivity expiry (SYNC-08) with a cursor already past
                    // `covers`: nothing after the cursor was removed, so the
                    // local state is the full sync result.
                    None if c < cursor => return Ok(()),
                    None => covers = Some(c),
                    Some(first) if first != c => continue 'attempt,
                    Some(_) => {}
                }
                for mut d in page.snapshots {
                    self.materialize(&mut d)?;
                    let doc = d.item.context.doc_id;
                    let outcome = self.install_document(c, Some(&d), doc)?;
                    if rebuilding
                        && matches!(
                            outcome,
                            DocumentReset::Unverified | DocumentReset::NeedsReview
                        )
                    {
                        return Err(Failure::RestoreRequired);
                    }
                }
                for doc in page.purged {
                    self.install_document(c, None, doc)?;
                }
                let Some(next) = page.next_doc else {
                    return store_err(self.store.finish_checkpoint(c));
                };
                after = Some(next);
            }
            return Err(Failure::Sync(SyncError::Protocol));
        }
        Err(Failure::Sync(SyncError::Transient))
    }

    /// Apply received items in sequence; skip only numbers the pages attested
    /// empty. False: stopped on missing dependencies or a needed review.
    fn drain(&mut self, through: u64, s: &mut Summary) -> Result<bool, Failure> {
        loop {
            let (amk, v) = D::current(self);
            let next = match self.store.apply_next_at(&amk, v, self.now) {
                Err(StoreError::MissingKey) => match D::fetch_keys(self) {
                    Ok(true) => continue,
                    // KEY-03: no envelope delivers the version (it is not
                    // genuine, or this device was left out of a rotation and
                    // must join again), or this device's envelope failed
                    // verification: the item can never be opened
                    // authentically; keep it aside and move on.
                    Ok(false) | Err(Failure::Crypto) => {
                        if store_err(self.store.quarantine_next())?.is_some() {
                            s.quarantined += 1;
                        }
                        continue;
                    }
                    Err(e) => return Err(e),
                },
                other => store_err(other)?,
            };
            match next {
                ApplyResult::Applied(_) => s.applied += 1,
                ApplyResult::Quarantined(_) => s.quarantined += 1,
                // Kept apart; its document waits, the rest go on.
                ApplyResult::Waiting(_) => {}
                ApplyResult::PendingDependencies => {
                    match self.store.relieve_waiting(&amk, v, self.now, through) {
                        Ok(true) => continue,
                        Err(StoreError::MissingKey) if D::fetch_keys(self)? => continue,
                        other => {
                            store_err(other)?;
                        }
                    }
                    s.pending_dependencies = true;
                    return Ok(false);
                }
                // Kept apart for the user; its document waits, the rest go on.
                ApplyResult::NeedsReview(_) => s.needs_review = true,
                ApplyResult::Gap => {
                    let before = store_err(self.store.cursor())?;
                    if store_err(self.store.skip_empty(through))? == before {
                        return Ok(true);
                    }
                }
            }
        }
    }

    /// Receive all pages, including after any completed checkpoint.
    pub(crate) fn pull(&mut self, s: &mut Summary, acknowledge: bool) -> Result<(), Failure> {
        let mut transport = store_err(D::inbox(self.dir, self.owner))?;
        let mut resets = 0;
        // Pages are contiguous from the cursor, so everything through `since`
        // is durably received and attested even while an item waits for a
        // later one (a newer epoch's covering snapshot, causal dependencies).
        let mut since = store_err(self.store.cursor())?;
        for _ in 0..MAX_PAGES {
            let page = match self.client.pull(since, PULL_LIMIT) {
                Err(SyncError::CursorExpired { .. }) if resets < 2 => {
                    resets += 1;
                    self.reset(s, !acknowledge)?;
                    since = store_err(self.store.cursor())?;
                    continue;
                }
                other => other?,
            };
            // Everything in (since, last] is received and attested by the page.
            let mut last = since;
            for mut d in page.deliveries {
                self.materialize(&mut d)?;
                let received = match transport.receive(&d) {
                    // T1: a page of large items can exceed the inbox budget;
                    // apply what is queued to make room, then retry once.
                    Err(StoreError::QueueFull) => {
                        self.drain(last, s)?;
                        transport.receive(&d)
                    }
                    other => other,
                };
                if store_err(received)? {
                    s.received += 1;
                }
                last = d.seq;
            }
            s.pending_dependencies = false;
            let drained = self.drain(page.next_since, s)?;
            let cursor = store_err(self.store.cursor())?;
            if acknowledge && cursor > 0 && cursor < page.head_seq {
                self.client.ack(cursor)?;
            }
            if !page.more {
                // Fetching the last page does not prove that its restore was applied.
                // Stop before maintenance, leaving both inbox and cursor intact.
                return if drained {
                    Ok(())
                } else {
                    Err(Failure::WaitingLimit)
                };
            }
            if drained && cursor < page.next_since {
                return Err(Failure::Sync(SyncError::Protocol));
            }
            since = page.next_since;
        }
        Err(Failure::Sync(SyncError::Protocol))
    }

    /// STO-05/SYNC-07: upload a snapshot for every document whose log grew past
    /// the limits. The server deletes what it covers only after storing it.
    fn compact(&mut self, s: &mut Summary) -> Result<(), Failure> {
        for id in store_err(self.store.compaction_due(COMPACT_CHANGES, COMPACT_BYTES))? {
            let (amk, v) = D::current(self);
            let Some(item) = store_err(self.store.compaction_snapshot(id, &amk, v))? else {
                continue;
            };
            self.upload(&item.ciphertext)?;
            match self.client.snapshot(&item) {
                Ok((seq, _)) => {
                    // CONF-10: the server counts this seq as ours.
                    store_err(self.store.snapshot_settled(item.context.item_id, Some(seq)))?;
                    s.compacted += 1;
                }
                // The next pull brings the purge marker or the new epoch.
                Err(SyncError::DocPurged | SyncError::StaleEpoch) => {
                    store_err(self.store.snapshot_settled(item.context.item_id, None))?;
                }
                // Kept: the next round sends it again (`retry_snapshots`).
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// CONF-10: a compaction snapshot whose response was lost is sent again
    /// (a stored one answers `duplicate` with its seq), so its seq counts as
    /// this device's and the server finishes what it started (Н6).
    fn retry_snapshots(&mut self, s: &mut Summary) -> Result<(), Failure> {
        for item in store_err(self.store.inflight_snapshots())? {
            self.upload(&item.ciphertext)?;
            let seq = match self.client.snapshot(&item) {
                Ok((seq, dup)) => {
                    if !dup {
                        s.compacted += 1;
                    }
                    Some(seq)
                }
                // Refused for good: nothing of it is stored.
                Err(
                    SyncError::DocPurged
                    | SyncError::StaleEpoch
                    | SyncError::InvalidRequest
                    | SyncError::Conflict
                    | SyncError::BlobMissing
                    | SyncError::NotFound,
                ) => None,
                Err(e) => return Err(e.into()),
            };
            store_err(self.store.snapshot_settled(item.context.item_id, seq))?;
        }
        Ok(())
    }

    /// CONF-10: with nothing left to send, every item the server holds from
    /// this device was acknowledged here. A higher `pushedSeq` means this
    /// database is an older copy (a restore or a clone): the store refuses to
    /// write until it is restored with a new peer identity.
    /// What is still queued must be known not to be stored: refused by the last
    /// push, durably refused while waiting for a transition, or never sent
    /// (e.g. a record held for its files). An unanswered attempt might have
    /// been stored, so the check waits.
    /// Without `refused` (Н23: before this round's own housekeeping writes,
    /// whose acknowledgement would hide the lag), only transition-held items
    /// may remain queued, and no forget request may wait. True when it ran.
    fn verify_progress(&mut self, refused: Option<&BTreeSet<[u8; 16]>>) -> Result<bool, Failure> {
        let queue = store_err(D::outbox(self.dir, self.owner).and_then(|m| m.queued()))?;
        let holds = store_err(self.store.transition_holds())?;
        let mut remaining = queue
            .iter()
            .filter(|q| !holds.contains(&q.item.context.item_id));
        let unknown = match refused {
            Some(refused) => {
                remaining.any(|q| q.sent && !refused.contains(&q.item.context.item_id))
            }
            None => remaining.next().is_some() || store_err(self.store.forget_requests())? > 0,
        };
        if unknown
            || store_err(self.store.initial_snapshot())?.is_some()
            || !store_err(self.store.inflight_snapshots())?.is_empty()
        {
            return Ok(false);
        }
        if self.store.stream_id() != self.owner {
            let progress = self
                .client
                .stream_progress()?
                .ok_or(Failure::Sync(SyncError::Protocol))?;
            store_err(
                self.store
                    .verify_device_progress(*progress.get(&self.store.stream_id()).unwrap_or(&0)),
            )?;
            return Ok(true);
        }
        let me = crate::sync_v1::wire::uuid_string(&self.client.device());
        let d = self
            .client
            .devices()?
            .into_iter()
            .find(|d| d.device_id == me)
            .ok_or(Failure::Sync(SyncError::Protocol))?;
        store_err(self.store.verify_device_progress(d.pushed_seq))?;
        Ok(true)
    }

    /// Refresh account keys without reading or writing the paused journal on the server.
    pub fn keys_only(&mut self) -> Result<Summary, Failure> {
        let unverified_revocations = D::check_revocations(self)?;
        D::fetch_keys(self)?;
        Ok(Summary {
            unverified_revocations,
            cursor: store_err(self.store.cursor())?,
            ..Summary::default()
        })
    }

    /// Push, pull, purge what spent 30 days in the trash, compact, make the
    /// epochs of waiting forget requests (after the pull, so they cover what
    /// this device has seen, sync-v1 §5.7), then
    /// push again so work produced by the pull (rebased edits, conflict
    /// copies) is not left behind.
    pub fn round(&mut self) -> Result<Summary, Failure> {
        let mut summary = Summary::default();
        let mut held = BTreeSet::new();
        let mut verified = false;
        let mut plan = Round::default();
        while let Some(action) = plan.next {
            let more = self.perform(action, &mut summary, &mut held, &mut verified)?;
            plan = plan.advance(more);
        }
        Ok(summary)
    }

    // Only the executor owns the transport, keys and storage. An error
    // discards this schedule; the next round starts from durable receipts.
    fn perform(
        &mut self,
        action: Action,
        s: &mut Summary,
        held: &mut BTreeSet<[u8; 16]>,
        verified: &mut bool,
    ) -> Result<bool, Failure> {
        let machine = self;
        match action {
            Action::Prepare => {
                if machine.client.stream_id() != machine.store.stream_id() {
                    return Err(Failure::Store);
                }
                let unverified_revocations = D::check_revocations(machine)?;
                D::install(machine)?;
                *s = Summary {
                    unverified_revocations,
                    ..Default::default()
                };
                // An interrupted checkpoint may be followed by ordinary pull rather
                // than another reset. Discard only its provisional reviews first.
                store_err(machine.store.begin_checkpoint())?;
                // A restored module can contain fresh-looking edits. Detect a newer
                // server position before a file upload or push can mask that gap.
                *verified = machine.store.stream_id() != machine.owner
                    && machine.verify_progress(Some(&BTreeSet::new()))?;
            }
            Action::Upload => *held = D::upload_media(machine, s)?,
            Action::InitialSnapshot => {
                if let Some(item) = store_err(machine.store.initial_snapshot())? {
                    if held.contains(&item.context.doc_id) {
                        return Err(Failure::Media);
                    }
                    machine.upload(&item.ciphertext)?;
                    let (seq, duplicate) = machine.client.initial_snapshot(&item)?;
                    store_err(
                        machine
                            .store
                            .snapshot_settled(item.context.item_id, Some(seq)),
                    )?;
                    if duplicate {
                        s.duplicates += 1;
                    } else {
                        s.pushed += 1;
                    }
                    return Ok(true);
                }
            }
            Action::Push => {
                machine.push(s, held)?;
                *verified = *verified || machine.verify_progress(None)?;
            }
            Action::Pull => {
                // What waited for a review or for its turn is tried again first.
                let (amk, v) = D::current(machine);
                store_err(machine.store.retry_waiting(&amk, v, machine.now))?;
                machine.pull(s, true)?;
            }
            Action::Maintain => {
                // Reached only after the last page drained without hitting the waiting limit.
                // The store fences purge and compaction for each waiting record.
                if machine.purge_trash {
                    D::purge_expired(machine, s)?;
                }
                machine.retry_snapshots(s)?;
                machine.compact(s)?;
                // Whatever way the pull ended: a record that still waits is reported.
                if store_err(machine.store.waiting_items())? > 0 {
                    s.pending_dependencies = true;
                }
                if store_err(machine.store.waiting_reviews())? > 0 {
                    s.needs_review = true;
                }
                let (amk, v) = D::current(machine);
                s.forgets = store_err(machine.store.prepare_forgets(&amk, v))?;
            }
            Action::Commit => {
                let refused = machine.push(s, held)?;
                if !*verified {
                    machine.verify_progress(Some(&refused))?;
                }
                D::release_media(machine, s)?;
                s.held = store_err(D::outbox(machine.dir, machine.owner).and_then(|m| m.queued()))?
                    .len() as u64;
                s.forgets_waiting = store_err(machine.store.forget_requests())?;
                s.notices = store_err(machine.store.notice_count())?;
                s.cursor = store_err(machine.store.cursor())?;
                s.parked = store_err(machine.store.parked_items())?;
            }
        }
        Ok(false)
    }
}

/// Pure phase transitions, independent of the number of I/O calls made
/// by an executor to complete an action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Prepare,
    Upload,
    InitialSnapshot,
    Push,
    Pull,
    Maintain,
    Commit,
}
pub struct Round {
    next: Option<Action>,
}
impl Default for Round {
    fn default() -> Self {
        Self {
            next: Some(Action::Prepare),
        }
    }
}
impl Round {
    pub fn action(&self) -> Option<Action> {
        self.next
    }
    pub fn advance(self, more_snapshots: bool) -> Self {
        use Action::*;
        Self {
            next: match self.next {
                Some(Prepare) => Some(Upload),
                Some(Upload) => Some(InitialSnapshot),
                Some(InitialSnapshot) if more_snapshots => Some(InitialSnapshot),
                Some(InitialSnapshot) => Some(Push),
                Some(Push) => Some(Pull),
                Some(Pull) => Some(Maintain),
                Some(Maintain) => Some(Commit),
                Some(Commit) | None => None,
            },
        }
    }
}
#[test]
fn round_orders_effects_and_repeats_only_initial_snapshots() {
    use Action::*;
    let mut plan = Round::default();
    for (i, step) in [
        Prepare,
        Upload,
        InitialSnapshot,
        InitialSnapshot,
        Push,
        Pull,
        Maintain,
        Commit,
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(plan.action(), Some(step));
        plan = plan.advance(i == 2);
    }
    assert_eq!(plan.advance(true).action(), None);
}
