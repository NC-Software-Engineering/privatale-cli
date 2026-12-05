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
use crate::keyring::{self, KeyError, Ring};
use crate::media::{Media, Upload};
use crate::sync_v1::client::{
    CHECKPOINT_ATTEMPTS, Client, Exchange, MAX_CHECKPOINT_PAGES, PushStatus, SyncError,
};
use privatale_core::{
    blob_v1,
    native_store::{
        ApplyResult, Delivery, DocumentReset, EncryptedItem, Error as StoreError, LockedMailbox,
        MAX_LARGE_ITEM_BODY, MailboxTransport, Refusal, SyncStore, large_join, large_parts,
    },
    sync_item_v1::Kind,
};
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::Path;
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
/// The store's own bound on listed documents.
const MAX_DOCUMENTS: usize = 100_000;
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

impl From<SyncError> for Failure {
    fn from(e: SyncError) -> Self {
        Failure::Sync(e)
    }
}

fn store_err<T>(r: Result<T, StoreError>) -> Result<T, Failure> {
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

pub struct Engine<'a, E: Exchange> {
    pub dir: &'a Path,
    pub owner: [u8; 16],
    pub store: &'a mut SyncStore,
    /// AMK version 1 (the profile AMK); newer versions are in `ring`.
    pub amk: &'a [u8; 32],
    pub ring: &'a mut Ring,
    pub client: &'a mut Client<E>,
    pub now: u64,
    /// Also purge records that spent 30 days in the trash (CONF-06); the
    /// caller limits how often, as it reads every record.
    pub purge_trash: bool,
    /// Local attachment files; `None` for a profile without media.
    pub media: Option<&'a Media>,
}

struct ReleaseCheck {
    position: (u64, u64),
    files: BTreeSet<([u8; 16], [u8; 16])>,
}

impl ReleaseCheck {
    fn confirm<E: Exchange>(
        store: &mut SyncStore,
        media: &Media,
        client: &mut Client<E>,
    ) -> crate::Result<Self> {
        use crate::Safe;
        if client.stream_id() != store.stream_id() || store.sync_selected().safe("E_STORE")? {
            return Err("E_RELEASE_SELECTION");
        }
        let files = media.settled_files()?.ok_or("E_RELEASE_MEDIA_PENDING")?;
        let position = store
            .release_position(|| Ok(true))
            .safe("E_STORE")?
            .ok_or("E_RELEASE_PENDING")?;
        let (cursor, pushed_seq) = position;
        let page = client.pull(cursor, 1).safe("E_RELEASE_PULL")?;
        if !page.deliveries.is_empty()
            || page.more
            || page.next_since != cursor
            || page.head_seq.checked_sub(1) != Some(cursor)
        {
            return Err("E_RELEASE_PULL");
        }
        let progress = client
            .stream_progress()
            .safe("E_RELEASE_PROGRESS")?
            .ok_or("E_RELEASE_PROGRESS")?;
        if progress.get(&store.stream_id()) != Some(&pushed_seq) {
            return Err("E_RELEASE_PROGRESS");
        }
        let mut confirmed = BTreeSet::new();
        for doc in store.document_ids(MAX_DOCUMENTS).safe("E_STORE")? {
            let entry = store.load(doc).safe("E_STORE")?.ok_or("E_STORE")?;
            for meta in entry.entry.attachments().safe("E_DOCUMENT")?.values() {
                media.confirm_file(client, doc, meta)?;
                confirmed.insert((doc, meta.blob_id));
            }
        }
        if files != confirmed {
            return Err("E_RELEASE_FILE");
        }
        Ok(Self { position, files })
    }

    fn recheck(
        self,
        store: &mut SyncStore,
        media: &Media,
        mark_with: Option<&[u8; 32]>,
    ) -> crate::Result<()> {
        use crate::Safe;
        let digest = crate::media::inventory_digest(&self.files);
        let matches = || Ok(media.release_inventory()? == Some(digest));
        let ready = match mark_with {
            Some(key) => store
                .mark_releasing(key, self.position, digest, matches)
                .safe("E_STORE")?,
            None => store.release_position(matches).safe("E_STORE")? == Some(self.position),
        };
        if !ready {
            return Err("E_RELEASE_PENDING");
        }
        Ok(())
    }
}

/// Explicit, non-destructive preflight for a paused module. The returned
/// observation is valid only at the final local transaction.
pub fn check_release<E: Exchange>(
    store: &mut SyncStore,
    media: &Media,
    client: &mut Client<E>,
) -> crate::Result<()> {
    ReleaseCheck::confirm(store, media, client)?.recheck(store, media, None)
}

pub fn begin_release<E: Exchange>(
    store: &mut SyncStore,
    media: &Media,
    client: &mut Client<E>,
    module_key: &[u8; 32],
) -> crate::Result<()> {
    ReleaseCheck::confirm(store, media, client)?.recheck(store, media, Some(module_key))
}

impl<E: Exchange> Engine<'_, E> {
    /// The newest AMK version, copied so the store can be borrowed mutably.
    fn current(&self) -> (Zeroizing<[u8; 32]>, u32) {
        let (k, v) = self.ring.current(self.amk);
        (Zeroizing::new(*k), v)
    }

    /// CONF-13: open this device's envelopes for newer versions. False when
    /// none was added (the item stays unapplied).
    fn fetch_keys(&mut self) -> Result<bool, Failure> {
        match keyring::fetch(self.ring, self.amk, self.client, self.owner) {
            Ok(0) | Err(KeyError::Missing) => Ok(false),
            Ok(_) => {
                self.ring
                    .install(self.store, self.amk)
                    .map_err(|_| Failure::Store)?;
                Ok(true)
            }
            Err(KeyError::Sync(e)) => Err(e.into()),
            Err(KeyError::Crypto) => Err(Failure::Crypto),
            Err(KeyError::RecoveryRecipientMissing) => Err(Failure::RecoveryRecipientMissing),
        }
    }

    /// Replace a pulled blob reference by the downloaded stream.
    fn materialize(&mut self, d: &mut Delivery) -> Result<(), Failure> {
        let c = &d.item.ciphertext;
        if c.len() != 20 || &c[..4] != privatale_core::native_store::LARGE_MAGIC {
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
    fn push(
        &mut self,
        s: &mut Summary,
        held: &BTreeSet<[u8; 16]>,
    ) -> Result<BTreeSet<[u8; 16]>, Failure> {
        let mailbox = store_err(LockedMailbox::open(self.dir, self.owner))?;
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
                            let (amk, v) = self.current();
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
            let (amk, v) = self.current();
            match self
                .store
                .checkpoint_document(covers, snapshot, doc, &amk, v, self.now)
            {
                Err(StoreError::MissingKey) if !fetched => {
                    fetched = true;
                    match self.fetch_keys() {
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
            let (amk, v) = self.current();
            let next = match self.store.apply_next_at(&amk, v, self.now) {
                Err(StoreError::MissingKey) => match self.fetch_keys() {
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
                        Err(StoreError::MissingKey) if self.fetch_keys()? => continue,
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
    fn pull(&mut self, s: &mut Summary, acknowledge: bool) -> Result<(), Failure> {
        let mut transport = store_err(MailboxTransport::open(self.dir, self.owner))?;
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
            let (amk, v) = self.current();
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

    /// CONF-12: upload every attachment file still due, before any push.
    /// A file that no record references (an interrupted attach, a purged
    /// record) is dropped instead.
    fn upload_media(&mut self, s: &mut Summary) -> Result<BTreeSet<[u8; 16]>, Failure> {
        let mut held = BTreeSet::new();
        let Some(media) = self.media else {
            return Ok(held);
        };
        for crate::media::Pending { doc, blob, sha } in
            media.pending().map_err(|_| Failure::Media)?
        {
            let referenced = store_err(self.store.attached_blobs(doc))?
                .is_some_and(|blobs| blobs.contains(&blob));
            if !referenced {
                media.discard(doc, blob);
                continue;
            }
            match media.upload(self.client, doc, blob, sha) {
                Ok(()) => s.media_uploaded += 1,
                // Only this record waits (its items must not reach the server
                // before the file, sync-v1 §7.1); the rest of the round goes
                // on, pull included.
                Err(Upload::Sync(SyncError::QuotaExceeded { .. }) | Upload::Local) => {
                    held.insert(doc);
                    s.media_held += 1;
                }
                Err(Upload::Sync(e)) => return Err(e.into()),
            }
        }
        Ok(held)
    }

    /// CONF-12/CONF-06: delete the files of records purged here (locally or
    /// by a pulled marker). Only with nothing left to send, so a local
    /// purge's marker is already stored when its files go.
    fn release_media(&mut self, s: &mut Summary) -> Result<(), Failure> {
        let Some(media) = self.media else {
            return Ok(());
        };
        let marked: BTreeSet<[u8; 16]> =
            store_err(LockedMailbox::open(self.dir, self.owner).and_then(|m| m.outbox()))?
                .iter()
                .filter(|i| i.context.kind == Kind::Purge)
                .map(|i| i.context.doc_id)
                .collect();
        for doc in media.retired(self.store).map_err(|_| Failure::Media)? {
            if !marked.contains(&doc) {
                s.media_released += media.release(self.client, doc)?;
            }
        }
        Ok(())
    }

    /// CONF-06: purge every record that has been in the trash for 30 days.
    /// Its purge marker then syncs like any other item.
    fn purge_expired(&mut self, s: &mut Summary) -> Result<(), Failure> {
        for id in store_err(self.store.document_ids(MAX_DOCUMENTS))? {
            let Some(d) = store_err(self.store.purge_due(id, self.now))? else {
                continue;
            };
            if let Some(media) = self.media {
                let blobs = d.blobs.as_deref().ok_or(Failure::Media)?;
                media.note_purge(id, blobs).map_err(|_| Failure::Media)?;
            }
            let (amk, v) = self.current();
            match self.store.purge(id, d.revision, &amk, v, self.now) {
                Ok(()) => s.purged += 1,
                // Н17: it holds an item this device has not seen (another
                // device's restore, perhaps): it waits, never deleted unseen.
                Err(StoreError::Unseen) => {}
                other => store_err(other)?,
            }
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
        let queue = store_err(LockedMailbox::open(self.dir, self.owner).and_then(|m| m.queued()))?;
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

    /// Reconstruct offline-accessible records and authenticate each ciphertext
    /// file. No pushes, compaction, purge, or server acknowledgments during import.
    pub fn rebuild_released(
        &mut self,
        released_cursor: u64,
        pushed_seq: u64,
    ) -> Result<(), Failure> {
        if self.client.stream_id() != self.store.stream_id() || self.store.stream_id() == self.owner
        {
            return Err(Failure::Store);
        }
        self.ring
            .install(self.store, self.amk)
            .map_err(|_| Failure::Store)?;
        if pushed_seq > 0 {
            store_err(self.store.record_own_seq(pushed_seq))?;
        }
        let mut summary = Summary::default();
        self.pull(&mut summary, false)?;
        if store_err(self.store.cursor())? < released_cursor || summary.quarantined > 0 {
            return Err(Failure::RestoreRequired);
        }
        let media = self.media.ok_or(Failure::Media)?;
        for id in store_err(self.store.document_ids(MAX_DOCUMENTS))? {
            let saved = store_err(self.store.load(id))?.ok_or(Failure::Store)?;
            for meta in saved
                .entry
                .attachments()
                .map_err(|_| Failure::Store)?
                .values()
            {
                media
                    .export(
                        self.owner,
                        id,
                        meta,
                        Some(self.client),
                        &mut std::io::sink(),
                    )
                    .map_err(|_| Failure::Media)?;
            }
        }
        Ok(())
    }

    fn check_revocations(&mut self) -> Result<Vec<String>, Failure> {
        keyring::reconcile_self_revocations(self.ring, self.amk, self.client, self.owner).map_err(
            |e| match e {
                KeyError::Missing => Failure::MissingKey,
                KeyError::RecoveryRecipientMissing => Failure::RecoveryRecipientMissing,
                KeyError::Crypto => Failure::Crypto,
                KeyError::Sync(e) => e.into(),
            },
        )
    }

    /// Refresh account keys without reading or writing the paused journal on the server.
    pub fn keys_only(&mut self) -> Result<Summary, Failure> {
        let unverified_revocations = self.check_revocations()?;
        self.fetch_keys()?;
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
        if self.client.stream_id() != self.store.stream_id() {
            return Err(Failure::Store);
        }
        let unverified_revocations = self.check_revocations()?;
        self.ring
            .install(self.store, self.amk)
            .map_err(|_| Failure::Store)?;
        let mut s = Summary {
            unverified_revocations,
            ..Default::default()
        };
        // An interrupted checkpoint may be followed by ordinary pull rather
        // than another reset. Discard only its provisional reviews first.
        store_err(self.store.begin_checkpoint())?;
        // A restored module can contain fresh-looking edits. Detect a newer
        // server position before a file upload or push can mask that gap.
        let checked_before_push =
            self.store.stream_id() != self.owner && self.verify_progress(Some(&BTreeSet::new()))?;
        let held = self.upload_media(&mut s)?;
        while let Some(item) = store_err(self.store.initial_snapshot())? {
            if held.contains(&item.context.doc_id) {
                return Err(Failure::Media);
            }
            self.upload(&item.ciphertext)?;
            let (seq, duplicate) = self.client.initial_snapshot(&item)?;
            store_err(self.store.snapshot_settled(item.context.item_id, Some(seq)))?;
            if duplicate {
                s.duplicates += 1;
            } else {
                s.pushed += 1;
            }
        }
        self.push(&mut s, &held)?;
        let verified = checked_before_push || self.verify_progress(None)?;
        // What waited for a review or for its turn is tried again first.
        let (amk, v) = self.current();
        store_err(self.store.retry_waiting(&amk, v, self.now))?;
        self.pull(&mut s, true)?;
        // Reached only after the last page drained without hitting the waiting limit.
        // The store fences purge and compaction for each waiting record.
        if self.purge_trash {
            self.purge_expired(&mut s)?;
        }
        self.retry_snapshots(&mut s)?;
        self.compact(&mut s)?;
        // Whatever way the pull ended: a record that still waits is reported.
        if store_err(self.store.waiting_items())? > 0 {
            s.pending_dependencies = true;
        }
        if store_err(self.store.waiting_reviews())? > 0 {
            s.needs_review = true;
        }
        let (amk, v) = self.current();
        s.forgets = store_err(self.store.prepare_forgets(&amk, v))?;
        let refused = self.push(&mut s, &held)?;
        if !verified {
            self.verify_progress(Some(&refused))?;
        }
        self.release_media(&mut s)?;
        s.held = store_err(LockedMailbox::open(self.dir, self.owner).and_then(|m| m.outbox()))?
            .len() as u64;
        s.forgets_waiting = store_err(self.store.forget_requests())?;
        s.notices = store_err(self.store.notices())?.len() as u64;
        s.cursor = store_err(self.store.cursor())?;
        s.parked = store_err(self.store.parked_items())?;
        Ok(s)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::media::Fetch;
    use crate::sync_v1::{client::Shared, conformance::owner_bytes, server::DAY};
    use privatale_core::{
        documents::{
            AttachmentId, AttachmentMetadata, AttachmentSpec, DocumentId, Entry, ReviewChoice,
        },
        native_store::Store,
        sync_item_v1::Kind,
    };
    use std::{os::unix::fs::DirBuilderExt, path::PathBuf};
    use zeroize::Zeroizing;

    const AMK: [u8; 32] = [5; 32];
    fn owner() -> [u8; 16] {
        owner_bytes(0)
    }
    struct Dev<E: Exchange = Shared> {
        base: PathBuf,
        store: SyncStore,
        client: Client<E>,
        ring: Ring,
        now: u64,
        /// The store's directory (a test may switch to an older copy).
        db: PathBuf,
        media: Media,
        /// While true, a [`Switch`] exchange refuses every push.
        client_down: std::sync::Arc<std::sync::Mutex<bool>>,
    }
    impl<E: Exchange> Drop for Dev<E> {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }
    fn dev(server: &Shared) -> Dev {
        dev_via(server, |s| s)
    }
    /// A device whose requests go through `wrap` (a misbehaving server).
    fn dev_via<E: Exchange>(server: &Shared, wrap: impl FnOnce(Shared) -> E) -> Dev<E> {
        let base = std::env::temp_dir().join(format!(
            "privatale-engine-{}",
            crate::hex(&crate::uuid().unwrap())
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&base)
            .unwrap();
        let device = crate::uuid().unwrap();
        let store = SyncStore::new(
            Store::create(
                &base.join("db"),
                &[4; 32],
                owner(),
                device,
                [3; 32],
                crate::profile::BUDGET,
            )
            .unwrap(),
        )
        .unwrap();
        let token = format!("engine-{}", crate::hex(&crate::uuid().unwrap()));
        server.0.lock().unwrap().issue_session(owner(), &token);
        let mut client = Client::new(wrap(server.clone()), Zeroizing::new(token), device, owner());
        // Every device registers its envelope key with a version-1 proof.
        let secret: [u8; 32] = crate::random().unwrap();
        keyring::register(&mut client, owner(), &secret, &AMK, 1).unwrap();
        Dev {
            db: base.join("db"),
            media: Media::open(&base).unwrap(),
            client_down: Default::default(),
            base,
            store,
            client,
            ring: Ring::new(&[], Some(secret)),
            now: 1_000,
        }
    }
    impl<E: Exchange> Dev<E> {
        fn round(&mut self) -> Summary {
            self.try_round().unwrap()
        }
        fn try_round(&mut self) -> Result<Summary, Failure> {
            Engine {
                dir: &self.db,
                owner: owner(),
                store: &mut self.store,
                amk: &AMK,
                ring: &mut self.ring,
                client: &mut self.client,
                now: self.now,
                purge_trash: true,
                media: Some(&self.media),
            }
            .round()
        }
        fn version(&self) -> u32 {
            self.ring.current(&AMK).1
        }
        /// Only the push step of a round (no pull, no compaction).
        fn push_only(&mut self) -> Summary {
            let mut s = Summary::default();
            Engine {
                dir: &self.db,
                owner: owner(),
                store: &mut self.store,
                amk: &AMK,
                ring: &mut self.ring,
                client: &mut self.client,
                now: self.now,
                purge_trash: false,
                media: Some(&self.media),
            }
            .push(&mut s, &BTreeSet::new())
            .unwrap();
            s
        }
        /// Only the pull step of a round.
        fn pull_only(&mut self) -> Summary {
            let mut s = Summary::default();
            Engine {
                dir: &self.db,
                owner: owner(),
                store: &mut self.store,
                amk: &AMK,
                ring: &mut self.ring,
                client: &mut self.client,
                now: self.now,
                purge_trash: false,
                media: Some(&self.media),
            }
            .pull(&mut s, true)
            .unwrap();
            s
        }
        fn add(&mut self, text: &str) -> DocumentId {
            let id = crate::uuid().unwrap();
            let e = Entry::create(
                id,
                1,
                self.store.replica(),
                crate::profile::BUDGET,
                1,
                "2026-11-14",
                text,
            )
            .unwrap();
            let (amk, v) = self.ring.current(&AMK);
            self.store.local_commit(&e, None, amk, v).unwrap();
            id
        }
        fn text(&self, id: DocumentId) -> Option<String> {
            self.store.load(id).unwrap().map(|d| d.entry.markdown())
        }
        fn append(&mut self, id: DocumentId, text: &str) {
            let mut d = self.store.load(id).unwrap().unwrap();
            let at = d.entry.markdown().chars().count();
            d.entry.splice(at, 0, text).unwrap();
            let (amk, v) = self.ring.current(&AMK);
            self.store
                .local_commit(&d.entry, Some(d.revision), amk, v)
                .unwrap();
        }
        fn docs(&self) -> Vec<DocumentId> {
            self.store.document_ids(100).unwrap()
        }
        /// One local edit of record `id`, as the agent commits it.
        fn edit(
            &mut self,
            id: DocumentId,
            f: impl FnOnce(&mut Entry) -> Result<(), privatale_core::documents::Error>,
        ) {
            let mut d = self.store.load(id).unwrap().unwrap();
            d.entry.edit_at(self.now * 1000, f).unwrap();
            let (amk, v) = self.ring.current(&AMK);
            self.store
                .local_commit(&d.entry, Some(d.revision), amk, v)
                .unwrap();
        }
        /// Attach `bytes` to record `id` the way `privatale attachment add` does.
        fn attach(&mut self, id: DocumentId, bytes: &[u8]) -> AttachmentId {
            let sealed = self
                .media
                .seal(owner(), id, &mut &bytes[..], bytes.len() as u64)
                .unwrap();
            let spec = AttachmentSpec {
                id: crate::random().unwrap(),
                blob_id: sealed.blob_id,
                mime: "application/octet-stream".into(),
                size: bytes.len() as u64,
                created_at: self.now,
                caption: String::new(),
                file_key: sealed.file_key,
            };
            self.edit(id, |e| e.add_attachment(&spec));
            spec.id
        }
        fn meta(&self, id: DocumentId, a: AttachmentId) -> AttachmentMetadata {
            let d = self.store.load(id).unwrap().unwrap();
            d.entry.attachment(a).unwrap().unwrap()
        }
        fn review(&self, id: DocumentId, a: AttachmentId) -> bool {
            let d = self.store.load(id).unwrap().unwrap();
            d.entry.attachment_review(a).unwrap().is_some()
        }
        fn fetch(&mut self, id: DocumentId, a: AttachmentId) -> Result<Vec<u8>, Fetch> {
            let m = self.meta(id, a);
            let mut out = Vec::new();
            self.media
                .export(owner(), id, &m, Some(&mut self.client), &mut out)
                .map(|_| out)
        }
        /// `privatale forget` on a synced profile: the epoch is made by the
        /// next round, after its pull (sync-v1 §5.7).
        fn forget(&mut self, id: DocumentId) {
            let revision = self.store.load(id).unwrap().unwrap().revision;
            self.store.request_forget(id, revision).unwrap();
        }
        /// `privatale rm` then `privatale purge --yes`.
        fn purge_record(&mut self, id: DocumentId) {
            let now = self.now;
            self.edit(id, |e| e.mark_deleted(now));
            let d = self.store.load(id).unwrap().unwrap();
            self.media
                .note_purge(id, &d.entry.attachment_blobs().unwrap())
                .unwrap();
            let (amk, v) = self.ring.current(&AMK);
            self.store.purge(id, d.revision, amk, v, now).unwrap();
        }
    }
    #[test]
    fn corrupt_local_attachment_aborts_keep_without_resolving_the_review() {
        use crate::media::ReviewAction;
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let id = a.add("local record");
        let aid = a.attach(id, &file(150_000, 9));
        a.round();
        b.round();
        a.edit(id, |e| e.set_tag("unsent", true));
        b.purge_record(id);
        b.round();
        a.pull_only();
        let review = a.store.sync_review(id).unwrap().unwrap();
        assert!(review.purge);
        let blob = a.meta(id, aid).blob_id;
        let path = a
            .base
            .join("media")
            .join(crate::hex(&id))
            .join(crate::hex(&blob));
        let mut bytes = std::fs::read(&path).unwrap();
        // Keep the expected length and header: authentication must fail on a
        // later record, even after some prefixes were successfully resealed.
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        assert!(a.media.has(id, blob));
        let cursor = a.store.cursor().unwrap();
        let pending = a.store.waiting_items().unwrap();
        let queued = || {
            LockedMailbox::open(&a.db, owner())
                .unwrap()
                .outbox()
                .unwrap()
                .into_iter()
                .map(|i| i.context.item_id)
                .collect::<Vec<_>>()
        };
        let before = queued();
        let notice_tokens = |s: &SyncStore| {
            s.notices()
                .unwrap()
                .into_iter()
                .map(|n| n.token)
                .collect::<Vec<_>>()
        };
        let notices = notice_tokens(&a.store);

        assert!(matches!(
            a.media.resolve_review(
                &mut a.store,
                owner(),
                review,
                ReviewAction::KeepCopy,
                (&AMK, 1),
                a.now
            ),
            Err("E_CRYPTO")
        ));
        assert_eq!(a.store.sync_review(id).unwrap(), Some(review));
        assert_eq!(a.docs(), [id]);
        assert!(a.store.load(id).unwrap().unwrap().entry.tags().unwrap()["unsent"]);
        assert!(!a.store.is_retired(id).unwrap());
        assert_eq!(a.store.cursor().unwrap(), cursor);
        assert_eq!(a.store.waiting_items().unwrap(), pending);
        assert_eq!(queued(), before);
        assert_eq!(notice_tokens(&a.store), notices);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);

        // A storage problem, not missing or corrupt attachment content. Even
        // explicit omission must not publish a copy or resolve the review.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(matches!(
            a.media.resolve_review(
                &mut a.store,
                owner(),
                review,
                ReviewAction::KeepCopyWithoutUnreadable,
                (&AMK, 1),
                a.now
            ),
            Err("E_MEDIA")
        ));
        assert_eq!(a.store.sync_review(id).unwrap(), Some(review));
        assert_eq!(a.docs(), [id]);
        assert!(!a.store.is_retired(id).unwrap());
        assert_eq!(a.store.cursor().unwrap(), cursor);
        assert_eq!(a.store.waiting_items().unwrap(), pending);
        assert_eq!(queued(), before);
        assert_eq!(notice_tokens(&a.store), notices);
        std::fs::remove_dir(&path).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        let accepted = a
            .media
            .resolve_review(
                &mut a.store,
                owner(),
                review,
                ReviewAction::AcceptRemote,
                (&AMK, 1),
                a.now,
            )
            .unwrap();
        assert!(accepted.copy.is_none());
        assert_eq!(accepted.missing_attachments, 0);
        assert!(accepted.omitted_attachments.is_empty());
        assert!(a.store.is_retired(id).unwrap());
    }

    #[test]
    fn review_seal_child() {
        let Some(base) = std::env::var_os("PT_REVIEW_SEAL") else {
            return;
        };
        let base = PathBuf::from(base);
        let device = std::fs::read(base.join("device"))
            .unwrap()
            .try_into()
            .unwrap();
        let store = SyncStore::new(
            Store::open(
                &base.join("db"),
                &[4; 32],
                owner(),
                device,
                [3; 32],
                crate::profile::BUDGET,
            )
            .unwrap(),
        )
        .unwrap();
        let review = store.sync_reviews().unwrap()[0];
        let media = Media::open(&base).unwrap();
        let _uncommitted = media
            .prepare_review_copy(
                &store,
                owner(),
                review,
                40 * DAY,
                std::env::var_os("PT_REVIEW_SKIP_CORRUPT").is_some_and(|v| v == "1"),
            )
            .unwrap();
        std::fs::write(base.join("sealed"), []).unwrap();
        loop {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    #[test]
    fn review_copy_preserves_metadata_files_and_trash_after_a_kill_between_seal_and_commit() {
        use crate::media::ReviewAction;
        use privatale_core::{
            documents::{PrivacyFlag, RecoveryReason},
            native_store::{AttachmentOmission, OmittedAttachment},
        };
        use std::{
            os::unix::process::ExitStatusExt,
            process::Command,
            time::{Duration, Instant},
        };
        for (purge, allow_corrupt) in [(false, false), (true, false), (false, true), (true, true)] {
            let server = Shared::new();
            let (mut a, mut b) = (dev(&server), dev(&server));
            let id = a.add("visible on the offline device");
            let bytes = file(150_000, 9);
            let local = a.attach(id, &bytes);
            let missing = a.attach(id, b"not on this device");
            let removed_bytes = b"removed but restorable";
            let removed = a.attach(id, removed_bytes);
            let corrupt = allow_corrupt.then(|| a.attach(id, &file(150_000, 11)));
            a.round();
            b.round();
            let missing_blob = a.meta(id, missing).blob_id;
            a.media.discard(id, missing_blob);
            if let Some(corrupt) = corrupt {
                let path = a
                    .base
                    .join("media")
                    .join(crate::hex(&id))
                    .join(crate::hex(&a.meta(id, corrupt).blob_id));
                let mut ciphertext = std::fs::read(&path).unwrap();
                *ciphertext.last_mut().unwrap() ^= 1;
                std::fs::write(path, ciphertext).unwrap();
            }
            // No unsent text edits: only metadata differs from the base.
            a.edit(id, |e| {
                e.set_entry_date("2026-11-30")?;
                e.set_tag("present", true)?;
                e.set_tag("removed", false)?;
                e.set_privacy(PrivacyFlag::HiddenFromAi, true)?;
                e.set_privacy(PrivacyFlag::EncryptedOnly, true)?;
                e.set_attachment_caption(local, "retained caption")?;
                e.set_attachment_caption(removed, "removed caption")?;
                e.remove_attachment(removed, 999)?;
                e.mark_deleted(1000)
            });
            let metadata = a.meta(id, local);
            let removed_before = a.meta(id, removed);
            if purge {
                b.purge_record(id);
            } else {
                b.edit(id, |e| {
                    e.update_markdown("remote keeps none of the old text")
                });
                b.round();
                b.forget(id);
            }
            b.round();
            a.pull_only();
            let review = a.store.sync_review(id).unwrap().unwrap();
            assert_eq!(review.purge, purge);
            let notices = a.store.notices().unwrap();
            assert_eq!(notices.len(), 1);
            assert_eq!(notices[0].reason, Some(RecoveryReason::MetadataNeedsReview));
            assert!(notices[0].edits.is_empty());

            std::fs::write(a.base.join("device"), a.store.replica().device_id).unwrap();
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "sync_engine::tests::review_seal_child"])
                .env("PT_REVIEW_SEAL", &a.base)
                .env(
                    "PT_REVIEW_SKIP_CORRUPT",
                    if allow_corrupt { "1" } else { "0" },
                )
                .spawn()
                .unwrap();
            let start = Instant::now();
            while !a.base.join("sealed").exists() {
                assert!(child.try_wait().unwrap().is_none(), "sealing child failed");
                if start.elapsed() > Duration::from_secs(20) {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!("sealing child timed out");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            child.kill().unwrap();
            assert_eq!(child.wait().unwrap().signal(), Some(9));
            a.store = SyncStore::new(
                Store::open(
                    &a.db,
                    &[4; 32],
                    owner(),
                    a.store.replica().device_id,
                    [3; 32],
                    crate::profile::BUDGET,
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(a.store.sync_review(id).unwrap(), Some(review));
            assert_eq!(a.docs(), [id]);
            assert!(a.media.has(id, metadata.blob_id));
            let orphan = a.media.pending().unwrap().pop().unwrap();
            assert_ne!(orphan.doc, id);
            assert!(a.media.has(orphan.doc, orphan.blob));

            // An interrupted seal did not publish a copy; a fresh decision can.
            a.now = 40 * DAY;
            let result = a
                .media
                .resolve_review(
                    &mut a.store,
                    owner(),
                    review,
                    if allow_corrupt {
                        ReviewAction::KeepCopyWithoutUnreadable
                    } else {
                        ReviewAction::KeepCopy
                    },
                    (&AMK, 1),
                    a.now,
                )
                .unwrap();
            assert_eq!(result.missing_attachments, 1);
            let mut omitted = vec![OmittedAttachment {
                id: missing,
                reason: AttachmentOmission::Missing,
            }];
            if let Some(corrupt) = corrupt {
                omitted.push(OmittedAttachment {
                    id: corrupt,
                    reason: AttachmentOmission::Corrupt,
                });
            }
            omitted.sort_by_key(|a| a.id);
            assert_eq!(result.omitted_attachments, omitted);
            assert!(!result.followers_deferred);
            let copy = result.copy.unwrap();
            assert_ne!(copy, id);
            assert_ne!(copy, orphan.doc);
            assert_eq!(
                a.text(copy).as_deref(),
                Some("visible on the offline device")
            );
            let e = a.store.load(copy).unwrap().unwrap().entry;
            assert_eq!(e.epoch(), 1);
            assert_eq!(e.entry_date().unwrap(), "2026-11-30");
            assert!(e.tags().unwrap()["present"]);
            assert!(!e.tags().unwrap()["removed"]);
            assert!(e.privacy().unwrap().hidden_from_ai);
            assert!(e.privacy().unwrap().encrypted_only);
            assert!(e.is_deleted().unwrap());
            assert!(
                a.store
                    .purge_due(copy, a.now + 30 * DAY - 1)
                    .unwrap()
                    .is_none()
            );
            assert!(a.store.purge_due(copy, a.now + 30 * DAY).unwrap().is_some());
            let attachments = e.attachments().unwrap();
            assert_eq!(attachments.len(), 2);
            let (&aid, m) = attachments.iter().find(|(_, m)| !m.deleted).unwrap();
            let (&removed_id, removed_meta) = attachments.iter().find(|(_, m)| m.deleted).unwrap();
            assert_ne!(removed_id, removed);
            assert_eq!(removed_meta.caption, "removed caption");
            assert_ne!(removed_meta.blob_id, removed_before.blob_id);
            assert_ne!(
                removed_meta.file_key.as_bytes(),
                removed_before.file_key.as_bytes()
            );
            assert_ne!(aid, local);
            assert_ne!(m.blob_id, metadata.blob_id);
            assert_ne!(m.file_key.as_bytes(), metadata.file_key.as_bytes());
            assert_eq!(
                (m.caption.as_str(), m.mime.as_str(), m.size, m.created_at),
                (
                    metadata.caption.as_str(),
                    metadata.mime.as_str(),
                    metadata.size,
                    metadata.created_at
                )
            );
            assert_eq!(a.fetch(copy, aid).unwrap(), bytes);
            assert!(a.store.notices().unwrap().iter().any(|n| {
                n.source == id
                    && n.copy == Some(copy)
                    && n.reason == Some(RecoveryReason::AttachmentsNotCopied)
            }));
            if purge {
                assert!(a.store.is_retired(id).unwrap());
                assert!(a.text(id).is_none());
            } else {
                assert_eq!(
                    a.text(id).as_deref(),
                    Some("remote keeps none of the old text")
                );
            }
            let round = a.round();
            assert_eq!((round.media_uploaded, round.purged), (2, 0));
            assert!(a.media.pending().unwrap().is_empty());
            assert!(!a.media.has(orphan.doc, orphan.blob));
            assert_eq!(a.media.has(id, metadata.blob_id), !purge);
            b.round();
            assert_eq!(b.text(copy), a.text(copy));
            assert_eq!(b.fetch(copy, aid).unwrap(), bytes);
            assert!(b.meta(copy, removed_id).deleted);
            b.edit(copy, |e| e.restore_attachment(removed_id));
            assert_eq!(b.fetch(copy, removed_id).unwrap(), removed_bytes);
        }
    }

    /// Records every request's method and path (no bodies) on its way through.
    struct Recorder(Shared, std::sync::Arc<std::sync::Mutex<Vec<String>>>);
    impl Exchange for Recorder {
        fn send(
            &mut self,
            method: &str,
            target: &str,
            bearer: &str,
            body: Option<&[u8]>,
        ) -> Result<(u16, Vec<u8>), SyncError> {
            let path = target.split('?').next().unwrap_or(target);
            self.1.lock().unwrap().push(format!("{method} {path}"));
            self.0.send(method, target, bearer, body)
        }
    }
    /// A server whose push endpoint is unavailable while the flag is set.
    struct Switch(Shared, std::sync::Arc<std::sync::Mutex<bool>>);
    impl Exchange for Switch {
        fn send(
            &mut self,
            method: &str,
            target: &str,
            bearer: &str,
            body: Option<&[u8]>,
        ) -> Result<(u16, Vec<u8>), SyncError> {
            if *self.1.lock().unwrap() && target.starts_with("/sync/v1/push") {
                return Ok((503, br#"{"error":"contention"}"#.to_vec()));
            }
            self.0.send(method, target, bearer, body)
        }
    }
    fn media_blobs(server: &Shared) -> Vec<[u8; 16]> {
        server.0.lock().unwrap().media_blobs(owner())
    }
    /// What the server retains for one document (kind, epoch), via a fresh device.
    fn retained(server: &Shared, id: DocumentId) -> Vec<(Kind, u64)> {
        let mut probe = dev(server);
        let ck = probe.client.checkpoint().unwrap();
        let mut out: Vec<_> = ck
            .snapshots
            .iter()
            .filter(|d| d.item.context.doc_id == id)
            .map(|d| (d.item.context.kind, d.item.context.epoch))
            .collect();
        let mut since = ck.covers;
        loop {
            let page = probe.client.pull(since, 256).unwrap();
            out.extend(
                page.deliveries
                    .iter()
                    .filter(|d| d.item.context.doc_id == id)
                    .map(|d| (d.item.context.kind, d.item.context.epoch)),
            );
            if !page.more {
                return out;
            }
            since = page.next_since;
        }
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "minutes unoptimized; scripts/check-p4.sh runs it with --release"
    )]
    fn thousand_edits_leave_a_snapshot_and_few_changes_sto05() {
        let server = Shared::new();
        let mut a = dev(&server);
        let id = a.add("x");
        let mut compacted = 0;
        for n in 1..=1000 {
            a.append(id, if n % 2 == 0 { "a" } else { "b" });
            if n % 50 == 0 {
                compacted += a.round().compacted;
            }
        }
        compacted += a.round().compacted;
        assert!(compacted >= 4, "compacted {compacted} times");
        let log = retained(&server, id);
        let changes = log.iter().filter(|x| x.0 == Kind::Change).count() as u64;
        assert!(log.iter().any(|x| x.0 == Kind::Snapshot));
        assert!(
            changes <= COMPACT_CHANGES + 50,
            "{changes} changes retained of 1001"
        );
        let mut c = dev(&server);
        c.round();
        assert_eq!(c.text(id), a.text(id));
        assert_eq!(c.text(id).unwrap().chars().count(), 1001);
    }

    #[test]
    fn offline_edit_of_a_purged_record_becomes_a_new_record_with_a_notice_conf06() {
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let id = a.add("shared");
        a.round();
        b.round();
        b.append(id, " offline-B");
        let d = a.store.load(id).unwrap().unwrap();
        let mut e = d.entry;
        e.edit_at(5_000, |x| x.mark_deleted(5)).unwrap();
        a.store.local_commit(&e, Some(d.revision), &AMK, 1).unwrap();
        let revision = a.store.load(id).unwrap().unwrap().revision;
        a.store.purge(id, revision, &AMK, 1, 5).unwrap();
        assert_eq!(a.round().pushed, 1);
        let s = b.round();
        assert_eq!(s.rejected, 1, "edit of a purged record is refused");
        assert_eq!(s.notices, 1);
        assert_eq!(b.text(id), None);
        let copy = b.store.notices().unwrap()[0].copy.expect("copy");
        assert!(b.text(copy).unwrap().contains("offline-B"));
        a.round();
        assert_eq!(a.text(copy), b.text(copy));
        assert_eq!(a.docs(), b.docs());
        assert_eq!(retained(&server, id), [(Kind::Purge, 1)]);
        assert_eq!(b.round().applied, 1, "its own copy comes back once");
        assert_eq!(b.round().applied, 0, "stable");
    }

    #[test]
    fn forgotten_history_reaches_an_offline_replica_without_the_old_text_conf08() {
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let id = a.add("SECRET-OLD line");
        a.round();
        b.round();
        b.append(id, " B-offline");
        let mut d = a.store.load(id).unwrap().unwrap();
        d.entry.splice(0, 10, "[removed]").unwrap();
        a.store
            .local_commit(&d.entry, Some(d.revision), &AMK, 1)
            .unwrap();
        let revision = a.store.load(id).unwrap().unwrap().revision;
        a.store.forget_history(id, revision, &AMK, 1).unwrap();
        a.round();
        let s = b.round();
        assert_eq!(s.rejected, 1, "old-epoch edit refused as stale");
        assert_eq!(b.text(id), a.text(id));
        assert!(!b.text(id).unwrap().contains("SECRET-OLD"));
        let n = b.store.notices().unwrap();
        assert_eq!(n.len(), 1);
        let copy = n[0].copy.expect("offline edit kept as a copy");
        let copied = b.text(copy).unwrap();
        assert!(copied.contains("B-offline") && !copied.contains("SECRET-OLD"));
        a.round();
        assert_eq!(a.text(copy), b.text(copy));
        assert!(
            retained(&server, id).iter().all(|x| x.1 == 2),
            "old epoch deleted on the server"
        );
    }

    #[test]
    fn long_offline_replica_resets_and_keeps_its_unsent_edit_conf09_sync08() {
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let id = a.add("start");
        a.round();
        b.round();
        b.append(id, " B-unsent");
        for n in 0..260 {
            a.append(id, &format!(" {n}"));
            if n % 20 == 19 {
                a.round();
            }
        }
        assert!(a.round().compacted + a.round().compacted <= 1);
        let s = b.round();
        assert_eq!(s.resets, 1, "cursor older than the compaction");
        assert!(s.pushed >= 1, "unsent edit sent after the reset");
        a.round();
        assert_eq!(a.text(id), b.text(id));
        assert!(a.text(id).unwrap().contains("B-unsent"));
        assert!(a.text(id).unwrap().contains(" 259"));
        // SYNC-08: 90 days without activity also means a full sync.
        server.0.lock().unwrap().advance(91 * DAY);
        a.append(id, " later");
        a.round();
        let s = b.round();
        assert_eq!(s.resets, 1);
        assert_eq!(a.text(id), b.text(id));
    }

    #[test]
    fn full_sync_publishes_reviews_and_consumes_snapshot_replay_and_purge_marker_once() {
        use crate::media::ReviewAction;
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let epoch = a.add("old epoch");
        let purge = a.add("to be purged");
        let live = a.add("old live state");
        a.round();
        b.round();
        let before = b.store.cursor().unwrap();
        for id in [epoch, purge] {
            b.edit(id, |e| e.set_entry_date("2026-11-30"));
        }
        a.append(live, " plus remote edit");
        a.edit(epoch, |e| e.update_markdown("new epoch only"));
        a.round();
        a.forget(epoch);
        a.round();
        a.pull_only();
        // The server actually compacts the epoch and the independent record.
        // One later record has no checkpoint snapshot and only arrives by pull.
        for id in [epoch, live] {
            let item = a.store.compaction_snapshot(id, &AMK, 1).unwrap().unwrap();
            let (seq, _) = a.client.snapshot(&item).unwrap();
            a.store
                .snapshot_settled(item.context.item_id, Some(seq))
                .unwrap();
            a.pull_only();
        }
        a.purge_record(purge);
        let later = a.add("only in the pull");
        a.push_only();
        let mut probe = dev(&server);
        let ck = probe.client.checkpoint().unwrap();
        assert!(ck.covers > before);
        assert_eq!(ck.purged, [purge]);
        assert_eq!(ck.snapshots.len(), 2);
        let snapshot_seq = ck
            .snapshots
            .iter()
            .find(|d| d.item.context.doc_id == epoch)
            .unwrap()
            .seq;
        let tail = probe.client.pull(ck.covers, 256).unwrap();
        let purge_seq = tail
            .deliveries
            .iter()
            .find(|d| d.item.context.kind == Kind::Purge)
            .unwrap()
            .seq;
        let round = b.round();
        assert_eq!(
            (round.resets, round.cursor, round.received, round.applied),
            (1, tail.next_since, 2, 1)
        );
        assert!(round.needs_review && round.pending_dependencies);
        assert_eq!(b.text(live), a.text(live));
        assert_eq!(b.text(later), a.text(later));
        assert_eq!(b.text(epoch).as_deref(), Some("old epoch"));
        assert_eq!(b.store.waiting_items().unwrap(), 2);
        assert_eq!(b.store.notices().unwrap().len(), 2);

        b.store = SyncStore::new(
            Store::open(
                &b.db,
                &[4; 32],
                owner(),
                b.store.replica().device_id,
                [3; 32],
                crate::profile::BUDGET,
            )
            .unwrap(),
        )
        .unwrap();
        let round = b.round();
        assert_eq!(
            (round.resets, round.cursor, round.received),
            (0, tail.next_since, 0)
        );
        for (id, seq) in [(epoch, snapshot_seq), (purge, purge_seq)] {
            let review = b.store.sync_review(id).unwrap().unwrap();
            assert_eq!((review.sequence, review.purge), (seq, id == purge));
            let result = b
                .media
                .resolve_review(
                    &mut b.store,
                    owner(),
                    review,
                    ReviewAction::AcceptRemote,
                    (&AMK, 1),
                    b.now,
                )
                .unwrap();
            assert!(result.copy.is_none());
        }
        assert_eq!(b.text(epoch), a.text(epoch));
        assert!(b.store.is_retired(purge).unwrap());
        assert_eq!(b.store.waiting_items().unwrap(), 0);
        assert_eq!(b.store.cursor().unwrap(), tail.next_since);
        assert_eq!(b.store.notices().unwrap().len(), 2);
        assert!(!b.round().needs_review);
    }

    #[test]
    fn full_waiting_queue_retains_last_page_until_review_releases_it() {
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let id = a.add("old epoch");
        a.round();
        b.round();
        b.edit(id, |e| e.set_entry_date("2026-11-30"));
        a.edit(id, |e| e.update_markdown("replacement"));
        a.round();
        a.forget(id);
        a.round();
        assert!(b.round().needs_review);
        for _ in 0..16 {
            for _ in 0..64 {
                a.append(id, "x");
            }
            a.push_only();
        }
        assert_eq!(b.try_round(), Err(Failure::WaitingLimit));
        let blocked = b.store.cursor().unwrap();
        assert_eq!(b.store.waiting_items().unwrap(), 1024);
        assert_eq!(b.try_round(), Err(Failure::WaitingLimit));
        assert_eq!(b.store.cursor().unwrap(), blocked);
        let review = b.store.sync_review(id).unwrap().unwrap();
        b.media
            .resolve_review(
                &mut b.store,
                owner(),
                review,
                crate::media::ReviewAction::AcceptRemote,
                (&AMK, 1),
                b.now,
            )
            .unwrap();
        assert!(b.round().cursor > blocked);
        assert_eq!(b.text(id), a.text(id));
    }

    #[test]
    fn two_device_interrupted_paginated_catchup() {
        use std::sync::{Arc, Mutex};
        // Real relay responses, limited to two items; cut the second pull before delivery.
        struct Cut(Shared, Arc<Mutex<Option<usize>>>);
        impl Exchange for Cut {
            fn send(
                &mut self,
                m: &str,
                t: &str,
                b: &str,
                body: Option<&[u8]>,
            ) -> Result<(u16, Vec<u8>), SyncError> {
                if t.starts_with("/sync/v1/pull?") {
                    let mut calls = self.1.lock().unwrap();
                    if let Some(n) = calls.as_mut() {
                        *n += 1;
                        if *n == 2 {
                            return Err(SyncError::InvalidRequest);
                        }
                    }
                    let (base, _) = t.rsplit_once("&limit=").unwrap();
                    return self.0.send(m, &format!("{base}&limit=2"), b, body);
                }
                self.0.send(m, t, b, body)
            }
        }
        let relay = Shared::new();
        let calls = Arc::new(Mutex::new(None));
        let mut a = dev(&relay);
        let mut b = dev_via(&relay, |r| Cut(r, calls.clone()));
        let id = a.add("base");
        let other = a.add("other");
        a.round();
        b.round();
        a.append(id, "-parent");
        a.append(id, "-child");
        a.append(other, "-independent");
        let queue = LockedMailbox::open(&a.db, owner())
            .unwrap()
            .queued()
            .unwrap();
        assert_eq!(queue.len(), 3);
        // Relay order: child, independent edit | parent. Never forge encrypted items.
        for i in [1, 2, 0] {
            assert_eq!(
                a.client
                    .push(std::slice::from_ref(&queue[i].item))
                    .unwrap()
                    .0[0]
                    .status,
                PushStatus::Stored
            );
        }
        *calls.lock().unwrap() = Some(0);
        assert!(matches!(
            b.try_round(),
            Err(Failure::Sync(SyncError::InvalidRequest))
        ));
        assert_eq!(*calls.lock().unwrap(), Some(2));
        assert_eq!(b.store.waiting_items().unwrap(), 1);
        assert_eq!(b.text(id).as_deref(), Some("base"));
        assert_eq!(b.text(other).as_deref(), Some("other-independent"));
        let floor = b.store.cursor().unwrap();
        let device = b.store.replica().device_id;
        b.store = SyncStore::new(
            Store::open(
                &b.db,
                &[4; 32],
                owner(),
                device,
                [3; 32],
                crate::profile::BUDGET,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(b.store.cursor().unwrap(), floor);
        assert_eq!(b.store.waiting_items().unwrap(), 1);
        assert_eq!(b.store.waiting_counts().unwrap().1.get(&1), Some(&1));
        *calls.lock().unwrap() = None;
        let catchup = b.round();
        assert_eq!(catchup.received, 1);
        assert_eq!(b.text(id).as_deref(), Some("base-parent-child"));
        assert_eq!(b.store.waiting_items().unwrap(), 0);
        a.round();
        b.round();
        assert!(b.store.cursor().unwrap() > floor);
        assert_eq!(b.store.cursor().unwrap(), a.store.cursor().unwrap());
        for d in [&id, &other] {
            assert_eq!(b.text(*d), a.text(*d));
        }
        assert_eq!(b.text(id).as_deref(), Some("base-parent-child"));
        assert_eq!(
            (
                a.store.waiting_items().unwrap(),
                b.store.waiting_items().unwrap()
            ),
            (0, 0)
        );
    }

    fn select_module<E: Exchange>(d: &mut Dev<E>, id: [u8; 16]) {
        let modules = crate::secure::directory(&d.base.join("modules")).unwrap();
        let dir = modules.join("test-record");
        let device = d.store.replica().device_id;
        let raw = Store::create(
            &dir,
            &[8; 32],
            owner(),
            device,
            [3; 32],
            crate::profile::BUDGET,
        )
        .unwrap();
        d.store = SyncStore::for_stream(raw, id).unwrap();
        d.client.select_stream(Some(id));
        d.db = dir;
        d.media = Media::open(&d.db).unwrap();
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "run the 4097-edit disk test in release mode"
    )]
    fn paused_stream_folds_more_than_the_queue_limit_and_delivers_once() {
        let relay = Shared::new();
        let stream = privatale_core::stream_v1::module_id(&AMK, &owner(), "test-record");
        let (mut a, mut b) = (dev(&relay), dev(&relay));
        select_module(&mut a, stream);
        select_module(&mut b, stream);
        let id = a.add("baseline");
        a.round();
        b.round();
        a.store.set_sync_selected(false).unwrap();
        let mailbox = LockedMailbox::open(&a.db, owner()).unwrap();
        for n in 1..=4097 {
            a.append(id, "x");
            if [1, 1000, 4097].contains(&n) {
                let queued = mailbox.queued().unwrap();
                assert_eq!(queued.len(), 1);
                assert!(!queued[0].sent);
                eprintln!(
                    "{n} edits: state={} mailbox={} queued_ciphertext={}",
                    a.db.join("state.db").metadata().unwrap().len(),
                    a.db.join("mailbox.db").metadata().unwrap().len(),
                    queued[0].item.ciphertext.len()
                );
            }
        }
        assert_eq!(b.round().received, 0);
        assert_eq!(b.text(id).as_deref(), Some("baseline"));
        a.store.set_sync_selected(true).unwrap();
        // Observe delivery before normal maintenance may compact this large change.
        assert_eq!(a.push_only().pushed, 1);
        assert!(mailbox.queued().unwrap().is_empty());
        assert_eq!(b.pull_only().applied, 1);
        let expected = format!("baseline{}", "x".repeat(4097));
        assert_eq!(b.text(id).unwrap(), expected);
        assert_eq!(b.pull_only().received, 0);
        a.round();
        b.round();
        assert_eq!(b.text(id).unwrap(), expected);
    }

    #[test]
    fn paused_stream_keeps_unanswered_push_separate_from_following_edits() {
        let relay = Shared::new();
        let stream = privatale_core::stream_v1::module_id(&AMK, &owner(), "test-record");
        let mut a = dev_via(&relay, |s| LoseResponse(s, "/sync/v2/", "change", 1));
        let mut b = dev(&relay);
        select_module(&mut a, stream);
        select_module(&mut b, stream);
        let id = a.add("stored");
        assert_eq!(a.try_round(), Err(Failure::Sync(SyncError::Transient)));
        assert_eq!(b.round().applied, 1);
        assert_eq!(b.text(id).as_deref(), Some("stored"));
        a.store.set_sync_selected(false).unwrap();
        let mailbox = LockedMailbox::open(&a.db, owner()).unwrap();
        let original = mailbox.queued().unwrap().remove(0);
        a.append(id, " after");
        a.append(id, " loss");
        let q = mailbox.queued().unwrap();
        assert_eq!(q.len(), 2);
        assert!(q[0].sent && !q[1].sent);
        assert_eq!(q[0].item.context.item_id, original.item.context.item_id);
        assert_eq!(q[0].item.ciphertext, original.item.ciphertext);
        assert_ne!(q[0].item.context.item_id, q[1].item.context.item_id);
        a.store.set_sync_selected(true).unwrap();
        let result = a.round();
        assert_eq!((result.duplicates, result.pushed), (1, 1));
        assert!(mailbox.queued().unwrap().is_empty());
        assert_eq!(b.round().applied, 1);
        assert_eq!(b.text(id).as_deref(), Some("stored after loss"));
        assert_eq!(b.round().received, 0);
    }

    #[test]
    fn release_check_rejects_unsent_and_intervening_edit_after_server_confirmation() {
        let relay = Shared::new();
        let mut a = dev(&relay);
        let stream = privatale_core::stream_v1::module_id(&AMK, &owner(), "test-record");
        select_module(&mut a, stream);
        let id = a.add("original");
        a.store.set_sync_selected(false).unwrap();
        assert_eq!(
            check_release(&mut a.store, &a.media, &mut a.client),
            Err("E_RELEASE_PENDING")
        );
        let attachment = a.attach(id, b"keep this attachment");
        a.round();
        check_release(&mut a.store, &a.media, &mut a.client).unwrap();
        let proof = ReleaseCheck::confirm(&mut a.store, &a.media, &mut a.client).unwrap();
        a.edit(id, |e| e.update_markdown("edit after confirmation"));
        assert_eq!(
            proof.recheck(&mut a.store, &a.media, Some(&[8; 32])),
            Err("E_RELEASE_PENDING")
        );
        let device = a.store.replica().device_id;
        a.store = SyncStore::for_stream(
            Store::open(
                &a.db,
                &[8; 32],
                owner(),
                device,
                [3; 32],
                crate::profile::BUDGET,
            )
            .unwrap(),
            stream,
        )
        .unwrap();
        assert_eq!(a.text(id).as_deref(), Some("edit after confirmation"));
        assert_eq!(
            LockedMailbox::open(&a.db, owner())
                .unwrap()
                .outbox()
                .unwrap()
                .len(),
            1
        );
        assert!(!a.store.sync_selected().unwrap());
        assert_eq!(a.fetch(id, attachment).unwrap(), b"keep this attachment");
    }

    #[test]
    fn release_marker_fences_open_writers_and_rechecks_media_on_recovery() {
        use privatale_core::native_store::{ReleaseRecovery, recover_module_release};
        let mut a = dev(&Shared::new());
        let stream = privatale_core::stream_v1::module_id(&AMK, &owner(), "test-record");
        select_module(&mut a, stream);
        let doc = a.add("before marker");
        let delivery = Delivery {
            seq: 1,
            item: LockedMailbox::open(&a.db, owner())
                .unwrap()
                .outbox()
                .unwrap()
                .remove(0),
        };
        a.round();
        let mut saved = a.store.load(doc).unwrap().unwrap();
        let device = a.store.replica().device_id;
        let mut transport = MailboxTransport::open(&a.db, owner()).unwrap();
        a.store.set_sync_selected(false).unwrap();
        begin_release(&mut a.store, &a.media, &mut a.client, &[8; 32]).unwrap();
        saved
            .entry
            .edit_at(a.now * 1000, |e| e.update_markdown("after marker"))
            .unwrap();
        assert!(matches!(
            a.store
                .local_commit(&saved.entry, Some(saved.revision), &AMK, 1),
            Err(StoreError::ReleaseInProgress)
        ));
        assert_eq!(
            transport.receive(&delivery),
            Err(StoreError::ReleaseInProgress)
        );
        let recover = || {
            recover_module_release(&a.db, &[8; 32], owner(), device, [3; 32], stream, || {
                a.media.release_inventory()
            })
            .unwrap()
        };
        assert!(matches!(recover(), ReleaseRecovery::Confirmed(_)));
        assert_eq!(
            a.store.set_sync_selected(true),
            Err(StoreError::ReleaseInProgress)
        );
        let staged = a.media.seal(owner(), doc, &mut &b"x"[..], 1).unwrap();
        assert_eq!(recover(), ReleaseRecovery::Cancelled);
        assert_eq!(recover(), ReleaseRecovery::Unmarked);
        assert!(a.media.has(doc, staged.blob_id));
        assert_eq!(a.text(doc).as_deref(), Some("before marker"));
        a.store.set_sync_selected(true).unwrap();
    }

    #[test]
    fn release_check_requires_commit_for_each_file_even_after_successful_start() {
        let relay = Shared::new();
        let mut a = dev(&relay);
        let stream = privatale_core::stream_v1::module_id(&AMK, &owner(), "test-record");
        select_module(&mut a, stream);
        let doc = a.add("confirmed document");
        let attachment = a.attach(doc, b"only local ciphertext");
        let blob = a.meta(doc, attachment).blob_id;
        // Simulate an already-cleared marker for a file missing on the server.
        let marker =
            a.db.join("media")
                .join(crate::hex(&doc))
                .join(format!("{}.up", crate::hex(&blob)));
        std::fs::remove_file(marker).unwrap();
        a.round();
        a.store.set_sync_selected(false).unwrap();
        assert_eq!(
            check_release(&mut a.store, &a.media, &mut a.client),
            Err("E_RELEASE_FILE")
        );
        assert!(a.media.has(doc, blob));
        assert_eq!(a.fetch(doc, attachment).unwrap(), b"only local ciphertext");
        assert_eq!(a.text(doc).as_deref(), Some("confirmed document"));
    }

    #[test]
    fn module_round_resumes_after_parking_and_purges_only_the_parked_record() {
        let relay = Shared::new();
        let mut writer = dev(&relay);
        let mut reader = dev(&relay);
        let stream = privatale_core::stream_v1::module_id(&AMK, &owner(), "test-record");
        select_module(&mut writer, stream);
        select_module(&mut reader, stream);
        let future = crate::uuid().unwrap();
        let sender = writer.store.replica().device_id;
        let key = privatale_core::stream_v1::item_base(&AMK, &owner(), &stream);
        let item = |kind, bytes: &[u8]| {
            let context = privatale_core::sync_item_v1::Context {
                owner_id: owner(),
                device_id: sender,
                doc_id: future,
                item_id: crate::uuid().unwrap(),
                key_version: 1,
                kind,
                epoch: 1,
                covers_up_to_seq: None,
            };
            EncryptedItem {
                ciphertext: privatale_core::sync_item_v1::seal(&key, &context, bytes).unwrap(),
                context,
            }
        };
        assert_eq!(
            writer
                .client
                .push(&[item(Kind::Change, b"PTT1\0\x01\0\x01\0\x02future")])
                .unwrap()
                .0[0]
                .status,
            PushStatus::Stored
        );
        assert_eq!(reader.round().parked, 1);
        let device = reader.store.replica().device_id;
        reader.store = SyncStore::for_stream(
            Store::open(
                &reader.db,
                &[8; 32],
                owner(),
                device,
                [3; 32],
                crate::profile::BUDGET,
            )
            .unwrap(),
            stream,
        )
        .unwrap();
        let other = writer.add("separate record");
        writer.push_only();
        let second = reader.round();
        assert_eq!((second.parked, second.applied), (1, 1));
        assert_eq!(reader.text(other).as_deref(), Some("separate record"));
        assert_eq!(
            writer.client.push(&[item(Kind::Purge, &[])]).unwrap().0[0].status,
            PushStatus::Stored
        );
        let last = reader.round();
        assert_eq!((last.parked, last.applied), (0, 1));
        assert_eq!(reader.text(future), None);
        assert_eq!(reader.text(other).as_deref(), Some("separate record"));
    }

    #[test]
    fn module_round_keeps_main_separate_and_rejects_substituted_ciphertext() {
        let relay = Shared::new();
        let mut a = dev(&relay);
        let mut b = dev(&relay);
        let main = a.add("main only");
        a.round();
        b.round();
        let id = privatale_core::stream_v1::module_id(&AMK, &owner(), "test-record");
        select_module(&mut a, id);
        select_module(&mut b, id);
        let record = a.add("module only");
        let item = LockedMailbox::open(&a.db, owner())
            .unwrap()
            .queued()
            .unwrap()
            .remove(0)
            .item;
        assert!(privatale_core::sync_item_v1::open(&AMK, &item.context, &item.ciphertext).is_err());
        a.round();
        b.round();
        assert_eq!(b.text(main), None);
        assert_eq!(b.text(record).as_deref(), Some("module only"));
        a.client.select_stream(None);
        assert_eq!(a.try_round(), Err(Failure::Store));
        let page = a.client.pull(0, 10).unwrap();
        assert!(
            page.deliveries
                .iter()
                .all(|d| d.item.context.doc_id != record)
        );
        // Present the actual encrypted module delivery on main; a fresh device must not import it.
        assert_eq!(
            a.client.push(&[item]).unwrap().0[0].status,
            PushStatus::Stored
        );
        let mut fresh = dev(&relay);
        let outcome = fresh.try_round().unwrap();
        assert_eq!(
            (outcome.received, outcome.applied, outcome.quarantined),
            (2, 1, 1)
        );
        assert_eq!(fresh.text(record), None);
        assert_eq!(fresh.text(main), Some("main only".into()));
    }

    fn letters(len: usize, seed: u32) -> String {
        let mut x = seed;
        (0..len)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                (b'a' + (x >> 16) as u8 % 26) as char
            })
            .collect()
    }

    #[test]
    fn rebuild_after_compaction_restores_file_offline_with_new_replica() {
        let relay = Shared::new();
        let mut a = dev(&relay);
        let stream = privatale_core::stream_v1::module_id(&AMK, &owner(), "test-record");
        select_module(&mut a, stream);
        let text = letters(330 * 1024, 29);
        let doc = a.add(&text);
        let bytes = b"synthetic file for offline recovery";
        let attachment = a.attach(doc, bytes);
        assert_eq!(a.round().compacted, 1);
        a.round();
        let cursor = a.store.cursor().unwrap();
        let pushed = a.client.stream_progress().unwrap().unwrap()[&stream];
        let original = a.store.replica();
        a.db = a.base.join("rebuilt");
        a.store = SyncStore::for_stream(
            Store::create(
                &a.db,
                &[8; 32],
                owner(),
                original.device_id,
                [3; 32],
                crate::profile::BUDGET,
            )
            .unwrap(),
            stream,
        )
        .unwrap();
        a.media = Media::open(&a.db).unwrap();
        assert_ne!(original.peer_id, a.store.replica().peer_id);
        Engine {
            dir: &a.db,
            owner: owner(),
            store: &mut a.store,
            amk: &AMK,
            ring: &mut a.ring,
            client: &mut a.client,
            now: a.now,
            purge_trash: false,
            media: Some(&a.media),
        }
        .rebuild_released(cursor, pushed)
        .unwrap();
        assert_eq!(a.text(doc).as_deref(), Some(text.as_str()));
        let meta = a.meta(doc, attachment);
        let mut offline = Vec::new();
        a.media
            .export::<Shared>(owner(), doc, &meta, None, &mut offline)
            .unwrap();
        assert_eq!(offline, bytes);
        assert_eq!(
            a.client.stream_progress().unwrap().unwrap()[&stream],
            pushed
        );
    }

    #[test]
    fn typed_test_record_changes_and_compacted_snapshot_restore_the_same_record() {
        let relay = Shared::new();
        let stream = privatale_core::stream_v1::module_id(&AMK, &owner(), "test-record");
        let key = privatale_core::stream_v1::item_base(&AMK, &owner(), &stream);
        let check_header = |item: &EncryptedItem, kind| {
            assert_eq!(item.context.kind, kind);
            let plain =
                privatale_core::sync_item_v1::open(&key, &item.context, &item.ciphertext).unwrap();
            assert!(plain.starts_with(b"PTT1\0\x01\0\x01\0\x01loro"));
        };
        let mut writer = dev(&relay);
        let mut reader = dev(&relay);
        select_module(&mut writer, stream);
        select_module(&mut reader, stream);
        let id = writer.add(&letters(330 * 1024, 73));
        writer.append(id, " second");
        let items = LockedMailbox::open(&writer.db, owner())
            .unwrap()
            .queued()
            .unwrap();
        assert_eq!(items.len(), 2);
        for item in items {
            check_header(&item.item, Kind::Change);
        }
        writer.push_only();
        let received = reader.pull_only();
        assert_eq!((received.applied, received.resets), (2, 0));
        let by_changes = reader.store.load(id).unwrap().unwrap().entry;
        let original = writer.store.load(id).unwrap().unwrap().entry;
        assert_eq!(by_changes.markdown(), original.markdown());
        assert_eq!(by_changes.version(), original.version());

        assert_eq!(writer.round().compacted, 1);
        let mut fresh = dev(&relay);
        select_module(&mut fresh, stream);
        assert!(fresh.store.load(id).unwrap().is_none());
        let checkpoint = fresh.client.checkpoint().unwrap();
        assert_eq!(checkpoint.snapshots.len(), 1);
        assert_eq!(checkpoint.covers, 2);
        let remaining = fresh.client.pull(checkpoint.covers, 10).unwrap();
        assert!(!remaining.more);
        assert_eq!(remaining.deliveries.len(), 1);
        assert_eq!(
            remaining.deliveries[0].item.context.item_id,
            checkpoint.snapshots[0].item.context.item_id
        );
        let snapshot = &checkpoint.snapshots[0].item;
        assert_eq!(snapshot.context.doc_id, id);
        check_header(snapshot, Kind::Snapshot);
        let restored = fresh.round();
        assert_eq!((restored.resets, restored.parked), (1, 0));
        let from_snapshot = fresh.store.load(id).unwrap().unwrap().entry;
        assert_eq!(from_snapshot.id(), by_changes.id());
        assert_eq!(from_snapshot.epoch(), by_changes.epoch());
        assert_eq!(from_snapshot.version(), by_changes.version());
        assert_eq!(from_snapshot.markdown(), by_changes.markdown());
        assert_eq!(
            from_snapshot.entry_date().unwrap(),
            by_changes.entry_date().unwrap()
        );
    }

    #[test]
    fn large_record_and_its_snapshot_travel_as_blobs_sto06() {
        let server = Shared::new();
        let mut a = dev(&server);
        let text = letters(1500 * 1024, 1);
        let id = a.add(&text);
        // The change goes up as a blob; pulling it back makes the document due
        // for compaction, and the snapshot is a blob too.
        let s = a.round();
        assert_eq!((s.pushed, s.compacted), (1, 1), "{s:?}");
        assert!(
            retained(&server, id).iter().all(|x| x.0 == Kind::Snapshot),
            "the change is compacted away"
        );
        let blobs = server.0.lock().unwrap().committed_blobs(owner());
        assert!(
            blobs.len() == 1 && blobs[0] > 3 << 19,
            "only the snapshot blob is left: {blobs:?}"
        );
        // A new device starts from the checkpoint and downloads the blob.
        let mut b = dev(&server);
        assert_eq!(b.round().resets, 1);
        assert_eq!(b.text(id).as_deref(), Some(text.as_str()));
        b.append(id, " small");
        b.round();
        a.round();
        assert_eq!(a.text(id), b.text(id));
        assert!(a.text(id).unwrap().ends_with(" small"));
    }

    #[test]
    fn an_offline_device_fetches_more_than_one_page_of_versions() {
        // §6: a page holds at most 1000 envelopes (here 500 versions: the
        // device's and the recovery one); fetch asks again above the highest
        // version it adopted. 520 rotations: 1560 envelopes stay below the
        // 2000-envelope limit even without any retirement (§6.2).
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let recovery_sk = keyring::recovery_secret_key(&[9u8; 32], owner(), crate::uuid().unwrap());
        let recovery_id = crate::uuid().unwrap();
        let recovery = (
            recovery_id,
            privatale_core::amk_v1::device_public_key(&recovery_sk).unwrap(),
        );
        for v in 2..=521 {
            let rot = keyring::rotate(&mut a.ring, &AMK, &mut a.client, owner(), recovery).unwrap();
            assert_eq!((rot.key_version, rot.devices), (v, 2));
        }
        let added = keyring::fetch(&mut b.ring, &AMK, &mut b.client, owner()).unwrap();
        assert_eq!((added, b.version()), (520, 521));
    }

    #[test]
    fn self_revocation_rotates_once_before_the_first_push() {
        use crate::sync_v1::{MemoryHarness, conformance::Harness};
        struct Observed {
            server: Shared,
            departed: [u8; 16],
            successor_sent: bool,
        }

        impl Exchange for Observed {
            fn send(
                &mut self,
                method: &str,
                path: &str,
                token: &str,
                body: Option<&[u8]>,
            ) -> Result<(u16, Vec<u8>), SyncError> {
                if method == "POST" && path == "/sync/v1/push" {
                    assert!(self.successor_sent, "push preceded rotation");
                }
                let reply = self.server.send(method, path, token, body)?;
                if method == "PUT" && path == "/keys/v1/envelopes" && reply.0 == 204 {
                    let request: serde_json::Value = serde_json::from_slice(body.unwrap()).unwrap();
                    let envelopes = request["envelopes"].as_array().unwrap();
                    assert_eq!(envelopes.len(), 2, "one active peer plus recovery");
                    for e in envelopes {
                        assert_eq!(e["keyVersion"], 2);
                        assert_ne!(
                            e["recipientId"],
                            crate::sync_v1::wire::uuid_string(&self.departed)
                        );
                    }
                    assert!(!self.successor_sent, "receipt triggered a second rotation");
                    self.successor_sent = true;
                }
                Ok(reply)
            }
        }
        // These are journal-only accounts. No attachment repository is needed.
        for last in [false, true] {
            let mut host = MemoryHarness::new();
            let (exchange, token) = host.session(0);
            let mut departing = Client::new(exchange, token, crate::uuid().unwrap(), owner());
            let (server, token) = host.session(0);
            let exchange = Observed {
                server,
                departed: departing.device(),
                successor_sent: false,
            };
            let mut peer = Client::new(exchange, token, crate::uuid().unwrap(), owner());
            if !last {
                peer.account().unwrap();
            }
            departing.self_revoke(&AMK, 1).unwrap();
            assert_eq!(departing.account(), Err(SyncError::DeviceRevoked));
            let dir = std::env::temp_dir().join(format!(
                "privatale-self-revoke-{}",
                crate::hex(&peer.device())
            ));
            let mut store = SyncStore::new(
                Store::create(
                    &dir,
                    &[4; 32],
                    owner(),
                    peer.device(),
                    [3; 32],
                    crate::profile::BUDGET,
                )
                .unwrap(),
            )
            .unwrap();
            let secret = [9; 32];
            keyring::register(&mut peer, owner(), &secret, &AMK, 1).unwrap();
            let mut ring = Ring::new(&[], Some(secret));
            ring.recovery_recipient = Some((
                [4; 16],
                privatale_core::amk_v1::device_public_key(&[7; 32]).unwrap(),
            ));
            let entry = Entry::create(
                crate::uuid().unwrap(),
                1,
                store.replica(),
                crate::profile::BUDGET,
                1,
                "2026-12-03",
                "first upload",
            )
            .unwrap();
            store.local_commit(&entry, None, &AMK, 1).unwrap();
            let mut engine = Engine {
                dir: &dir,
                owner: owner(),
                store: &mut store,
                amk: &AMK,
                ring: &mut ring,
                client: &mut peer,
                now: 1_000,
                purge_trash: false,
                media: None,
            };
            let first = engine.round().unwrap();
            assert!(first.pushed > 0 && first.unverified_revocations.is_empty());
            assert_eq!(engine.ring.max(), 2);
            assert!(engine.round().unwrap().unverified_revocations.is_empty());
            assert_eq!(engine.ring.max(), 2);
            drop(store);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn rotation_reaches_an_offline_device_and_excludes_the_revoked_one_conf13_key07() {
        let server = Shared::new();
        let (mut a, mut b, mut r) = (dev(&server), dev(&server), dev(&server));
        let recovery_secret = [9u8; 32];
        let recovery_id = crate::uuid().unwrap();
        let recovery_sk = keyring::recovery_secret_key(&recovery_secret, owner(), recovery_id);
        let recovery = (
            recovery_id,
            privatale_core::amk_v1::device_public_key(&recovery_sk).unwrap(),
        );
        let id = a.add("base");
        a.round();
        b.round();
        r.round();
        // B goes offline with an edit sealed with version 1.
        b.append(id, " offline-v1");
        // A key whose proof is not made with the AMK (what a server could
        // inject) gets no envelope.
        let token = format!("forged-{}", crate::hex(&crate::uuid().unwrap()));
        server.0.lock().unwrap().issue_session(owner(), &token);
        let mut forged = Client::new(
            server.clone(),
            Zeroizing::new(token),
            crate::uuid().unwrap(),
            owner(),
        );
        let fake: [u8; 32] = crate::random().unwrap();
        keyring::register(&mut forged, owner(), &fake, &[0x77; 32], 1).unwrap();
        a.client.revoke(r.client.device()).unwrap();
        let rot = keyring::rotate(&mut a.ring, &AMK, &mut a.client, owner(), recovery).unwrap();
        assert_eq!(
            (rot.key_version, rot.devices, rot.skipped, rot.won),
            (2, 2, 1, true),
            "{rot:?}"
        );
        assert_eq!(a.version(), 2);
        a.append(id, " after-rotation");
        a.round();
        // CONF-13: B sends with version 1 (accepted), then meets version 2,
        // fetches its envelope and switches.
        let s = b.round();
        assert_eq!((s.pushed, s.applied), (1, 2), "A's item and its own: {s:?}");
        assert_eq!(b.version(), 2);
        a.round();
        let merged = a.text(id).unwrap();
        assert!(
            merged.starts_with("base")
                && merged.contains(" after-rotation")
                && merged.contains(" offline-v1"),
            "{merged}"
        );
        assert_eq!(b.text(id), a.text(id));
        // KEY-07/CONF-14: the revoked device is refused and has no envelope.
        assert_eq!(r.try_round(), Err(Failure::Sync(SyncError::DeviceRevoked)));
        assert_eq!(r.version(), 1);
        // The recovery code opens the new version too (a later join).
        let mut joiner = dev(&server);
        let envelopes = joiner.client.envelopes(2).unwrap();
        let mut joined = Ring::default();
        let added = keyring::open_chain(
            &mut joined,
            &AMK,
            owner(),
            &envelopes,
            keyring::RECOVERY,
            recovery_id,
            &recovery_sk,
        )
        .unwrap();
        assert_eq!(added, 1);
        assert_eq!(joined.get(&AMK, 2), a.ring.get(&AMK, 2));
        // Without an envelope (it registered after the rotation) a device
        // cannot read version-2 items: it puts them aside with a notice
        // (KEY-03) and goes on; joining again with the recovery code (above)
        // gives it the version.
        let s = joiner.round();
        assert_eq!(s.quarantined, 1, "{s:?}");
        assert_eq!(joiner.store.unverified().unwrap().len(), 1);
        assert!(
            joiner
                .store
                .notices()
                .unwrap()
                .iter()
                .any(|n| n.reason == Some(privatale_core::documents::RecoveryReason::Unverified))
        );
        // A concurrent rotation to the same version adopts the stored AMK.
        let race = keyring::rotate(&mut a.ring, &AMK, &mut a.client, owner(), recovery).unwrap();
        assert_eq!(race.key_version, 3);
        let lost =
            keyring::rotate_to(&mut b.ring, &AMK, &mut b.client, owner(), recovery, 3).unwrap();
        assert!(!lost.won);
        assert_eq!(b.ring.get(&AMK, 3), a.ring.get(&AMK, 3));
        assert_eq!(b.version(), 3);
    }

    /// A server that cuts a byte off the first chunk of a blob and answers
    /// every later chunk with an empty body (the old reader asked forever).
    struct EmptyChunks(Shared);
    impl Exchange for EmptyChunks {
        fn send(
            &mut self,
            method: &str,
            target: &str,
            bearer: &str,
            body: Option<&[u8]>,
        ) -> Result<(u16, Vec<u8>), SyncError> {
            if method == "GET" && target.contains("/chunks/") {
                if !target.contains("/chunks/0?") {
                    return Ok((200, Vec::new()));
                }
                let (status, mut out) = self.0.send(method, target, bearer, body)?;
                out.pop();
                return Ok((status, out));
            }
            self.0.send(method, target, bearer, body)
        }
    }

    #[test]
    fn a_short_or_empty_blob_chunk_is_a_protocol_error_not_a_loop_t8() {
        let server = Shared::new();
        let mut a = dev(&server);
        a.add(&letters(1200 * 1024, 3));
        a.round();
        let mut b = dev_via(&server, EmptyChunks);
        assert_eq!(b.try_round(), Err(Failure::Sync(SyncError::Protocol)));
    }

    #[test]
    fn pushes_are_split_to_fit_the_request_body_limit() {
        let server = Shared::new();
        let mut a = dev(&server);
        // Eight inline items whose base64 together is far above 4 MiB.
        let ids: Vec<_> = (0..8)
            .map(|i| a.add(&letters(900 * 1024, 10 + i)))
            .collect();
        let s = a.round();
        assert_eq!(s.pushed, 8, "{s:?}");
        let mut b = dev(&server);
        b.round();
        for id in ids {
            assert_eq!(b.text(id), a.text(id));
        }
    }

    #[test]
    fn a_planted_amk_version_is_refused_and_its_items_kept_aside_key01_key03() {
        use crate::sync_v1::wire::{Envelope, b64_decode, b64_encode, parse_uuid, uuid_string};
        use privatale_core::{amk_v1, native_store::EncryptedItem, sync_item_v1};
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let id = a.add("base");
        a.round();
        b.round();
        // The attacker has a session of the account (or is the server): it
        // knows every public key, no AMK.
        let token = format!("attacker-{}", crate::hex(&crate::uuid().unwrap()));
        server.0.lock().unwrap().issue_session(owner(), &token);
        let evil_device = crate::uuid().unwrap();
        let mut evil = Client::new(server.clone(), Zeroizing::new(token), evil_device, owner());
        let x = [0x66u8; 32];
        let mut planted = Vec::new();
        for (n, d) in evil.devices().unwrap().into_iter().enumerate() {
            let Some(pk) = d.public_key else { continue };
            let pk: [u8; 32] = b64_decode(&pk).unwrap().try_into().unwrap();
            let device = parse_uuid(&d.device_id).unwrap();
            let eid = keyring::envelope_id(owner(), 2, keyring::DEVICE, device);
            let c = keyring::context(owner(), eid, 2);
            // What Base HPKE allows, and a guess at the previous AMK.
            let sealed = if n % 2 == 0 {
                amk_v1::device_seal(&c, &device, &pk, &x).unwrap()
            } else {
                amk_v1::chained_device_seal(&c, &device, &pk, &x, &[0; 32]).unwrap()
            };
            planted.push(Envelope {
                envelope_id: uuid_string(&eid),
                key_version: 2,
                recipient_type: "device".into(),
                recipient_id: uuid_string(&device),
                ciphertext: b64_encode(&sealed),
            });
        }
        assert_eq!(planted.len(), 2);
        evil.put_envelopes(planted).unwrap();
        let context = sync_item_v1::Context {
            owner_id: owner(),
            doc_id: id,
            item_id: crate::uuid().unwrap(),
            device_id: evil_device,
            key_version: 2,
            kind: sync_item_v1::Kind::Change,
            epoch: a.store.load(id).unwrap().unwrap().entry.epoch(),
            covers_up_to_seq: None,
        };
        let note = EncryptedItem {
            ciphertext: sync_item_v1::seal(&x, &context, b"ATTACKER-NOTE").unwrap(),
            context,
        };
        evil.push(&[note]).unwrap();
        // Neither device adopts the planted AMK; the item is kept aside
        // (KEY-03) and sync goes on with version 1.
        for d in [&mut a, &mut b] {
            let s = d.round();
            assert_eq!(s.quarantined, 1, "{s:?}");
            assert_eq!(d.version(), 1);
            assert_eq!(d.ring.get(&AMK, 2), None);
            assert_eq!(d.text(id).as_deref(), Some("base"));
            assert_eq!(d.store.unverified().unwrap().len(), 1);
        }
        a.append(id, " after");
        a.round();
        b.round();
        assert_eq!(b.text(id).as_deref(), Some("base after"));
        // The planted ids block version 2 (denial of service), never impose
        // a key: an honest rotation to it refuses to adopt the stored AMK.
        let recovery_id = crate::uuid().unwrap();
        let recovery = (
            recovery_id,
            amk_v1::device_public_key(&keyring::recovery_secret_key(
                &[9; 32],
                owner(),
                recovery_id,
            ))
            .unwrap(),
        );
        assert_eq!(
            keyring::rotate(&mut a.ring, &AMK, &mut a.client, owner(), recovery).unwrap_err(),
            KeyError::Crypto
        );
        assert_eq!(a.version(), 1);
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "large: run in release (check-p4)")]
    fn a_pull_page_larger_than_the_inbox_is_applied_in_parts_t1() {
        let server = Shared::new();
        let mut a = dev(&server);
        // 48 blob-backed records (about 72 MiB) arrive in one page: more than
        // the 64 MiB inbox holds at once.
        let mut ids = Vec::new();
        for i in 0..48 {
            ids.push(a.add(&letters(1500 * 1024, 100 + i)));
            if i % 16 == 15 {
                assert_eq!(a.push_only().pushed, 16);
            }
        }
        let mut b = dev(&server);
        let s = b.round();
        assert_eq!(s.applied, 48, "{s:?}");
        for id in [ids[0], ids[47]] {
            assert_eq!(b.text(id), a.text(id));
        }
    }

    fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
        std::fs::DirBuilder::new().mode(0o700).create(to).unwrap();
        for e in std::fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                copy_dir(&e.path(), &to.join(e.file_name()));
            } else {
                std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
            }
        }
    }

    #[test]
    fn a_database_restored_from_a_backup_must_take_a_new_identity_conf10() {
        let server = Shared::new();
        let mut a = dev(&server);
        a.add("first");
        a.round();
        // A compaction snapshot is this device's own seq too: no suspicion.
        let big = a.add(&letters(300 * 1024, 7));
        let s = a.round();
        assert_eq!(s.compacted, 1, "{s:?}");
        a.round();
        let backup = a.base.join("backup");
        copy_dir(&a.base.join("db"), &backup);
        a.append(big, " later");
        a.round();
        // The device goes back to the older copy of its database.
        let device = a.client.device();
        a.store = SyncStore::new(
            Store::open(
                &backup,
                &[4; 32],
                owner(),
                device,
                [3; 32],
                crate::profile::BUDGET,
            )
            .unwrap(),
        )
        .unwrap();
        a.db = backup.clone();
        assert_eq!(a.try_round(), Err(Failure::RestoreRequired));
        // Restoring gives the store a new peer; the same device then adopts
        // the server's progress once and syncs on, with the later edit.
        drop(std::mem::replace(
            &mut a.store,
            SyncStore::new(
                Store::restore(
                    &backup,
                    &[4; 32],
                    owner(),
                    device,
                    [8; 32],
                    crate::profile::BUDGET,
                )
                .unwrap(),
            )
            .unwrap(),
        ));
        a.round();
        a.round();
        assert!(a.text(big).unwrap().ends_with(" later"));
        a.append(big, " restored");
        a.round();
        let mut b = dev(&server);
        b.round();
        assert_eq!(b.text(big), a.text(big));
    }

    #[test]
    fn a_record_purges_itself_after_30_days_in_the_trash_conf06() {
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let id = a.add("to be trashed");
        a.round();
        b.round();
        let mut d = a.store.load(id).unwrap().unwrap();
        let now = a.now;
        d.entry
            .edit_at(now * 1000, |e| e.mark_deleted(now))
            .unwrap();
        let (amk, v) = a.ring.current(&AMK);
        a.store
            .local_commit(&d.entry, Some(d.revision), amk, v)
            .unwrap();
        a.round();
        a.now += 29 * DAY;
        assert_eq!(a.round().purged, 0, "still in the trash");
        a.now += DAY;
        assert_eq!(a.round().purged, 1);
        assert_eq!(a.text(id), None);
        b.round();
        assert_eq!(b.text(id), None, "the purge reached the other device");
    }

    #[test]
    fn an_item_that_does_not_authenticate_is_kept_aside_and_sync_goes_on_key03() {
        use privatale_core::{native_store::EncryptedItem, sync_item_v1};
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let id = a.add("base");
        a.round();
        // A device of the account (a bug, bit rot) sends a well-formed item
        // that does not authenticate with the account's AMK.
        let context = sync_item_v1::Context {
            owner_id: owner(),
            doc_id: id,
            item_id: crate::uuid().unwrap(),
            device_id: b.client.device(),
            key_version: 1,
            kind: sync_item_v1::Kind::Change,
            epoch: a.store.load(id).unwrap().unwrap().entry.epoch(),
            covers_up_to_seq: None,
        };
        let bad = EncryptedItem {
            ciphertext: sync_item_v1::seal(&[0x13; 32], &context, b"garbage").unwrap(),
            context,
        };
        b.client.push(&[bad]).unwrap();
        let later = b.add("later record");
        b.round();
        for d in [&mut a, &mut b] {
            let s = d.round();
            assert!(s.notices >= 1, "{s:?}");
            assert_eq!(d.store.unverified().unwrap().len(), 1);
        }
        a.round();
        assert_eq!(a.text(later).as_deref(), Some("later record"));
        assert_eq!(a.text(id).as_deref(), Some("base"));
    }

    /// The server processes the first `left` pushes, but their responses are
    /// lost (a dropped connection or a timeout after the write).
    struct LoseResponses(Shared, usize);
    impl Exchange for LoseResponses {
        fn send(
            &mut self,
            method: &str,
            target: &str,
            bearer: &str,
            body: Option<&[u8]>,
        ) -> Result<(u16, Vec<u8>), SyncError> {
            let out = self.0.send(method, target, bearer, body)?;
            if method == "POST" && target.starts_with("/sync/v1/push") && self.1 > 0 {
                self.1 -= 1;
                return Err(SyncError::Transient);
            }
            Ok(out)
        }
    }

    #[test]
    fn an_interrupted_push_is_completed_by_its_retry() {
        let server = Shared::new();
        let mut a = dev_via(&server, |s| LoseResponses(s, 1));
        let ids: Vec<_> = (0..3).map(|i| a.add(&format!("record {i}"))).collect();
        // The items are stored, but the device never hears it.
        assert_eq!(a.try_round(), Err(Failure::Sync(SyncError::Transient)));
        let s = a.round();
        assert_eq!((s.pushed, s.duplicates), (0, 3), "{s:?}");
        let mut b = dev(&server);
        b.round();
        for id in ids {
            assert_eq!(b.text(id), a.text(id));
        }
        // Nothing was stored twice, and the device's progress matches the
        // server's (CONF-10 does not mistake the lost answers for a restore).
        assert_eq!(b.round().applied, 0);
        a.round();
    }

    #[test]
    fn an_unanswered_push_then_transition_hold_is_not_a_clone_but_an_older_copy_is() {
        let server = Shared::new();
        let mut a = dev_via(&server, |s| LoseResponses(s, 1));
        let mut b = dev(&server);
        // Keep an earlier live item so the epoch does not force a checkpoint.
        // Finishing a checkpoint could advance local progress past the lost ack.
        b.add("unrelated earlier record");
        let id = b.add("base");
        b.round();
        a.round();
        a.append(id, " stored without a reply");
        assert_eq!(a.try_round(), Err(Failure::Sync(SyncError::Transient)));
        b.round();
        a.edit(id, |e| e.set_tag("unsent", true));
        b.forget(id);
        b.round();
        let pull = a.pull_only();
        assert!(pull.needs_review);
        assert_eq!(pull.resets, 0);
        let queued = LockedMailbox::open(&a.db, owner())
            .unwrap()
            .queued()
            .unwrap();
        assert_eq!(queued.len(), 2);
        let unsent = queued
            .iter()
            .find(|q| !q.sent)
            .unwrap()
            .item
            .context
            .item_id;
        assert_eq!(
            a.store.transition_holds().unwrap(),
            BTreeSet::from([unsent])
        );
        // The fixture normally retains duplicate receipts after compaction.
        // Simulate a server with no receipt for the now-superseded change.
        let sent = queued.iter().find(|q| q.sent).unwrap().item.context.item_id;
        server.0.lock().unwrap().drop_retired_receipt(owner(), sent);
        assert_eq!(a.push_only().rejected, 1);
        assert_eq!(a.store.transition_holds().unwrap().len(), 2);
        let reopen = |path: &std::path::Path, device| {
            SyncStore::new(
                Store::open(
                    path,
                    &[4; 32],
                    owner(),
                    device,
                    [3; 32],
                    crate::profile::BUDGET,
                )
                .unwrap(),
            )
            .unwrap()
        };
        let device = a.client.device();
        a.store = reopen(&a.db, device);
        let s = a
            .try_round()
            .expect("a lost reply must not look like a clone");
        assert!(s.needs_review);
        assert_eq!((s.rejected, s.pushed, s.held), (0, 0, 2));
        let older = a.base.join("older");
        copy_dir(&a.db, &older);
        a.add("unrelated record");
        assert_eq!(a.round().pushed, 1);
        a.store = reopen(&older, device);
        a.db = older;
        assert_eq!(a.try_round(), Err(Failure::RestoreRequired));
    }

    /// Synthetic file contents; `seed` keeps two files apart.
    fn file(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(29).wrapping_add(seed) ^ (i >> 13) as u8)
            .collect()
    }

    #[test]
    fn an_attachment_reaches_the_server_after_its_file_and_its_file_never_expires_conf12() {
        let server = Shared::new();
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut a = dev_via(&server, |s| Recorder(s, log.clone()));
        let mut b = dev(&server);
        let id = a.add("with a file");
        a.round();
        // Three upload chunks: the middle one is a full 4 MiB, the last short.
        let bytes = file((9 << 20) + 17, 1);
        let att = a.attach(id, &bytes);
        log.lock().unwrap().clear();
        let s = a.round();
        assert_eq!((s.media_uploaded, s.pushed), (1, 1));
        let blob = crate::sync_v1::wire::uuid_string(&a.meta(id, att).blob_id);
        let log = log.lock().unwrap().clone();
        let at = |needle: &str| log.iter().position(|l| l == needle).unwrap();
        assert!(
            at(&format!("POST /blobs/v1/{blob}/commit")) < at("POST /sync/v1/push"),
            "the change went out before its file was committed: {log:?}"
        );
        assert_eq!(media_blobs(&server).len(), 1);
        b.round();
        assert!(!b.meta(id, att).deleted);
        assert_eq!(b.fetch(id, att).unwrap(), bytes);
        assert!(
            b.media.has(id, b.meta(id, att).blob_id),
            "kept after verifying"
        );
        // Nothing references a media blob, and the sweep still keeps it.
        server.0.lock().unwrap().advance(3 * DAY);
        let mut c = dev(&server);
        c.round();
        assert_eq!(c.fetch(id, att).unwrap(), bytes);
        assert_eq!(a.round().media_uploaded, 0, "uploaded once");
    }

    #[test]
    fn removing_an_attachment_while_another_device_changes_its_caption_is_reviewed_conf12() {
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let id = a.add("record");
        let (one, two) = (file(5000, 2), file(3000, 3));
        let first = a.attach(id, &one);
        let second = a.attach(id, &two);
        a.round();
        b.round();
        let now = a.now;
        // Offline on both devices: A removes, B renames (CONF-12 like CONF-05).
        for att in [first, second] {
            a.edit(id, |e| e.remove_attachment(att, now));
            b.edit(id, |e| e.set_attachment_caption(att, "caption from B"));
        }
        a.round();
        b.round();
        a.round();
        for d in [&a, &b] {
            for att in [first, second] {
                assert!(
                    d.meta(id, att).deleted && d.review(id, att),
                    "not under review"
                );
            }
        }
        let resolve = |d: &mut Dev, att, choice| {
            d.edit(id, |e| {
                let r = e
                    .attachment_review(att)?
                    .ok_or(privatale_core::documents::Error::StaleReview)?;
                e.resolve_review(&r.token, choice)
            })
        };
        resolve(&mut b, first, ReviewChoice::Restore);
        resolve(&mut a, second, ReviewChoice::KeepDeleted);
        b.round();
        a.round();
        b.round();
        for d in [&mut a, &mut b] {
            let restored = d.meta(id, first);
            assert!(!restored.deleted && !d.review(id, first));
            assert_eq!(restored.caption, "caption from B");
            assert_eq!(d.fetch(id, first).unwrap(), one, "a restore found the file");
            let kept = d.meta(id, second);
            assert!(kept.deleted && !d.review(id, second));
        }
        // "Keep deleted" only hides it: the file stays until the record goes.
        assert_eq!(media_blobs(&server).len(), 2);
        a.edit(id, |e| e.restore_attachment(second));
        a.round();
        b.round();
        assert_eq!(b.fetch(id, second).unwrap(), two);
    }

    #[test]
    fn purging_a_record_deletes_its_files_on_every_device_conf12_conf06() {
        let server = Shared::new();
        let down = std::sync::Arc::new(std::sync::Mutex::new(false));
        let mut a = dev_via(&server, |s| Switch(s, down.clone()));
        a.client_down = down;
        let (mut b, mut c) = (dev(&server), dev(&server));
        let id = a.add("record with files");
        let keep = a.add("another record");
        let (one, two) = (a.attach(id, &file(4000, 4)), a.attach(id, &file(6000, 5)));
        let other = a.attach(keep, &file(100, 6));
        a.round();
        b.round();
        c.round();
        b.fetch(id, one).unwrap();
        c.fetch(id, two).unwrap();
        let (blob_one, blob_two) = (a.meta(id, one).blob_id, a.meta(id, two).blob_id);
        a.purge_record(id);
        // The files go only once the purge marker is stored: a round whose
        // push fails deletes nothing.
        *a.client_down.lock().unwrap() = true;
        assert!(a.try_round().is_err());
        assert_eq!(
            media_blobs(&server).len(),
            3,
            "deleted before the marker was stored"
        );
        *a.client_down.lock().unwrap() = false;
        let s = a.round();
        assert_eq!(s.media_released, 2, "both files of the record");
        assert_eq!(media_blobs(&server), [a.meta(keep, other).blob_id]);
        // B learns it by pull and drops its local copy; repeating is harmless.
        assert!(b.media.has(id, blob_one));
        let s = b.round();
        assert_eq!(s.media_released, 1);
        assert!(b.text(id).is_none());
        assert!(!b.media.has(id, blob_one));
        assert!(b.media.pending().unwrap().is_empty());
        assert_eq!(c.round().media_released, 1);
        assert!(!c.media.has(id, blob_two));
        assert_eq!(c.round().media_released, 0, "released once");
        assert_eq!(b.fetch(keep, other).unwrap(), file(100, 6));
    }

    #[test]
    fn a_purged_record_releases_a_file_the_purging_device_never_saw_conf12() {
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let id = a.add("record");
        a.round();
        b.round();
        // B attaches a file and syncs; A purges without having pulled it.
        let late = b.attach(id, &file(2000, 7));
        b.round();
        a.purge_record(id);
        assert_eq!(a.round().media_released, 0, "A never knew the file");
        let blob = b.meta(id, late).blob_id;
        assert_eq!(media_blobs(&server), [blob]);
        // B, which created it, deletes it when the purge reaches it.
        assert_eq!(b.round().media_released, 1);
        assert!(media_blobs(&server).is_empty());
    }

    #[test]
    fn the_30_day_purge_deletes_files_this_device_never_downloaded_conf12_conf06() {
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let id = a.add("record");
        a.attach(id, &file(3000, 11));
        a.round();
        b.round();
        let now = b.now;
        b.edit(id, |e| e.mark_deleted(now));
        b.round();
        b.now += 30 * DAY;
        let s = b.round();
        assert_eq!((s.purged, s.media_released), (1, 1));
        assert!(
            media_blobs(&server).is_empty(),
            "the file outlived its record"
        );
        assert_eq!(a.round().media_released, 1, "the creator drops its copy");
    }

    #[test]
    fn an_interrupted_attach_is_never_uploaded_conf12() {
        let server = Shared::new();
        let mut a = dev(&server);
        let id = a.add("record");
        // The file is sealed and marked, but the agent stopped before the
        // record referenced it.
        let bytes = file(1000, 8);
        let sealed = a
            .media
            .seal(owner(), id, &mut &bytes[..], bytes.len() as u64)
            .unwrap();
        assert_eq!(a.media.pending().unwrap().len(), 1);
        assert_eq!(a.round().media_uploaded, 0);
        assert!(media_blobs(&server).is_empty());
        assert!(a.media.pending().unwrap().is_empty());
        assert!(!a.media.has(id, sealed.blob_id));
    }

    #[test]
    fn a_corrupted_file_is_refused_and_not_kept_conf12() {
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let id = a.add("record");
        let att = a.attach(id, &file(200_000, 9));
        a.round();
        b.round();
        let blob = b.meta(id, att).blob_id;
        assert!(
            server
                .0
                .lock()
                .unwrap()
                .corrupt_blob(owner(), blob, 150_000)
        );
        assert_eq!(b.fetch(id, att), Err(Fetch::Crypto));
        assert!(!b.media.has(id, blob), "an unverified download was kept");
        // The device that holds the original still opens it.
        assert_eq!(a.fetch(id, att).unwrap(), file(200_000, 9));
    }

    #[test]
    fn a_file_over_the_media_quota_holds_back_only_its_record_conf12_sto12() {
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let id = a.add("record");
        a.round();
        b.round();
        server.0.lock().unwrap().set_media_quota(owner(), 64 * 1024);
        let att = a.attach(id, &file(100_000, 10));
        let theirs = b.add("B record");
        b.round();
        let mine = a.add("A unrelated record");
        // Н5: the record with the file waits; pull and other records go on.
        let s = a.round();
        assert_eq!((s.media_held, s.media_uploaded, s.held), (1, 0, 1), "{s:?}");
        assert_eq!(
            a.text(theirs).as_deref(),
            Some("B record"),
            "the pull stopped"
        );
        // Removing the file does not free the record: a restore must find it.
        let now = a.now;
        a.edit(id, |e| e.remove_attachment(att, now));
        assert_eq!(a.round().media_held, 1);
        b.round();
        assert_eq!(b.text(mine).as_deref(), Some("A unrelated record"));
        assert!(
            b.store
                .load(id)
                .unwrap()
                .unwrap()
                .entry
                .attachment(att)
                .unwrap()
                .is_none(),
            "the change went out without its file"
        );
        // Purging the record drops the queued changes and the upload with it.
        a.purge_record(id);
        let s = a.round();
        assert_eq!((s.media_uploaded, s.pushed, s.held), (0, 1, 0), "{s:?}");
        assert!(a.media.pending().unwrap().is_empty());
    }

    /// Forwards every request, then loses the response of the first `n`
    /// requests whose path starts with `path` and whose body contains `mark`.
    struct LoseResponse(Shared, &'static str, &'static str, usize);
    impl Exchange for LoseResponse {
        fn send(
            &mut self,
            method: &str,
            target: &str,
            bearer: &str,
            body: Option<&[u8]>,
        ) -> Result<(u16, Vec<u8>), SyncError> {
            let out = self.0.send(method, target, bearer, body)?;
            let marked = self.2.is_empty()
                || body.is_some_and(|b| b.windows(self.2.len()).any(|w| w == self.2.as_bytes()));
            if self.3 > 0 && target.starts_with(self.1) && marked {
                self.3 -= 1;
                return Err(SyncError::Transient);
            }
            Ok(out)
        }
    }

    /// Н1 (R1): an edit another device stored before the forget survives it,
    /// on every device, also when it lands between this device's pull and its
    /// push (the server refuses the epoch, `stale_base`, and it is made again).
    #[test]
    fn a_forget_never_drops_an_edit_its_device_had_not_seen_conf08() {
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let id = a.add("base line");
        a.round();
        b.round();
        b.append(id, " B-STORED-EDIT");
        assert_eq!(b.round().pushed, 1);
        // A has not pulled B's edit; the next round pulls before the epoch.
        a.forget(id);
        let s = a.round();
        assert_eq!((s.forgets, s.held), (1, 0), "{s:?}");
        assert_eq!(a.text(id).as_deref(), Some("base line B-STORED-EDIT"));
        // B's second edit lands after A made its epoch and before it is sent.
        b.append(id, " SECOND");
        a.forget(id);
        let (amk, v) = a.ring.current(&AMK);
        assert_eq!(a.store.prepare_forgets(amk, v).unwrap(), 1);
        b.round();
        let s = a.push_only();
        assert_eq!((s.rejected, s.pushed), (1, 0), "{s:?}");
        assert!(
            a.store.forget_requested(id).unwrap(),
            "the request was lost"
        );
        let s = a.round();
        assert_eq!((s.forgets, s.pushed), (1, 1), "{s:?}");
        b.round();
        let mut c = dev(&server);
        c.round();
        for d in [&a, &b, &c] {
            assert_eq!(
                d.text(id).as_deref(),
                Some("base line B-STORED-EDIT SECOND")
            );
            assert!(d.store.notices().unwrap().is_empty());
        }
        assert_eq!(retained(&server, id), [(Kind::Epoch, 3)]);
    }

    /// Н1 (R2): a file attached by another device stays attached through a
    /// forget made by a device that had not pulled it.
    #[test]
    fn a_forget_keeps_an_attachment_its_device_had_not_pulled_conf08_conf12() {
        let server = Shared::new();
        let (mut a, mut b, mut c) = (dev(&server), dev(&server), dev(&server));
        let id = a.add("base");
        a.round();
        b.round();
        c.round();
        let att = c.attach(id, &file(1000, 1));
        c.round();
        b.round();
        a.forget(id);
        a.round();
        for d in [&mut b, &mut c] {
            let s = d.round();
            assert_eq!((s.notices, s.needs_review), (0, false), "{s:?}");
        }
        let later = a.add("later record");
        a.round();
        b.round();
        assert_eq!(b.text(later).as_deref(), Some("later record"));
        assert_eq!(b.fetch(id, att).unwrap(), file(1000, 1));
        assert_eq!(a.meta(id, att).blob_id, c.meta(id, att).blob_id);
    }

    /// Н2 (R7): edits made after the request and before the next round are
    /// part of the epoch; nothing is refused and nothing is held.
    #[test]
    fn edits_after_a_forget_request_go_with_its_epoch_conf08() {
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let ids: Vec<_> = (0..8).map(|i| a.add(&format!("record {i}"))).collect();
        a.round();
        b.round();
        for &id in &ids {
            a.append(id, " typed then forgotten");
            a.forget(id);
            a.append(id, " edited after forget");
        }
        let s = a.round();
        // Only the epochs leave the device: no change of the old history.
        assert_eq!(
            (s.forgets, s.pushed, s.rejected, s.held),
            (8, 8, 0, 0),
            "{s:?}"
        );
        b.round();
        for &id in &ids {
            assert!(a.text(id).unwrap().ends_with(" edited after forget"));
            assert_eq!(b.text(id), a.text(id));
            assert_eq!(retained(&server, id), [(Kind::Epoch, 2)]);
        }
        let later = a.add("A later record");
        a.round();
        b.round();
        assert_eq!(b.text(later).as_deref(), Some("A later record"));
    }

    /// Н2 (R10): two devices forget the same record; the second one's epoch is
    /// refused, it installs the first one's and both converge.
    #[test]
    fn two_devices_forgetting_one_record_converge_conf08() {
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let id = a.add("record");
        a.round();
        b.round();
        a.forget(id);
        b.forget(id);
        b.append(id, " B offline");
        let (amk, v) = b.ring.current(&AMK);
        assert_eq!(b.store.prepare_forgets(amk, v).unwrap(), 1);
        a.round();
        let s = b.push_only();
        assert_eq!(s.rejected, 1, "{s:?}");
        let s = b.round();
        assert_eq!((s.forgets, s.held), (0, 0), "{s:?}");
        assert!(!b.store.forget_requested(id).unwrap());
        let later = b.add("B later record");
        b.round();
        a.round();
        assert_eq!(a.text(later).as_deref(), Some("B later record"));
        assert_eq!(a.text(id), b.text(id));
        assert!(
            b.text(id).unwrap().contains("B offline"),
            "{:?}",
            b.text(id)
        );
    }

    /// Н2 (R5, R5b): two devices purge the same record before either sees the
    /// other's marker; the second marker is done, nothing stays queued.
    #[test]
    fn two_devices_purging_one_record_both_finish_conf06() {
        for automatic in [false, true] {
            let server = Shared::new();
            let (mut a, mut b) = (dev(&server), dev(&server));
            let id = a.add("to be purged");
            a.round();
            b.round();
            let now = a.now;
            a.edit(id, |e| e.mark_deleted(now));
            a.round();
            b.round();
            if automatic {
                a.now += 31 * DAY;
                b.now += 31 * DAY;
            } else {
                a.purge_record(id);
                b.purge_record(id);
            }
            assert_eq!(a.round().held, 0);
            if automatic {
                // The 30-day purge runs after the pull (Н17): B takes A's
                // marker first and has nothing left to purge.
                let s = b.round();
                assert_eq!((s.purged, s.rejected, s.held), (0, 0, 0), "{s:?}");
            } else {
                // Refused with `doc_purged`, the marker is done at once,
                // before any pull brings the other device's marker.
                let s = b.push_only();
                assert_eq!(s.rejected, 1, "{s:?}");
                let queue = LockedMailbox::open(&b.db, owner())
                    .unwrap()
                    .outbox()
                    .unwrap();
                assert!(queue.is_empty(), "the refused marker stayed queued");
                assert_eq!(b.round().held, 0);
            }
            let later = b.add("B later record");
            b.round();
            a.round();
            assert_eq!(a.text(later).as_deref(), Some("B later record"));
            assert!(a.store.is_retired(id).unwrap() && b.store.is_retired(id).unwrap());
            assert_eq!(retained(&server, id), [(Kind::Purge, 1)]);
        }
    }

    /// Н2 (R6): a purge from the epoch a device last saw still purges a
    /// record another device forgot meanwhile.
    #[test]
    fn a_purge_from_an_older_epoch_still_purges_conf06_conf08() {
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let id = a.add("record");
        a.round();
        b.round();
        a.forget(id);
        a.round();
        b.purge_record(id);
        let s = b.round();
        assert_eq!((s.rejected, s.held), (0, 0), "{s:?}");
        a.round();
        assert_eq!((a.text(id), b.text(id)), (None, None));
        assert_eq!(retained(&server, id), [(Kind::Purge, 1)]);
        let later = b.add("B later record");
        b.round();
        a.round();
        assert_eq!(a.text(later).as_deref(), Some("B later record"));
    }

    /// Н3 (R3): an item sealed with a key version no envelope delivers is put
    /// aside (KEY-03) on every device; sync goes on.
    #[test]
    fn an_item_with_an_unknown_key_version_is_put_aside_key03() {
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let id = a.add("base");
        a.round();
        b.round();
        let token = format!("attacker-{}", crate::hex(&crate::uuid().unwrap()));
        server.0.lock().unwrap().issue_session(owner(), &token);
        let evil_device = crate::uuid().unwrap();
        let mut evil = Client::new(server.clone(), Zeroizing::new(token), evil_device, owner());
        let context = privatale_core::sync_item_v1::Context {
            owner_id: owner(),
            doc_id: id,
            item_id: crate::uuid().unwrap(),
            device_id: evil_device,
            key_version: 9,
            kind: Kind::Change,
            epoch: 1,
            covers_up_to_seq: None,
        };
        let note = EncryptedItem {
            ciphertext: privatale_core::sync_item_v1::seal(&[0x66; 32], &context, b"x").unwrap(),
            context,
        };
        evil.push(&[note]).unwrap();
        let later = a.add("later record");
        for d in [&mut a, &mut b] {
            let s = d.round();
            assert_eq!(s.quarantined, 1, "{s:?}");
            assert_eq!(d.store.unverified().unwrap().len(), 1);
        }
        assert_eq!(b.text(later).as_deref(), Some("later record"));
        assert_eq!(b.text(id).as_deref(), Some("base"));
    }

    /// Н4: a checkpoint snapshot that does not decrypt is left aside; the full
    /// sync installs everything else and the pull puts it aside (KEY-03).
    #[test]
    fn a_full_sync_goes_past_a_snapshot_that_does_not_open_key03_conf09() {
        let server = Shared::new();
        let mut a = dev(&server);
        let bad = a.add("will be covered by a planted snapshot");
        a.append(bad, " more");
        let good = a.add("good record");
        a.round();
        let token = format!("attacker-{}", crate::hex(&crate::uuid().unwrap()));
        server.0.lock().unwrap().issue_session(owner(), &token);
        let evil_device = crate::uuid().unwrap();
        let mut evil = Client::new(server.clone(), Zeroizing::new(token), evil_device, owner());
        let covers = a.store.cursor().unwrap();
        let context = privatale_core::sync_item_v1::Context {
            owner_id: owner(),
            doc_id: bad,
            item_id: crate::uuid().unwrap(),
            device_id: evil_device,
            key_version: 1,
            kind: Kind::Snapshot,
            epoch: 1,
            covers_up_to_seq: Some(covers),
        };
        let planted = EncryptedItem {
            ciphertext: privatale_core::sync_item_v1::seal(&[0x66; 32], &context, b"x").unwrap(),
            context,
        };
        evil.snapshot(&planted).unwrap();
        let mut c = dev(&server);
        let s = c.round();
        assert_eq!((s.resets, s.quarantined), (1, 1), "{s:?}");
        assert_eq!(c.text(good).as_deref(), Some("good record"));
        assert_eq!(c.text(bad), None);
        assert_eq!(c.store.unverified().unwrap().len(), 1);
    }

    /// Н6 (R8): a compaction snapshot whose response was lost is sent again;
    /// its seq counts as this device's, so no false restore is reported.
    #[test]
    fn a_lost_snapshot_response_is_sent_again_conf10() {
        let server = Shared::new();
        let mut a = dev_via(&server, |s| LoseResponse(s, "/sync/v1/snapshot", "", 1));
        let id = a.add(&letters(300 * 1024, 7));
        assert_eq!(a.try_round(), Err(Failure::Sync(SyncError::Transient)));
        for _ in 0..3 {
            let s = a.round();
            assert!(!s.needs_review, "{s:?}");
        }
        assert!(a.store.inflight_snapshots().unwrap().is_empty());
        assert!(a.text(id).is_some());
    }

    /// An epoch stored with its response lost is sent again (`duplicate`), and
    /// an edit made in between is rebased onto it (sync-v1 §5.7).
    #[test]
    fn a_stored_epoch_with_a_lost_response_completes_conf08() {
        let server = Shared::new();
        let mut a = dev_via(&server, |s| {
            LoseResponse(s, "/sync/v1/push", "\"kind\":\"epoch\"", 1)
        });
        let mut b = dev(&server);
        let id = a.add("Line with SECRET-OLD");
        a.round();
        b.round();
        a.edit(id, |e| e.update_markdown("Line with [removed]"));
        a.forget(id);
        assert_eq!(a.try_round(), Err(Failure::Sync(SyncError::Transient)));
        // Edited before the next round: not queued, carried onto the epoch.
        a.append(id, " later");
        let s = a.round();
        assert_eq!((s.duplicates, s.pushed, s.held), (1, 1, 0), "{s:?}");
        assert!(!a.store.forget_requested(id).unwrap());
        b.round();
        assert_eq!(b.text(id).as_deref(), Some("Line with [removed] later"));
        assert_eq!(a.text(id), b.text(id));
        assert_eq!(retained(&server, id), [(Kind::Epoch, 2), (Kind::Change, 2)]);
    }

    /// Н8: a planted recovery envelope for a version the account never had
    /// does not stop a join with the recovery code; the chain ends there.
    #[test]
    fn a_planted_recovery_envelope_does_not_stop_a_join_key03() {
        use crate::sync_v1::wire::{Envelope, b64_encode, uuid_string};
        let server = Shared::new();
        let mut a = dev(&server);
        let recovery_secret = [9u8; 32];
        let recovery_id = crate::uuid().unwrap();
        let recovery_sk = keyring::recovery_secret_key(&recovery_secret, owner(), recovery_id);
        let recovery_pk = privatale_core::amk_v1::device_public_key(&recovery_sk).unwrap();
        let eid = keyring::envelope_id(owner(), 2, keyring::RECOVERY, recovery_id);
        let sealed = privatale_core::amk_v1::chained_device_seal(
            &keyring::context(owner(), eid, 2),
            &recovery_id,
            &recovery_pk,
            &[0x66; 32],
            &[0; 32],
        )
        .unwrap();
        a.client
            .put_envelopes(vec![Envelope {
                envelope_id: uuid_string(&eid),
                key_version: 2,
                recipient_type: "recovery".into(),
                recipient_id: uuid_string(&recovery_id),
                ciphertext: b64_encode(&sealed),
            }])
            .unwrap();
        let envelopes = a.client.envelopes(1).unwrap();
        let mut joined = Ring::default();
        keyring::join_chain(
            &mut joined,
            &AMK,
            owner(),
            &envelopes,
            recovery_id,
            &recovery_sk,
        )
        .unwrap();
        assert!(
            joined.get(&AMK, 2).is_none(),
            "the planted version was adopted"
        );
        assert_eq!(joined.current(&AMK).1, 1);
    }

    /// While a forget request waits, a pulled change moves the recovery base,
    /// so another device's epoch that arrives first rebases exactly the work
    /// the request held back (no conflict copy of text the epoch already has).
    #[test]
    fn a_forget_request_overtaken_by_another_epoch_rebases_its_work_conf08() {
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let id = a.add("record");
        a.round();
        b.round();
        // Different positions, so the merged order does not depend on peers.
        a.edit(id, |e| e.splice(0, 0, "A-edit "));
        a.round();
        b.forget(id);
        b.append(id, " B-offline");
        b.pull_only();
        assert_eq!(b.text(id).as_deref(), Some("A-edit record B-offline"));
        a.forget(id);
        assert_eq!(a.round().forgets, 1);
        let s = b.round();
        assert_eq!((s.forgets, s.notices, s.held), (0, 0, 0), "{s:?}");
        a.round();
        assert_eq!(a.text(id).as_deref(), Some("A-edit record B-offline"));
        assert_eq!(a.text(id), b.text(id));
        assert!(!b.store.forget_requested(id).unwrap());
    }

    /// A blob that never committed: the item is refused (`blob_missing`) and
    /// waits, and a record queued after it still goes out in the same round.
    struct NoCommit(Shared, std::sync::Arc<std::sync::Mutex<bool>>);
    impl Exchange for NoCommit {
        fn send(
            &mut self,
            method: &str,
            target: &str,
            bearer: &str,
            body: Option<&[u8]>,
        ) -> Result<(u16, Vec<u8>), SyncError> {
            if *self.1.lock().unwrap()
                && target.starts_with("/blobs/v1/")
                && target.contains("/commit")
            {
                return Ok((204, Vec::new()));
            }
            self.0.send(method, target, bearer, body)
        }
    }

    /// Н2: one refused record never holds back the others (sync-v1 §5.1).
    #[test]
    fn a_refused_record_does_not_hold_back_the_others() {
        let server = Shared::new();
        let sabotage = std::sync::Arc::new(std::sync::Mutex::new(true));
        let flag = sabotage.clone();
        let mut a = dev_via(&server, |s| NoCommit(s, flag));
        let mut b = dev(&server);
        let large = a.add(&letters(1500 * 1024, 3));
        let small = a.add("small record queued after it");
        let s = a.round();
        assert_eq!((s.rejected, s.held), (2, 1), "{s:?}");
        b.round();
        assert_eq!(
            b.text(small).as_deref(),
            Some("small record queued after it")
        );
        assert_eq!(b.text(large), None);
        *sabotage.lock().unwrap() = false;
        assert_eq!(a.round().held, 0);
        b.round();
        assert_eq!(b.text(large), a.text(large));
    }

    /// sync-v1 §5.1: the outbox leaves in the order it was queued (random item
    /// ids never reorder a record's items).
    #[test]
    fn the_outbox_leaves_in_the_order_it_was_queued() {
        let server = Shared::new();
        let mut a = dev(&server);
        let mut queued = Vec::new();
        for i in 0..12 {
            let id = crate::uuid().unwrap();
            let e = Entry::create(
                id,
                1,
                a.store.replica(),
                crate::profile::BUDGET,
                1,
                "2026-11-14",
                &format!("record {i}"),
            )
            .unwrap();
            let (amk, v) = a.ring.current(&AMK);
            queued.push(a.store.local_commit(&e, None, amk, v).unwrap().item_id);
        }
        assert_eq!(a.push_only().pushed, 12);
        let page = dev(&server).client.pull(0, 256).unwrap();
        let stored: Vec<_> = page
            .deliveries
            .iter()
            .map(|d| d.item.context.item_id)
            .collect();
        assert_eq!(stored, queued);
    }

    /// A rotates to AMK version 2, sealing envelopes for the devices that have
    /// registered a key so far (a device made later is left out, sync-v1 §6.1).
    fn rotate_to_v2(a: &mut Dev) {
        let recovery_id = crate::uuid().unwrap();
        let recovery_sk = keyring::recovery_secret_key(&[9; 32], owner(), recovery_id);
        let recovery = (
            recovery_id,
            privatale_core::amk_v1::device_public_key(&recovery_sk).unwrap(),
        );
        let rot = keyring::rotate(&mut a.ring, &AMK, &mut a.client, owner(), recovery).unwrap();
        assert_eq!(rot.key_version, 2);
    }

    /// Н11 (R11): a device left out of a rotation puts the newer items aside
    /// (KEY-03); it has not seen them, so its forget waits instead of deleting
    /// them for every device.
    #[test]
    fn a_device_left_out_of_a_rotation_never_forgets_what_it_put_aside_conf08_key03() {
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let id = a.add("base");
        a.round();
        b.round();
        rotate_to_v2(&mut a);
        let mut c = dev(&server);
        a.append(id, " A-AFTER-ROTATION");
        a.round();
        b.round();
        assert_eq!(c.round().quarantined, 1);
        c.forget(id);
        let s = c.round();
        assert_eq!((s.forgets, s.forgets_waiting, s.pushed), (0, 1, 0), "{s:?}");
        assert!(c.store.forget_requested(id).unwrap());
        for d in [&mut a, &mut b] {
            let s = d.round();
            assert_eq!((s.notices, s.needs_review), (0, false), "{s:?}");
            assert_eq!(d.text(id).as_deref(), Some("base A-AFTER-ROTATION"));
        }
        assert!(retained(&server, id).contains(&(Kind::Change, 1)));
        // Its other records are not held back by the request.
        let later = c.add("C later record");
        c.round();
        a.round();
        assert_eq!(a.text(later).as_deref(), Some("C later record"));
    }

    /// Н11 (R11b): the left-out device never compacts a record over an item it
    /// put aside; a device with the version still gets every edit.
    #[test]
    fn a_device_left_out_of_a_rotation_never_compacts_what_it_put_aside_sto05_key03() {
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let id = a.add("base");
        a.round();
        b.round();
        rotate_to_v2(&mut a);
        let mut c = dev(&server);
        a.append(id, " A-AFTER-ROTATION");
        a.round();
        b.round();
        assert_eq!(c.round().quarantined, 1);
        for _ in 0..205 {
            c.append(id, "c");
        }
        assert_eq!(c.round().compacted, 0);
        assert_eq!(c.round().compacted, 0);
        // A device that holds version 2 (as after a join with the code).
        let mut e = dev(&server);
        let k2 = *a.ring.get(&AMK, 2).unwrap();
        e.ring.insert(2, &k2);
        e.round();
        assert!(e.text(id).unwrap().contains("A-AFTER-ROTATION"));
        a.round();
        a.append(id, " A-LATER");
        let later = a.add("A unrelated later record");
        a.round();
        let s = e.round();
        assert!(!s.pending_dependencies, "{s:?}");
        assert_eq!(e.text(later).as_deref(), Some("A unrelated later record"));
        assert!(e.text(id).unwrap().ends_with(" A-LATER"));
    }

    /// Н12 (R13): a metadata edit made after the own epoch was built (its
    /// answer was lost) is carried onto it like any edit: no review.
    #[test]
    fn a_metadata_edit_after_a_lost_epoch_answer_is_carried_conf08() {
        let server = Shared::new();
        let mut a = dev_via(&server, |s| {
            LoseResponse(s, "/sync/v1/push", "\"kind\":\"epoch\"", 1)
        });
        let mut b = dev(&server);
        let id = a.add("record");
        a.round();
        b.round();
        a.forget(id);
        assert_eq!(a.try_round(), Err(Failure::Sync(SyncError::Transient)));
        let now = a.now;
        a.edit(id, |e| e.mark_deleted(now));
        let s = a.round();
        assert_eq!(
            (s.duplicates, s.needs_review, s.notices, s.held),
            (1, false, 0, 0),
            "{s:?}"
        );
        let s = b.round();
        assert_eq!((s.needs_review, s.notices), (false, 0), "{s:?}");
        for store in [&a.store, &b.store] {
            let e = store.load(id).unwrap().unwrap().entry;
            assert!(e.is_deleted().unwrap());
            assert_eq!(e.epoch(), 2);
        }
        let later = b.add("B later record");
        b.round();
        a.round();
        assert_eq!(a.text(later).as_deref(), Some("B later record"));
    }

    /// Н12 (R12): the own epoch pulled back while its record is held (a file
    /// over the media quota) completes the request; nothing waits for review.
    #[test]
    fn an_own_epoch_pulled_back_while_its_record_is_held_completes_conf08_conf12() {
        let server = Shared::new();
        let mut a = dev_via(&server, |s| {
            LoseResponse(s, "/sync/v1/push", "\"kind\":\"epoch\"", 1)
        });
        let mut b = dev(&server);
        let id = a.add("record");
        a.round();
        b.round();
        a.forget(id);
        assert_eq!(a.try_round(), Err(Failure::Sync(SyncError::Transient)));
        server.0.lock().unwrap().set_media_quota(owner(), 64 * 1024);
        let att = a.attach(id, &file(100_000, 10));
        let s = a.round();
        assert_eq!(
            (s.needs_review, s.media_held, s.forgets_waiting),
            (false, 1, 0),
            "{s:?}"
        );
        assert!(!a.store.forget_requested(id).unwrap());
        let later = b.add("B later record");
        b.round();
        a.round();
        assert_eq!(a.text(later).as_deref(), Some("B later record"));
        // With room again the file goes first, then the carried change.
        server.0.lock().unwrap().set_media_quota(owner(), 1 << 30);
        assert_eq!(a.round().held, 0);
        b.round();
        assert_eq!(b.fetch(id, att).unwrap(), file(100_000, 10));
        assert_eq!(b.store.load(id).unwrap().unwrap().entry.epoch(), 2);
    }

    /// A server whose every push answer is `rejected:not_processed`.
    struct NeverSettles(Shared, std::sync::Arc<std::sync::Mutex<usize>>);
    impl Exchange for NeverSettles {
        fn send(
            &mut self,
            method: &str,
            target: &str,
            bearer: &str,
            body: Option<&[u8]>,
        ) -> Result<(u16, Vec<u8>), SyncError> {
            if method == "POST" && target.starts_with("/sync/v1/push") {
                let mut n = self.1.lock().unwrap();
                *n += 1;
                if *n > 50 {
                    return Err(SyncError::Transient);
                }
                drop(n);
                let req: serde_json::Value = serde_json::from_slice(body.unwrap()).unwrap();
                let results: Vec<_> = req["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|i| serde_json::json!({"itemId": i["itemId"], "seq": null, "status": "rejected:not_processed"}))
                    .collect();
                let resp = serde_json::json!({"results": results, "headSeq": 1});
                return Ok((200, serde_json::to_vec(&resp).unwrap()));
            }
            self.0.send(method, target, bearer, body)
        }
    }

    /// Н14 (R14): `not_processed` without a refusal before it is a protocol
    /// error, never a reason to send again (the loop would never end).
    #[test]
    fn a_push_answer_that_settles_nothing_is_a_protocol_error() {
        let server = Shared::new();
        let count = std::sync::Arc::new(std::sync::Mutex::new(0usize));
        let seen = count.clone();
        let mut a = dev_via(&server, |s| NeverSettles(s, seen));
        a.add("record");
        assert_eq!(a.try_round(), Err(Failure::Sync(SyncError::Protocol)));
        assert_eq!(*count.lock().unwrap(), 1);
    }

    /// Н13 (R15): a record held for its file does not stop the restore check:
    /// its items were never sent, so they are known not to be stored.
    #[test]
    fn a_restored_database_is_caught_while_a_record_is_held_conf10() {
        let server = Shared::new();
        let mut a = dev(&server);
        let id = a.add("record");
        a.round();
        server.0.lock().unwrap().set_media_quota(owner(), 64 * 1024);
        a.attach(id, &file(100_000, 10));
        let s = a.round();
        assert_eq!((s.media_held, s.held), (1, 1), "{s:?}");
        let backup = a.base.join("backup");
        copy_dir(&a.base.join("db"), &backup);
        a.add("written after the backup");
        a.round();
        let device = a.client.device();
        a.store = SyncStore::new(
            Store::open(
                &backup,
                &[4; 32],
                owner(),
                device,
                [3; 32],
                crate::profile::BUDGET,
            )
            .unwrap(),
        )
        .unwrap();
        a.db = backup;
        assert_eq!(a.try_round(), Err(Failure::RestoreRequired));
    }

    /// Н15 (R16): more forget requests than the queue holds are made over
    /// several rounds; no round fails.
    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "minutes unoptimized; scripts/check-p4.sh runs it with --release"
    )]
    fn forget_requests_beyond_the_queue_limit_finish_over_rounds_conf08() {
        let server = Shared::new();
        let mut a = dev(&server);
        let mut ids = Vec::new();
        for _ in 0..2 {
            for _ in 0..2049 {
                ids.push(a.add("r"));
            }
            a.round();
        }
        for &id in &ids {
            a.forget(id);
        }
        let mut made = 0;
        for _ in 0..3 {
            let s = a.round();
            made += s.forgets;
            if s.forgets_waiting == 0 {
                break;
            }
        }
        assert_eq!(made, 4098);
        assert_eq!(a.store.forget_requests().unwrap(), 0);
    }

    /// Н11 boundary: an item that fails to decrypt under a version this device
    /// holds is unreadable everywhere, so it does not stop a forget.
    #[test]
    fn a_garbage_item_under_a_held_version_does_not_stop_a_forget_key03() {
        let server = Shared::new();
        let mut a = dev(&server);
        let id = a.add("base");
        a.round();
        let token = format!("attacker-{}", crate::hex(&crate::uuid().unwrap()));
        server.0.lock().unwrap().issue_session(owner(), &token);
        let evil_device = crate::uuid().unwrap();
        let mut evil = Client::new(server.clone(), Zeroizing::new(token), evil_device, owner());
        let context = privatale_core::sync_item_v1::Context {
            owner_id: owner(),
            doc_id: id,
            item_id: crate::uuid().unwrap(),
            device_id: evil_device,
            key_version: 1,
            kind: Kind::Change,
            epoch: 1,
            covers_up_to_seq: None,
        };
        let garbage = EncryptedItem {
            ciphertext: privatale_core::sync_item_v1::seal(&[0x66; 32], &context, b"x").unwrap(),
            context,
        };
        evil.push(&[garbage]).unwrap();
        assert_eq!(a.round().quarantined, 1);
        a.forget(id);
        let s = a.round();
        assert_eq!((s.forgets, s.forgets_waiting), (1, 0), "{s:?}");
        assert_eq!(retained(&server, id), [(Kind::Epoch, 2)]);
    }

    /// Н13/Н22 boundary: an item sent without a seen answer might be stored.
    /// A record held for its files after that still sends it again (its files
    /// were there the first time), so its outcome is known and the restore
    /// check gives no false `E_RESTORE_REQUIRED`; only the new items wait.
    #[test]
    fn an_unanswered_item_of_a_held_record_is_settled_while_its_files_wait_conf10() {
        let server = Shared::new();
        let mut a = dev_via(&server, |s| LoseResponse(s, "/sync/v1/push", "", 1));
        let id = a.add("record");
        assert_eq!(a.try_round(), Err(Failure::Sync(SyncError::Transient)));
        server.0.lock().unwrap().set_media_quota(owner(), 64 * 1024);
        a.attach(id, &file(100_000, 10));
        let s = a.round();
        assert_eq!((s.media_held, s.duplicates, s.held), (1, 1, 1), "{s:?}");
        assert_eq!(retained(&server, id), [(Kind::Change, 1)]);
        server.0.lock().unwrap().set_media_quota(owner(), 1 << 30);
        let s = a.round();
        assert_eq!((s.duplicates, s.pushed, s.held), (0, 1, 0), "{s:?}");
    }

    /// Н17 (R17, R17b): a device left out of a rotation never sees another
    /// device restore and edit a trashed record; it neither purges it after 30
    /// days nor lets an explicit purge delete it for everyone.
    #[test]
    fn a_device_left_out_of_a_rotation_never_purges_a_restored_record_conf06() {
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let id = a.add("important record");
        let now = a.now;
        a.edit(id, |e| e.mark_deleted(now));
        a.round();
        b.round();
        rotate_to_v2(&mut a);
        let mut c = dev(&server);
        c.round();
        a.edit(id, |e| e.restore());
        a.append(id, " RESTORED-AND-EDITED");
        a.round();
        b.round();
        assert_eq!(c.round().quarantined, 2);
        assert!(
            c.store
                .load(id)
                .unwrap()
                .unwrap()
                .entry
                .is_deleted()
                .unwrap()
        );
        // An explicit purge is refused; the 30-day purge skips the record.
        let d = c.store.load(id).unwrap().unwrap();
        let (amk, v) = c.ring.current(&AMK);
        assert_eq!(
            c.store.purge(id, d.revision, amk, v, c.now),
            Err(StoreError::Unseen)
        );
        c.now += 31 * DAY;
        let s = c.round();
        assert_eq!((s.purged, s.pushed), (0, 0), "{s:?}");
        for d in [&mut a, &mut b] {
            d.round();
            assert_eq!(
                d.text(id).as_deref(),
                Some("important record RESTORED-AND-EDITED")
            );
        }
        assert!(!retained(&server, id).contains(&(Kind::Purge, 1)));
    }

    /// Н17 (R17c): the 30-day purge runs after the pull, so a device back after
    /// a month first takes the restore it missed and purges nothing.
    #[test]
    fn a_device_back_after_30_days_takes_a_restore_before_any_purge_conf06() {
        let server = Shared::new();
        let (mut a, mut d) = (dev(&server), dev(&server));
        let id = a.add("important record");
        let now = a.now;
        a.edit(id, |e| e.mark_deleted(now));
        a.round();
        d.round();
        a.now += 10 * DAY;
        a.edit(id, |e| e.restore());
        a.append(id, " RESTORED-AND-EDITED");
        a.round();
        d.now += 31 * DAY;
        let s = d.round();
        assert_eq!((s.purged, s.pushed), (0, 0), "{s:?}");
        assert_eq!(
            d.text(id).as_deref(),
            Some("important record RESTORED-AND-EDITED")
        );
        a.round();
        assert_eq!(
            a.text(id).as_deref(),
            Some("important record RESTORED-AND-EDITED")
        );
    }

    /// Two devices remove / re-caption one attachment concurrently: a CONF-12
    /// review on both. Returns (record, attachment).
    fn attachment_under_review<E: Exchange>(
        a: &mut Dev<E>,
        b: &mut Dev,
    ) -> (DocumentId, AttachmentId) {
        let id = a.add("record");
        let att = a.attach(id, &file(5000, 2));
        a.round();
        b.round();
        let now = a.now;
        a.edit(id, |e| e.remove_attachment(att, now));
        b.edit(id, |e| e.set_attachment_caption(att, "caption from B"));
        a.round();
        b.round();
        a.round();
        assert!(a.review(id, att) && b.review(id, att));
        (id, att)
    }

    /// Н18, Н19 (R18, R19): a review decided after the own epoch was built (its
    /// answer lost) is carried onto it as the decision itself, also while the
    /// record is held and the epoch comes back by pull; nothing stops.
    #[test]
    fn a_review_decided_after_a_lost_epoch_answer_is_carried_conf05_conf08() {
        for (choice, held) in [
            (ReviewChoice::Restore, true),
            (ReviewChoice::KeepDeleted, false),
        ] {
            let server = Shared::new();
            let mut a = dev_via(&server, |s| {
                LoseResponse(s, "/sync/v1/push", "\"kind\":\"epoch\"", 1)
            });
            let mut b = dev(&server);
            let (id, att) = attachment_under_review(&mut a, &mut b);
            a.forget(id);
            assert_eq!(a.try_round(), Err(Failure::Sync(SyncError::Transient)));
            a.edit(id, |e| {
                let r = e
                    .attachment_review(att)?
                    .ok_or(privatale_core::documents::Error::StaleReview)?;
                e.resolve_review(&r.token, choice)
            });
            if held {
                server.0.lock().unwrap().set_media_quota(owner(), 64 * 1024);
                a.attach(id, &file(100_000, 10));
            }
            let s = a.round();
            assert_eq!(
                (s.needs_review, s.forgets_waiting, s.pending_dependencies),
                (false, 0, false),
                "{choice:?}: {s:?}"
            );
            assert_eq!(a.store.load(id).unwrap().unwrap().entry.epoch(), 2);
            if held {
                server.0.lock().unwrap().set_media_quota(owner(), 1 << 30);
                assert_eq!(a.round().held, 0);
            }
            b.round();
            let later = b.add("B later record");
            b.round();
            a.round();
            assert_eq!(a.text(later).as_deref(), Some("B later record"));
            let deleted = choice == ReviewChoice::KeepDeleted;
            for d in [a.meta(id, att), b.meta(id, att)] {
                assert_eq!(d.deleted, deleted, "{choice:?}");
            }
            assert!(
                !a.review(id, att) && !b.review(id, att),
                "{choice:?}: the review came back"
            );
        }
    }

    /// Н18 (R21, R21b): a replacement in a record near the text budget, made
    /// after a lost epoch answer, is carried without passing the budget, also
    /// while the record is held.
    #[test]
    fn a_near_budget_replacement_after_a_lost_epoch_answer_is_carried_conf08() {
        for held in [false, true] {
            let server = Shared::new();
            let mut a = dev_via(&server, |s| {
                LoseResponse(s, "/sync/v1/push", "\"kind\":\"epoch\"", 1)
            });
            let mut b = dev(&server);
            let id = a.add(&letters(crate::profile::BUDGET.text_bytes - 100, 3));
            a.round();
            b.round();
            a.forget(id);
            assert_eq!(a.try_round(), Err(Failure::Sync(SyncError::Transient)));
            let replacement: String = std::iter::repeat_n('Z', 2000).collect();
            a.edit(id, |e| e.splice(1000, 2000, &replacement));
            if held {
                server.0.lock().unwrap().set_media_quota(owner(), 64 * 1024);
                a.attach(id, &file(100_000, 10));
            }
            let s = a.round();
            assert_eq!(
                (s.needs_review, s.notices, s.pending_dependencies),
                (false, 0, false),
                "{held}: {s:?}"
            );
            if held {
                server.0.lock().unwrap().set_media_quota(owner(), 1 << 30);
                assert_eq!(a.round().held, 0);
            }
            b.round();
            assert!(b.text(id).unwrap().contains(&replacement), "{held}");
            assert_eq!(a.text(id), b.text(id));
            assert_eq!(
                (a.docs().len(), b.docs().len()),
                (1, 1),
                "a conflict copy was made"
            );
        }
    }

    /// Н20 (CONF-06): a review stops the pull on its first page. The record in
    /// the trash was restored by another device on a later page, so the 30-day
    /// purge waits for a complete pull instead of deleting it for everyone.
    #[test]
    fn the_30_day_purge_waits_for_a_complete_pull_conf06() {
        let server = Shared::new();
        let (mut a, mut b) = (dev(&server), dev(&server));
        let blocker = a.add("blocker");
        let id = a.add("restored elsewhere");
        let now = a.now;
        a.edit(id, |e| e.mark_deleted(now));
        a.round();
        b.round();
        a.edit(blocker, |e| e.set_tag("offline-tag", true));
        b.forget(blocker);
        b.round();
        for _ in 0..130 {
            b.add("page filler");
        }
        b.round();
        b.edit(id, |e| e.restore());
        b.append(id, " RESTORED-B");
        b.round();
        a.now += 31 * DAY;
        let s = a.round();
        assert!(s.needs_review, "the pull stopped before the restore");
        assert_eq!((s.purged, s.pushed), (0, 0));
        assert!(retained(&server, id).iter().all(|(k, _)| *k != Kind::Purge));
        b.round();
        assert_eq!(b.text(id).as_deref(), Some("restored elsewhere RESTORED-B"));
    }

    /// Н21 (CONF-06): the own forget epoch was stored with a lost answer; the
    /// record was then restored and deleted again. The 30 days count from the
    /// last deletion, also after the epoch is installed.
    #[test]
    fn a_repeated_deletion_keeps_its_30_days_after_the_own_epoch_conf06() {
        let server = Shared::new();
        let mut a = dev_via(&server, |s| {
            LoseResponse(s, "/sync/v1/push", "\"kind\":\"epoch\"", 1)
        });
        let mut b = dev(&server);
        let id = a.add("deleted twice");
        let first = a.now;
        a.edit(id, |e| e.mark_deleted(first));
        a.round();
        b.round();
        a.forget(id);
        assert_eq!(a.try_round(), Err(Failure::Sync(SyncError::Transient)));
        a.now = first + 20 * DAY;
        a.edit(id, |e| e.restore());
        let again = a.now;
        a.edit(id, |e| e.mark_deleted(again));
        a.now = first + 31 * DAY;
        let s = a.round();
        assert_eq!((s.duplicates, s.purged, s.needs_review), (1, 0, false));
        b.now = a.now;
        b.round();
        assert!(a.text(id).is_some() && b.text(id).is_some());
        // Thirty days after the second deletion it goes.
        a.now = again + 30 * DAY;
        assert_eq!(a.round().purged, 1);
    }

    /// Н22 (CONF-10/CONF-12): a record whose first push got no answer is then
    /// held for a file over the quota and spends 30 days in the trash. Its
    /// sent item is settled, its purge marker is not held for the file, and
    /// the database is not taken for a restored copy.
    #[test]
    fn the_purge_of_a_held_record_with_an_unanswered_push_conf10() {
        let server = Shared::new();
        let mut a = dev_via(&server, |s| LoseResponse(s, "/sync/v1/push", "", 1));
        let id = a.add("unanswered create");
        assert_eq!(a.try_round(), Err(Failure::Sync(SyncError::Transient)));
        server.0.lock().unwrap().set_media_quota(owner(), 64 * 1024);
        a.attach(id, &file(100_000, 10));
        let now = a.now;
        a.edit(id, |e| e.mark_deleted(now));
        a.now += 31 * DAY;
        let s = a.round();
        assert_eq!((s.duplicates, s.purged, s.pushed, s.held), (1, 1, 1, 0));
        assert_eq!(
            retained(&server, id)
                .iter()
                .map(|(k, _)| *k)
                .collect::<Vec<_>>(),
            [Kind::Purge]
        );
        assert_eq!(a.round().pushed, 0);
    }

    /// Н23 (CONF-10): an older copy of the database with a record 30 days in
    /// the trash. The purge marker this round would store must not hide that
    /// the server holds more from this device than the copy knows.
    #[test]
    fn the_30_day_purge_does_not_hide_a_restored_copy_conf10() {
        let server = Shared::new();
        let mut a = dev(&server);
        let id = a.add("trash");
        let now = a.now;
        a.edit(id, |e| e.mark_deleted(now));
        a.round();
        let backup = a.base.join("backup");
        copy_dir(&a.db, &backup);
        a.add("written after the backup");
        a.round();
        let device = a.client.device();
        a.store = SyncStore::new(
            Store::open(
                &backup,
                &[4; 32],
                owner(),
                device,
                [3; 32],
                crate::profile::BUDGET,
            )
            .unwrap(),
        )
        .unwrap();
        a.db = backup;
        a.now += 31 * DAY;
        assert_eq!(a.try_round(), Err(Failure::RestoreRequired));
        assert!(retained(&server, id).iter().all(|(k, _)| *k != Kind::Purge));
    }

    /// CONF-10 boundary: a record is stored without a seen answer, then purged
    /// (or its history forgotten) by another device before this one sends it
    /// again. The server no longer holds the item, yet counts its seq
    /// as this device's: no false `E_RESTORE_REQUIRED`.
    #[test]
    fn an_unanswered_item_deleted_elsewhere_is_no_restored_copy_conf10() {
        for forget in [false, true] {
            let server = Shared::new();
            let mut a = dev_via(&server, |s| LoseResponse(s, "/sync/v1/push", "", 1));
            let mut b = dev(&server);
            let id = a.add("record");
            assert_eq!(a.try_round(), Err(Failure::Sync(SyncError::Transient)));
            b.round();
            if forget {
                b.forget(id);
            } else {
                b.purge_record(id);
            }
            b.round();
            for _ in 0..3 {
                let r = a.try_round();
                assert!(r.is_ok(), "forget={forget}: {r:?}");
            }
            a.add("still writes");
            assert_eq!(a.round().pushed, 1);
        }
    }

    /// CONF-10 boundary: a record is stored without a seen answer and this
    /// device then forgets its history or purges it, which drops the queued
    /// item: no false `E_RESTORE_REQUIRED` in this round or the next ones.
    #[test]
    fn an_unanswered_item_dropped_here_is_no_restored_copy_conf10() {
        for forget in [false, true] {
            let server = Shared::new();
            let mut a = dev_via(&server, |s| LoseResponse(s, "/sync/v1/push", "", 1));
            let id = a.add("record");
            a.add("another record");
            assert_eq!(a.try_round(), Err(Failure::Sync(SyncError::Transient)));
            if forget {
                a.forget(id);
            } else {
                a.purge_record(id);
            }
            for _ in 0..3 {
                let r = a.try_round();
                assert!(r.is_ok(), "forget={forget}: {r:?}");
            }
        }
    }

    /// Н24 (CONF-10/CONF-06): a record stored without a seen answer is purged
    /// here (which drops the unanswered item) and on another device, whose
    /// marker comes first. This device's marker is refused and the queue is
    /// empty while the server still counts the lost item as its own: it is no
    /// restored copy, and it syncs on.
    #[test]
    fn a_refused_purge_after_an_unanswered_push_is_no_restored_copy_conf10() {
        let server = Shared::new();
        let mut a = dev_via(&server, |s| LoseResponse(s, "/sync/v1/push", "", 1));
        let mut b = dev(&server);
        let id = a.add("record");
        assert_eq!(a.try_round(), Err(Failure::Sync(SyncError::Transient)));
        b.round();
        a.purge_record(id);
        b.purge_record(id);
        b.round();
        let s = a.round();
        assert_eq!((s.rejected, s.held), (1, 0), "{s:?}");
        a.round();
        assert_eq!(a.text(id), None);
        let other = a.add("unrelated record");
        assert_eq!(a.round().pushed, 1);
        b.round();
        assert_eq!(b.text(other).as_deref(), Some("unrelated record"));
        // The check is whole again: an older copy of this database is caught.
        let backup = a.base.join("backup");
        copy_dir(&a.db, &backup);
        a.add("written after the backup");
        a.round();
        let device = a.client.device();
        a.store = SyncStore::new(
            Store::open(
                &backup,
                &[4; 32],
                owner(),
                device,
                [3; 32],
                crate::profile::BUDGET,
            )
            .unwrap(),
        )
        .unwrap();
        a.db = backup;
        assert_eq!(a.try_round(), Err(Failure::RestoreRequired));
    }
}
