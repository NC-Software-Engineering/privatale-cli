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
//! (CONF-13); new items always use the newest version.
use crate::keyring::{self, KeyError, Ring};
use crate::sync_v1::client::{Client, Exchange, PushStatus, SyncError};
use privatale_core::{
    blob_v1,
    documents::PurgeEligibility,
    native_store::{
        ApplyResult, Delivery, Error as StoreError, LockedMailbox, MAX_LARGE_ITEM_BODY,
        MailboxTransport, ResetResult, SyncStore, large_join, large_parts,
    },
};
use serde::Serialize;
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
fn batches(
    items: &[privatale_core::native_store::EncryptedItem],
) -> Vec<&[privatale_core::native_store::EncryptedItem]> {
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
    pub pushed: u64,
    pub duplicates: u64,
    /// Items the server refused (purged document, stale epoch, ...). They stay
    /// in the outbox; the next pull converts them (rebase or conflict copy).
    pub rejected: u64,
    pub received: u64,
    pub applied: u64,
    pub quarantined: u64,
    pub resets: u64,
    /// Snapshots uploaded by this round (STO-05).
    pub compacted: u64,
    /// Records purged by this round after 30 days in the trash (CONF-06).
    pub purged: u64,
    pub needs_review: bool,
    pub notices: u64,
    pub cursor: u64,
    pub pending_dependencies: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Sync(SyncError),
    Store,
    Crypto,
    /// An item needs an AMK version with no envelope for this device.
    MissingKey,
    /// The server saw later items from this device than its local state
    /// knows: a restored or cloned database (CONF-10).
    RestoreRequired,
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

    fn push(&mut self, s: &mut Summary) -> Result<(), Failure> {
        let outbox = store_err(LockedMailbox::open(self.dir, self.owner).and_then(|m| m.outbox()))?;
        for batch in batches(&outbox) {
            for item in batch {
                self.upload(&item.ciphertext)?;
            }
            let (outcomes, _) = self.client.push(batch)?;
            let mut stop = false;
            for o in outcomes {
                match (o.status, o.seq) {
                    (PushStatus::Stored, Some(seq)) | (PushStatus::Duplicate, Some(seq)) => {
                        if o.status == PushStatus::Stored {
                            s.pushed += 1;
                        } else {
                            s.duplicates += 1;
                        }
                        store_err(self.store.acknowledge(o.item_id, seq))?;
                    }
                    (PushStatus::NotProcessed, _) => stop = true,
                    _ => {
                        s.rejected += 1;
                        stop = true;
                    }
                }
            }
            if stop {
                break;
            }
        }
        Ok(())
    }

    /// Full sync from the server checkpoint. False: review is needed first.
    fn reset(&mut self, s: &mut Summary) -> Result<bool, Failure> {
        let cp = self.client.checkpoint()?;
        s.resets += 1;
        if cp.covers < store_err(self.store.cursor())? {
            // Inactivity expiry (SYNC-08) with a cursor already past `covers`:
            // nothing after the cursor was removed, so the local state is the
            // full sync result; the server has now seen the device again.
            return Ok(true);
        }
        let mut items = Vec::new();
        let mut snapshots = cp.snapshots;
        snapshots.sort_by_key(|d| d.seq);
        for mut d in snapshots {
            self.materialize(&mut d)?;
            items.push(d.item);
        }
        let open = |e: &mut Self| {
            let (amk, v) = e.current();
            e.store
                .open_checkpoint(cp.covers, &items, &amk, v, cp.purged.clone())
        };
        let checkpoint = match open(self) {
            Err(StoreError::MissingKey) if self.fetch_keys()? => store_err(open(self))?,
            other => store_err(other)?,
        };
        let (amk, v) = self.current();
        if store_err(
            self.store
                .install_checkpoint(&checkpoint, &amk, v, self.now),
        )? == ResetResult::NeedsReview
        {
            s.needs_review = true;
            return Ok(false);
        }
        Ok(true)
    }

    /// Apply received items in sequence; skip only numbers the pages attested
    /// empty. False: stopped on missing dependencies or a needed review.
    fn drain(&mut self, through: u64, s: &mut Summary) -> Result<bool, Failure> {
        loop {
            let (amk, v) = self.current();
            let next = match self.store.apply_next_at(&amk, v, self.now) {
                Err(StoreError::MissingKey) => match self.fetch_keys() {
                    Ok(true) => continue,
                    Ok(false) => return Err(Failure::MissingKey),
                    // KEY-03: this device's envelope for the version failed
                    // verification, so the item can never be opened
                    // authentically; keep it aside and move on.
                    Err(Failure::Crypto) => {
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
                ApplyResult::PendingDependencies => {
                    s.pending_dependencies = true;
                    return Ok(false);
                }
                ApplyResult::NeedsReview(_) => {
                    s.needs_review = true;
                    return Ok(false);
                }
                ApplyResult::Gap => {
                    let before = store_err(self.store.cursor())?;
                    if store_err(self.store.skip_empty(through))? == before {
                        return Ok(true);
                    }
                }
            }
        }
    }

    fn pull(&mut self, s: &mut Summary) -> Result<(), Failure> {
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
                    if !self.reset(s)? {
                        return Ok(());
                    }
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
            if cursor > 0 && cursor < page.head_seq {
                self.client.ack(cursor)?;
            }
            if !page.more || s.needs_review {
                return Ok(());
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
                    store_err(self.store.record_own_seq(seq))?;
                    s.compacted += 1;
                }
                // The next pull brings the purge marker or the new epoch.
                Err(SyncError::DocPurged | SyncError::StaleEpoch) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// CONF-06: purge every record that has been in the trash for 30 days.
    /// Its purge marker then syncs like any other item.
    fn purge_expired(&mut self, s: &mut Summary) -> Result<(), Failure> {
        for id in store_err(self.store.document_ids(MAX_DOCUMENTS))? {
            let Some(d) = store_err(self.store.load(id))? else {
                continue;
            };
            if !matches!(
                d.entry.purge_eligibility(self.now, false),
                Ok(PurgeEligibility::Ready(_))
            ) {
                continue;
            }
            let (amk, v) = self.current();
            store_err(self.store.purge(id, d.revision, &amk, v, self.now))?;
            s.purged += 1;
        }
        Ok(())
    }

    /// CONF-10: with nothing left to send, every item the server holds from
    /// this device was acknowledged here. A higher `pushedSeq` means this
    /// database is an older copy (a restore or a clone): the store refuses to
    /// write until it is restored with a new peer identity.
    fn verify_progress(&mut self) -> Result<(), Failure> {
        let outbox = store_err(LockedMailbox::open(self.dir, self.owner).and_then(|m| m.outbox()))?;
        if !outbox.is_empty() {
            return Ok(());
        }
        let me = crate::sync_v1::wire::uuid_string(&self.client.device());
        let d = self
            .client
            .devices()?
            .into_iter()
            .find(|d| d.device_id == me)
            .ok_or(Failure::Sync(SyncError::Protocol))?;
        store_err(self.store.verify_device_progress(d.pushed_seq))
    }

    /// Push, pull, compact, then push again so work produced by the pull
    /// (rebased edits, conflict copies) is not left behind.
    pub fn round(&mut self) -> Result<Summary, Failure> {
        self.ring
            .install(self.store, self.amk)
            .map_err(|_| Failure::Store)?;
        let mut s = Summary::default();
        if self.purge_trash {
            self.purge_expired(&mut s)?;
        }
        self.push(&mut s)?;
        self.pull(&mut s)?;
        if !s.needs_review {
            self.compact(&mut s)?;
        }
        self.push(&mut s)?;
        self.verify_progress()?;
        s.notices = store_err(self.store.notices())?.len() as u64;
        s.cursor = store_err(self.store.cursor())?;
        Ok(s)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::sync_v1::{client::Shared, conformance::owner_bytes, server::DAY};
    use privatale_core::{
        documents::{DocumentId, Entry},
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
            }
            .push(&mut s)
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
        // cannot read version-2 items and says so instead of guessing.
        assert_eq!(joiner.try_round(), Err(Failure::MissingKey));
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
}
