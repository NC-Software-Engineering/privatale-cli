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
use crate::sync_v1::client::{Client, Exchange, PushStatus, SyncError};
use privatale_core::native_store::{
    ApplyResult, Checkpoint, LockedMailbox, MailboxTransport, ResetResult, SyncStore,
};
use serde::Serialize;
use std::path::Path;

const PUSH_BATCH: usize = 32;
const PULL_LIMIT: u32 = 128;
const MAX_PAGES: usize = 10_000;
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
}

impl From<SyncError> for Failure {
    fn from(e: SyncError) -> Self {
        Failure::Sync(e)
    }
}

fn store_err<T>(r: Result<T, privatale_core::native_store::Error>) -> Result<T, Failure> {
    r.map_err(|e| match e {
        privatale_core::native_store::Error::Crypto => Failure::Crypto,
        _ => Failure::Store,
    })
}

pub struct Engine<'a, E: Exchange> {
    pub dir: &'a Path,
    pub owner: [u8; 16],
    pub store: &'a mut SyncStore,
    pub amk: &'a [u8; 32],
    pub client: &'a mut Client<E>,
    pub now: u64,
}

impl<E: Exchange> Engine<'_, E> {
    fn push(&mut self, s: &mut Summary) -> Result<(), Failure> {
        let outbox = store_err(LockedMailbox::open(self.dir, self.owner).and_then(|m| m.outbox()))?;
        for batch in outbox.chunks(PUSH_BATCH) {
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
        let items: Vec<_> = cp.snapshots.into_iter().map(|d| d.item).collect();
        let checkpoint = store_err(Checkpoint::open(
            self.owner, cp.covers, &items, self.amk, 1, cp.purged,
        ))?;
        if store_err(
            self.store
                .install_checkpoint(&checkpoint, self.amk, 1, self.now),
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
            match store_err(self.store.apply_next_at(self.amk, 1, self.now))? {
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
            for d in &page.deliveries {
                if store_err(transport.receive(d))? {
                    s.received += 1;
                }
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
            let Some(item) = store_err(self.store.compaction_snapshot(id, self.amk, 1))? else {
                continue;
            };
            match self.client.snapshot(&item) {
                Ok(_) => s.compacted += 1,
                // The next pull brings the purge marker or the new epoch.
                Err(SyncError::DocPurged | SyncError::StaleEpoch) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// Push, pull, compact, then push again so work produced by the pull
    /// (rebased edits, conflict copies) is not left behind.
    pub fn round(&mut self) -> Result<Summary, Failure> {
        let mut s = Summary::default();
        self.push(&mut s)?;
        self.pull(&mut s)?;
        if !s.needs_review {
            self.compact(&mut s)?;
        }
        self.push(&mut s)?;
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
    struct Dev {
        base: PathBuf,
        store: SyncStore,
        client: Client<Shared>,
    }
    impl Drop for Dev {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }
    fn dev(server: &Shared) -> Dev {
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
        let client = Client::new(server.clone(), Zeroizing::new(token), device, owner());
        Dev {
            base,
            store,
            client,
        }
    }
    impl Dev {
        fn round(&mut self) -> Summary {
            Engine {
                dir: &self.base.join("db"),
                owner: owner(),
                store: &mut self.store,
                amk: &AMK,
                client: &mut self.client,
                now: 1_000,
            }
            .round()
            .unwrap()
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
            self.store.local_commit(&e, None, &AMK, 1).unwrap();
            id
        }
        fn text(&self, id: DocumentId) -> Option<String> {
            self.store.load(id).unwrap().map(|d| d.entry.markdown())
        }
        fn append(&mut self, id: DocumentId, text: &str) {
            let mut d = self.store.load(id).unwrap().unwrap();
            let at = d.entry.markdown().chars().count();
            d.entry.splice(at, 0, text).unwrap();
            self.store
                .local_commit(&d.entry, Some(d.revision), &AMK, 1)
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
}
