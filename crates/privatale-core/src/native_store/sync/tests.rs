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
use super::*;
use crate::documents::TextEdit;
use std::{
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
const O: [u8; 16] = [1; 16];
const D: [u8; 16] = [2; 16];
const M: [u8; 32] = [3; 32];
const K: [u8; 32] = [4; 32];
const A: [u8; 32] = [5; 32];
const ID: [u8; 16] = [6; 16];
fn budget() -> Budget {
    Budget {
        encoded_bytes: 1_000_000,
        text_bytes: 100_000,
    }
}
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let mut n = [0; 16];
        getrandom::fill(&mut n).unwrap();
        let p = std::env::temp_dir().join(format!("privatale-sync-{:x}", u128::from_be_bytes(n)));
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> PathBuf {
        self.0.join("db")
    }
    fn create(&self) -> SyncStore {
        SyncStore::new(Store::create(&self.path(), &K, O, D, M, budget()).unwrap()).unwrap()
    }
    fn open(&self) -> SyncStore {
        SyncStore::new(Store::open(&self.path(), &K, O, D, M, budget()).unwrap()).unwrap()
    }
    fn transport(&self) -> MailboxTransport {
        MailboxTransport::open(&self.path(), O).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn doc(s: &SyncStore) -> Entry {
    Entry::create(ID, 1, s.replica(), budget(), 1, "2026-11-12", "SECRET").unwrap()
}
fn remote(e: &Entry) -> Entry {
    Entry::from_snapshot(
        &e.snapshot().unwrap(),
        Replica {
            device_id: [8; 16],
            peer_id: 777,
        },
        budget(),
    )
    .unwrap()
}
fn delivery(p: &Packet, seq: u64) -> Delivery {
    let c = sync_item_v1::Context {
        owner_id: O,
        doc_id: p.doc_id,
        item_id: [seq as u8; 16],
        device_id: [8; 16],
        key_version: 1,
        kind: sync_item_v1::Kind::Change,
        epoch: p.epoch,
        covers_up_to_seq: None,
    };
    Delivery {
        seq,
        item: EncryptedItem {
            ciphertext: sync_item_v1::seal(&A, &c, &p.bytes).unwrap(),
            context: c,
        },
    }
}
fn bootstrap(f: &Fixture, s: &mut SyncStore) -> Entry {
    let e = doc(s);
    let c = s.local_commit(&e, None, &A, 1).unwrap();
    let i = LockedMailbox::open(&f.path(), O)
        .unwrap()
        .outbox()
        .unwrap()
        .remove(0);
    f.transport()
        .receive(&Delivery { seq: 1, item: i })
        .unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Applied(1));
    s.acknowledge(c.item_id, 1).unwrap();
    s.load(ID).unwrap().unwrap().entry
}
#[test]
fn locked_inbox_gap_replay_authentication_and_contiguous_cursor_survive_reopen() {
    let f = Fixture::new();
    let s = f.create();
    let e = doc(&s);
    drop(s);
    let mut r = remote(&e);
    r.splice(0, 0, "R").unwrap();
    let first = delivery(&e.snapshot().unwrap(), 1);
    let second = delivery(&r.snapshot().unwrap(), 2);
    let mut t = f.transport();
    assert!(t.receive(&second).unwrap());
    assert!(!t.receive(&second).unwrap());
    drop(t);
    let mut s = f.open();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Gap);
    assert_eq!(s.cursor().unwrap(), 0);
    f.transport().receive(&first).unwrap();
    // KEY-03 (P4.5): an item that does not authenticate (here: opened with the
    // wrong key) is kept whole in the unverified quarantine, with a notice, and
    // the queue moves on instead of stopping every later item.
    assert_eq!(
        s.apply_next(&[0; 32], 1).unwrap(),
        ApplyResult::Quarantined(1)
    );
    assert_eq!(f.transport().pending().unwrap(), 1);
    assert_eq!(s.cursor().unwrap(), 1);
    let kept = s.unverified().unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(
        fingerprint(&kept[0]).unwrap(),
        fingerprint(&first.item).unwrap()
    );
    assert_eq!(
        s.notices().unwrap().last().unwrap().reason,
        Some(RecoveryReason::Unverified)
    );
    drop(s);
    let mut s = f.open();
    assert_eq!(s.unverified().unwrap().len(), 1, "kept across reopen");
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Applied(2));
    assert_eq!(s.load(ID).unwrap().unwrap().entry.markdown(), r.markdown());
    assert!(!f.transport().receive(&first).unwrap());
    let mut bad = first.clone();
    bad.item.context.doc_id = [99; 16];
    assert!(f.transport().receive(&bad).is_err());
    assert_eq!(s.cursor().unwrap(), 2);
    let mailbox = fs::read(f.path().join("mailbox.db")).unwrap();
    assert!(!mailbox.windows(b"SECRET".len()).any(|w| w == b"SECRET"));
}
#[test]
fn causal_dependency_arriving_at_later_seq_does_not_deadlock_or_skip_other_docs() {
    let f = Fixture::new();
    let mut s = f.create();
    let mut e = doc(&s);
    let first = e.snapshot().unwrap();
    let v = e.version();
    e.splice(0, 0, "later").unwrap();
    let delta = e.changes_since(&v).unwrap();
    f.transport().receive(&delivery(&delta, 1)).unwrap();
    // The change is kept apart and the cursor passes it.
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Waiting(1));
    assert_eq!((s.cursor().unwrap(), s.waiting_items().unwrap()), (1, 1));
    assert!(s.load(ID).unwrap().is_none());
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Gap);
    // Another document is applied while it waits.
    let other =
        Entry::create([42; 16], 1, s.replica(), budget(), 1, "2026-11-12", "other").unwrap();
    f.transport()
        .receive(&delivery(&other.snapshot().unwrap(), 2))
        .unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Applied(2));
    assert!(s.load([42; 16]).unwrap().is_some());
    assert_eq!(s.waiting_items().unwrap(), 1);
    // What it depends on arrives later: both are in.
    f.transport().receive(&delivery(&first, 3)).unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Applied(3));
    assert_eq!((s.cursor().unwrap(), s.waiting_items().unwrap()), (3, 0));
    assert_eq!(s.load(ID).unwrap().unwrap().entry.markdown(), e.markdown());
    drop(s);
    assert_eq!(f.open().waiting_items().unwrap(), 0);
}
#[test]
fn ack_order_never_manufactures_a_checkpoint_or_loses_local_edits() {
    let f = Fixture::new();
    let mut s = f.create();
    let mut e = doc(&s);
    let first = s.local_commit(&e, None, &A, 1).unwrap();
    let mut r = remote(&e);
    r.splice(0, 6, "safe").unwrap();
    let packet = r.forget_history().unwrap();
    e.splice(0, 0, "unacked").unwrap();
    let second = s.local_commit(&e, Some(first.revision), &A, 1).unwrap();
    s.acknowledge(second.item_id, 2).unwrap();
    let c = Checkpoint {
        owner: O,
        covers: 2,
        snapshots: vec![packet],
        purged: vec![],
    };
    assert_eq!(
        s.install_checkpoint(&c, &A, 1, 9).unwrap(),
        ResetResult::NeedsReview
    );
    assert_eq!(s.cursor().unwrap(), 0);
    assert_eq!(s.load(ID).unwrap().unwrap().entry.markdown(), e.markdown());
    s.acknowledge(first.item_id, 1).unwrap();
    assert_eq!(
        s.install_checkpoint(&c, &A, 1, 9).unwrap(),
        ResetResult::Installed
    );
    assert_eq!(s.load(ID).unwrap().unwrap().entry.markdown(), "safe");
    assert_eq!(s.verify_device_progress(2), Ok(()));
    assert_eq!(s.verify_device_progress(3), Err(Error::RestoreRequired));
}
#[test]
fn epoch_reset_copy_notice_quarantine_cursor_and_retirement_are_durable() {
    let f = Fixture::new();
    let mut s = f.create();
    let mut e = bootstrap(&f, &mut s);
    let mut r = remote(&e);
    let old_packet = e.snapshot().unwrap();
    e.splice(0, 0, "left").unwrap();
    e.splice(e.markdown().chars().count(), 0, "right").unwrap();
    let rev = s.load(ID).unwrap().unwrap().revision;
    s.local_commit(&e, Some(rev), &A, 1).unwrap();
    r.splice(0, 6, "safe").unwrap();
    let c = Checkpoint {
        owner: O,
        covers: 4,
        snapshots: vec![r.forget_history().unwrap()],
        purged: vec![],
    };
    assert_eq!(
        s.install_checkpoint(&c, &A, 1, 9).unwrap(),
        ResetResult::Installed
    );
    drop(s);
    let mut s = f.open();
    assert_eq!(s.cursor().unwrap(), 4);
    assert_eq!(s.load(ID).unwrap().unwrap().entry.markdown(), "safe");
    let n = s.notices().unwrap();
    assert_eq!(n.len(), 1);
    let copy = n[0].copy.unwrap();
    assert_eq!(s.load(copy).unwrap().unwrap().entry.markdown(), "leftright");
    assert!(!format!("{:?}", n).contains("SECRET"));
    assert_eq!(f.transport().quarantine_count().unwrap(), 1);
    // CONF-08: the superseded item keeps its routing only.
    assert!(
        f.transport()
            .quarantined()
            .unwrap()
            .iter()
            .all(|q| q.ciphertext.is_empty())
    );
    let before = LockedMailbox::open(&f.path(), O)
        .unwrap()
        .outbox()
        .unwrap()
        .len();
    assert_eq!(
        s.install_checkpoint(&c, &A, 1, 9).unwrap(),
        ResetResult::Installed
    );
    assert_eq!(s.notices().unwrap().len(), 1);
    assert_eq!(
        LockedMailbox::open(&f.path(), O)
            .unwrap()
            .outbox()
            .unwrap()
            .len(),
        before
    );
    f.transport().receive(&delivery(&old_packet, 5)).unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Quarantined(5));
    assert_eq!(s.load(ID).unwrap().unwrap().entry.markdown(), "safe");
    s.acknowledge_notice(n[0].token).unwrap();
    assert!(s.load(copy).unwrap().is_some());
    // Trusted purged checkpoint with no local differences retires the old id.
    let c = Checkpoint {
        owner: O,
        covers: 5,
        snapshots: vec![],
        purged: vec![ID],
    };
    assert_eq!(
        s.install_checkpoint(&c, &A, 1, 9).unwrap(),
        ResetResult::Installed
    );
    assert!(s.load(ID).unwrap().is_none());
    drop(s);
    let mut raw = Store::open(&f.path(), &K, O, D, M, budget()).unwrap();
    let current = Entry::from_snapshot(&old_packet, raw.replica(), budget()).unwrap();
    assert!(matches!(
        raw.commit(&current, None, &A, 1, 5),
        Err(Error::WrongEpoch)
    ));
    assert!(raw.load(ID).unwrap().is_none());
}
#[test]
fn checkpoint_omission_keeps_known_docs_and_raw_store_cannot_jump_cursor() {
    let f = Fixture::new();
    let mut s = f.create();
    let e = bootstrap(&f, &mut s);
    let old = s.load(ID).unwrap().unwrap().revision;
    // sync-v1 §5.3: an omitted document has no current-epoch snapshot, so all
    // of its retained items follow `covers`. Its local state is kept, not lost.
    assert_eq!(
        s.install_checkpoint(
            &Checkpoint {
                owner: O,
                covers: 99,
                snapshots: vec![],
                purged: vec![]
            },
            &A,
            1,
            1
        )
        .unwrap(),
        ResetResult::Installed
    );
    assert_eq!(s.cursor().unwrap(), 99);
    let kept = s.load(ID).unwrap().unwrap();
    assert_eq!(kept.entry.markdown(), e.markdown());
    assert_eq!(kept.revision, old);
    let mut raw = Store::open(&f.path(), &K, O, D, M, budget()).unwrap();
    assert!(matches!(
        raw.commit(&e, Some(old), &A, 1, 199),
        Err(Error::InvalidSequence)
    ));
    let mut restored =
        SyncStore::new(Store::restore(&f.path(), &K, O, D, [55; 32], budget()).unwrap()).unwrap();
    assert_ne!(restored.replica().peer_id, s.replica().peer_id);
    assert!(matches!(
        s.acknowledge([9; 16], 1),
        Err(Error::RestoreRequired)
    ));
    let mut d = restored.load(ID).unwrap().unwrap().entry;
    d.splice(0, 0, "new peer").unwrap();
    restored.local_commit(&d, Some(old), &A, 1).unwrap();
}
#[test]
fn relay_retry_snapshot_coverage_and_cursor_expired_are_deterministic() {
    let f = Fixture::new();
    let s = f.create();
    let e = doc(&s);
    let item = delivery(&e.snapshot().unwrap(), 1).item;
    let mut r = MemoryRelay::new(O);
    assert_eq!(r.push(item.clone()).unwrap(), 1);
    assert_eq!(r.push(item.clone()).unwrap(), 1);
    let mut wrong = item.clone();
    wrong.ciphertext[40] ^= 1;
    assert!(r.push(wrong).is_err());
    for (id, covers) in [(2, 1), (3, 0), (4, 1)] {
        let mut c = item.context.clone();
        c.item_id = [id; 16];
        c.kind = sync_item_v1::Kind::Snapshot;
        c.covers_up_to_seq = Some(covers);
        let ciphertext = sync_item_v1::seal(&A, &c, &e.snapshot().unwrap().bytes).unwrap();
        r.push(EncryptedItem {
            context: c,
            ciphertext,
        })
        .unwrap();
    }
    assert_eq!(r.latest_snapshot_seq(ID), Some(2));
    assert_eq!(r.pull(0).unwrap().len(), 4);
    r.compact_through(2).unwrap();
    assert!(r.pull(1).is_err());
    assert_eq!(r.pull(2).unwrap().len(), 2);
}
#[test]
fn crash_child_helper() {
    let Ok(root) = std::env::var("PT_SYNC_CRASH") else {
        return;
    };
    let phase: u8 = std::env::var("PT_SYNC_PHASE").unwrap().parse().unwrap();
    let mode = std::env::var("PT_SYNC_MODE").unwrap();
    let root = PathBuf::from(root);
    let mut s =
        SyncStore::new(Store::open(&root.join("db"), &K, O, D, M, budget()).unwrap()).unwrap();
    let hook = |stage| {
        if stage == phase {
            fs::write(root.join("ready"), b"ready").unwrap();
            loop {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    };
    if mode == "apply" {
        s.apply_hook(&A, 1, None, hook).unwrap();
    } else if mode == "refuse" {
        let mailbox = LockedMailbox::open(&root.join("db"), O).unwrap();
        let item = mailbox.queued().unwrap()[0].item.context.item_id;
        s.refused_hook(item, Refusal::StaleEpoch, hook).unwrap();
    } else if mode == "review-accept" || mode == "review-copy" {
        let review = s.sync_review(ID).unwrap().unwrap();
        let choice = if mode == "review-copy" {
            SyncReviewChoice::KeepCopy(
                s.prepare_review_copy(review, 10, |_, _| panic!("no media"))
                    .unwrap(),
            )
        } else {
            SyncReviewChoice::AcceptRemote
        };
        s.resolve_review_hook(review, choice, (&A, 1), 10, hook)
            .unwrap();
    } else if matches!(mode.as_str(), "checkpoint-snapshot" | "checkpoint-purge") {
        let d = (mode == "checkpoint-snapshot").then(|| checkpoint_review_snapshot(&s));
        s.begin_checkpoint().unwrap();
        s.checkpoint_document_hook(3, d.as_ref(), ID, (&A, 1), 9, hook)
            .unwrap();
    } else if mode == "forget" {
        let revision = s.load(ID).unwrap().unwrap().revision;
        s.forget_hook(ID, revision, &A, 1, hook).unwrap();
    } else {
        let mut r = remote(&s.load(ID).unwrap().unwrap().entry);
        r.splice(0, r.markdown().chars().count(), "safe").unwrap();
        let p = r.forget_history().unwrap();
        s.reset_hook(
            &Checkpoint {
                owner: O,
                covers: 4,
                snapshots: vec![p],
                purged: vec![],
            },
            &A,
            1,
            9,
            hook,
        )
        .unwrap();
    }
    panic!("parent should kill child")
}
#[test]
fn actual_child_kills_leave_atomic_inbox_and_reset_outcomes() {
    for mode in ["apply", "reset", "forget"] {
        for phase in 1..=4 {
            let f = Fixture::new();
            let mut s = f.create();
            let mut e = bootstrap(&f, &mut s);
            if mode == "apply" {
                let mut r = remote(&e);
                r.splice(0, 6, "remote").unwrap();
                f.transport()
                    .receive(&delivery(&r.snapshot().unwrap(), 2))
                    .unwrap();
            } else {
                e.splice(6, 0, "LOCAL").unwrap();
                let rev = s.load(ID).unwrap().unwrap().revision;
                s.local_commit(&e, Some(rev), &A, 1).unwrap();
            }
            let covered = if mode == "reset" {
                Some(delivery(&e.snapshot().unwrap(), 2))
            } else {
                None
            };
            if let Some(ref d) = covered {
                f.transport().receive(d).unwrap();
            }
            drop(s);
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "native_store::sync::tests::crash_child_helper",
                    "--nocapture",
                ])
                .env("PT_SYNC_CRASH", &f.0)
                .env("PT_SYNC_PHASE", phase.to_string())
                .env("PT_SYNC_MODE", mode)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let start = Instant::now();
            while !f.0.join("ready").exists() {
                if let Some(exit) = child.try_wait().unwrap() {
                    panic!("child ended early {mode} {phase}: {exit}")
                }
                if start.elapsed() >= Duration::from_secs(20) {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!("child timed out {mode} {phase}");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            child.kill().unwrap();
            child.wait().unwrap();
            let s = f.open();
            if let Some(ref d) = covered {
                let mut transport = f.transport();
                assert!(!transport.receive(d).unwrap());
                let mut bad = d.clone();
                let end = bad.item.ciphertext.len() - 1;
                bad.item.ciphertext[end] ^= 1;
                assert_eq!(transport.receive(&bad), Err(Error::InvalidSequence));
                assert_eq!(transport.pending().unwrap(), if phase < 4 { 1 } else { 0 });
            }
            let entry = s.load(ID).unwrap().unwrap().entry;
            if phase < 4 {
                assert_eq!(s.cursor().unwrap(), 1);
                assert_eq!(entry.epoch(), 1);
                assert!(s.notices().unwrap().is_empty());
                assert_eq!(entry.markdown(), e.markdown());
            } else if mode == "apply" {
                assert_eq!(s.cursor().unwrap(), 2);
                assert_eq!(entry.markdown(), "remote");
                assert_eq!(f.transport().pending().unwrap(), 0);
            } else if mode == "forget" {
                assert_eq!(s.cursor().unwrap(), 1);
                assert_eq!(entry.epoch(), 2);
                assert_eq!(entry.markdown(), e.markdown());
                assert!(s.notices().unwrap().is_empty());
                assert_eq!(f.transport().quarantine_count().unwrap(), 1);
                // CONF-08: the superseded item keeps its routing only.
                assert!(
                    f.transport()
                        .quarantined()
                        .unwrap()
                        .iter()
                        .all(|q| q.ciphertext.is_empty())
                );
                let pending = LockedMailbox::open(&f.path(), O).unwrap().outbox().unwrap();
                assert_eq!(pending.len(), 1);
                assert_eq!(pending[0].context.kind, sync_item_v1::Kind::Epoch);
            } else {
                assert_eq!(s.cursor().unwrap(), 4);
                assert_eq!(entry.epoch(), 2);
                assert_eq!(entry.markdown(), "safe");
                assert_eq!(s.notices().unwrap().len(), 1);
                assert_eq!(f.transport().quarantine_count().unwrap(), 2);
            }
        }
    }
}

#[test]
fn epoch_outbox_and_quarantine_keep_authentic_routing_and_survive_retry() {
    let f = Fixture::new();
    let mut s = f.create();
    let mut e = bootstrap(&f, &mut s);
    let mut r = remote(&e);
    e.splice(0, 0, "local").unwrap();
    let rev = s.load(ID).unwrap().unwrap().revision;
    s.local_commit(&e, Some(rev), &A, 1).unwrap();
    let original = LockedMailbox::open(&f.path(), O)
        .unwrap()
        .outbox()
        .unwrap()
        .remove(0);
    r.splice(0, 6, "safe").unwrap();
    s.install_checkpoint(
        &Checkpoint {
            owner: O,
            covers: 3,
            snapshots: vec![r.forget_history().unwrap()],
            purged: vec![],
        },
        &A,
        1,
        8,
    )
    .unwrap();
    let q = f.transport().quarantined().unwrap();
    assert_eq!(q.len(), 1);
    // CONF-08 (P4.5): superseded work keeps its authentic routing, not its text.
    assert_eq!(
        format!("{:?}", q[0].context),
        format!("{:?}", original.context)
    );
    assert!(q[0].ciphertext.is_empty());
    let recovered = LockedMailbox::open(&f.path(), O).unwrap().outbox().unwrap();
    assert!(
        recovered
            .iter()
            .all(|x| x.context.kind == sync_item_v1::Kind::Change)
    );
    let revision = s.load(ID).unwrap().unwrap().revision;
    s.forget_history(ID, revision, &A, 1).unwrap();
    let pending = LockedMailbox::open(&f.path(), O).unwrap().outbox().unwrap();
    assert!(
        pending
            .iter()
            .any(|x| x.context.kind == sync_item_v1::Kind::Epoch)
    );
    for item in pending {
        assert!(sync_item_v1::open(&A, &item.context, &item.ciphertext).is_ok());
    }
}
#[test]
fn suspicion_is_durable_and_cannot_be_ignored_by_raw_or_sync_writers() {
    let f = Fixture::new();
    let mut s = f.create();
    let e = bootstrap(&f, &mut s);
    let rev = s.load(ID).unwrap().unwrap().revision;
    assert_eq!(s.verify_device_progress(2), Err(Error::RestoreRequired));
    assert!(matches!(
        s.local_commit(&e, Some(rev), &A, 1),
        Err(Error::RestoreRequired)
    ));
    drop(s);
    assert!(matches!(
        SyncStore::new(Store::open(&f.path(), &K, O, D, M, budget()).unwrap()),
        Err(Error::RestoreRequired)
    ));
    let mut raw = Store::open(&f.path(), &K, O, D, M, budget()).unwrap();
    assert!(matches!(
        raw.commit(&e, Some(rev), &A, 1, 1),
        Err(Error::RestoreRequired)
    ));
    drop(raw);
    let mut restored =
        SyncStore::new(Store::restore(&f.path(), &K, O, D, [11; 32], budget()).unwrap()).unwrap();
    let p = e.snapshot().unwrap();
    restored
        .install_checkpoint(
            &Checkpoint {
                owner: O,
                covers: 2,
                snapshots: vec![p],
                purged: vec![],
            },
            &A,
            1,
            9,
        )
        .unwrap();
    assert_eq!(restored.verify_device_progress(2), Ok(()));
    let d = restored.load(ID).unwrap().unwrap();
    restored
        .local_commit(&d.entry, Some(d.revision), &A, 1)
        .unwrap();
}
#[test]
fn legacy_pending_work_fails_closed_and_queued_checkpoint_omissions_are_quarantined() {
    let f = Fixture::new();
    let mut raw = Store::create(&f.path(), &K, O, D, M, budget()).unwrap();
    let e = Entry::create(ID, 1, raw.replica(), budget(), 1, "2026-11-12", "legacy").unwrap();
    raw.commit(&e, None, &A, 1, 0).unwrap();
    assert!(matches!(SyncStore::new(raw), Err(Error::RestoreRequired)));
    assert_eq!(
        LockedMailbox::open(&f.path(), O)
            .unwrap()
            .outbox()
            .unwrap()
            .len(),
        1
    );
    let f = Fixture::new();
    let mut s = f.create();
    let e = doc(&s);
    f.transport()
        .receive(&delivery(&e.snapshot().unwrap(), 1))
        .unwrap();
    // A queued item at or below `covers` of an omitted document was removed by
    // the server (e.g. an older epoch): it is quarantined, never applied.
    assert_eq!(
        s.install_checkpoint(
            &Checkpoint {
                owner: O,
                covers: 1,
                snapshots: vec![],
                purged: vec![]
            },
            &A,
            1,
            9
        )
        .unwrap(),
        ResetResult::Installed
    );
    assert_eq!(s.cursor().unwrap(), 1);
    assert_eq!(f.transport().pending().unwrap(), 0);
    assert_eq!(f.transport().quarantine_count().unwrap(), 1);
    // CONF-08: the superseded item keeps its routing only.
    assert!(
        f.transport()
            .quarantined()
            .unwrap()
            .iter()
            .all(|q| q.ciphertext.is_empty())
    );
    assert!(s.load(ID).unwrap().is_none());
}

fn push_outbox(f: &Fixture, s: &mut SyncStore, relay: &mut MemoryRelay) -> Vec<Delivery> {
    let mut out = Vec::new();
    for item in LockedMailbox::open(&f.path(), O).unwrap().outbox().unwrap() {
        let seq = relay.push(item.clone()).unwrap();
        assert_eq!(relay.push(item.clone()).unwrap(), seq);
        s.acknowledge(item.context.item_id, seq).unwrap();
        out.push(Delivery { seq, item });
    }
    out
}
#[test]
fn server_attested_empty_numbers_are_skipped_only_up_to_received_items() {
    let (fa, fb) = (Fixture::new(), Fixture::new());
    let mut a = fa.create();
    let mut b =
        SyncStore::new(Store::create(&fb.path(), &K, O, [7; 16], M, budget()).unwrap()).unwrap();
    let mut relay = MemoryRelay::new(O);
    let e = doc(&a);
    a.local_commit(&e, None, &A, 1).unwrap();
    let mut items = push_outbox(&fa, &mut a, &mut relay);
    for n in 0..2 {
        let mut d = a.load(ID).unwrap().unwrap();
        d.entry.splice(0, 0, &n.to_string()).unwrap();
        a.local_commit(&d.entry, Some(d.revision), &A, 1).unwrap();
        items.extend(push_outbox(&fa, &mut a, &mut relay));
    }
    assert_eq!(items.iter().map(|d| d.seq).collect::<Vec<_>>(), [1, 2, 3]);
    // The server compacts 2..3 under a snapshot at seq 4 that covers 3.
    let current = a.load(ID).unwrap().unwrap().entry;
    let packet = current.snapshot().unwrap();
    let context = sync_item_v1::Context {
        owner_id: O,
        doc_id: ID,
        item_id: [44; 16],
        device_id: D,
        key_version: 1,
        kind: sync_item_v1::Kind::Snapshot,
        epoch: packet.epoch,
        covers_up_to_seq: Some(3),
    };
    let snapshot = Delivery {
        seq: 4,
        item: EncryptedItem {
            ciphertext: sync_item_v1::seal(&A, &context, &packet.bytes).unwrap(),
            context,
        },
    };
    // Page (0, 6]: 1 and the snapshot are visible; 2..3 removed; 5..6 never assigned.
    fb.transport().receive(&items[0]).unwrap();
    fb.transport().receive(&snapshot).unwrap();
    assert_eq!(b.apply_next(&A, 1).unwrap(), ApplyResult::Applied(1));
    assert_eq!(b.apply_next(&A, 1).unwrap(), ApplyResult::Gap);
    assert_eq!(
        b.skip_empty(6).unwrap(),
        3,
        "must stop before the received item"
    );
    assert_eq!(b.apply_next(&A, 1).unwrap(), ApplyResult::Applied(4));
    assert_eq!(b.skip_empty(1).unwrap(), 4, "never moves backward");
    assert_eq!(b.skip_empty(6).unwrap(), 6);
    assert_eq!(b.cursor().unwrap(), 6);
    assert_eq!(
        b.load(ID).unwrap().unwrap().entry.markdown(),
        current.markdown()
    );
    assert_eq!(
        fb.transport().receive(&items[1]),
        Err(Error::InvalidSequence)
    );
    let late = Delivery {
        seq: 5,
        item: items[2].item.clone(),
    };
    assert_eq!(fb.transport().receive(&late), Err(Error::InvalidSequence));
    assert_eq!(
        fb.transport().receive(&snapshot),
        Ok(false),
        "retried handled item is idempotent"
    );
    assert_eq!(
        b.skip_empty(i64::MAX as u64 + 1),
        Err(Error::InvalidSequence)
    );
}
#[test]
fn three_durable_clients_relay_retry_reorder_restart_epoch_and_offline_copy_converge() {
    let fixtures = [Fixture::new(), Fixture::new(), Fixture::new()];
    let mut clients: Vec<_> = fixtures
        .iter()
        .enumerate()
        .map(|(i, f)| {
            SyncStore::new(Store::create(&f.path(), &K, O, [2 + i as u8; 16], M, budget()).unwrap())
                .unwrap()
        })
        .collect();
    let mut relay = MemoryRelay::new(O);
    let e = doc(&clients[0]);
    clients[0].local_commit(&e, None, &A, 1).unwrap();
    let first = push_outbox(&fixtures[0], &mut clients[0], &mut relay);
    for (f, s) in fixtures.iter().zip(clients.iter_mut()) {
        for d in &first {
            f.transport().receive(d).unwrap();
        }
        assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Applied(1));
    }
    let mut deliveries = Vec::new();
    for (i, s) in clients.iter_mut().enumerate() {
        let mut d = s.load(ID).unwrap().unwrap();
        d.entry
            .edit_at(if i == 0 { 9_000_000_000_000 } else { 0 }, |e| {
                e.splice(0, 0, ["A🦀", "B e\u{301}", "C💡"][i])?;
                e.set_tag("same", i == 2)
            })
            .unwrap();
        s.local_commit(&d.entry, Some(d.revision), &A, 1).unwrap();
    }
    for i in [2, 0, 1] {
        deliveries.extend(push_outbox(&fixtures[i], &mut clients[i], &mut relay));
    }
    for (f, s) in fixtures.iter().zip(clients.iter_mut()) {
        for d in deliveries.iter().rev() {
            f.transport().receive(d).unwrap();
            assert!(!f.transport().receive(d).unwrap());
        }
        for seq in 2..=4 {
            assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Applied(seq));
        }
    }
    let expected = clients[0].load(ID).unwrap().unwrap().entry.markdown();
    for s in &clients {
        assert_eq!(s.load(ID).unwrap().unwrap().entry.markdown(), expected);
        assert!(s.load(ID).unwrap().unwrap().entry.tags().unwrap()["same"]);
    }
    drop(clients.remove(1));
    clients.insert(
        1,
        SyncStore::new(Store::open(&fixtures[1].path(), &K, O, [3; 16], M, budget()).unwrap())
            .unwrap(),
    );
    let mut b = clients[1].load(ID).unwrap().unwrap();
    b.entry.edit_at(0, |e| e.splice(0, 0, "offline-B")).unwrap();
    clients[1]
        .local_commit(&b.entry, Some(b.revision), &A, 1)
        .unwrap();
    let mut a = clients[0].load(ID).unwrap().unwrap();
    let text = a.entry.markdown();
    let position = text[..text.find("SECRET").unwrap()].chars().count();
    a.entry.splice(position, 6, "[removed]").unwrap();
    clients[0]
        .local_commit(&a.entry, Some(a.revision), &A, 1)
        .unwrap();
    let revision = clients[0].load(ID).unwrap().unwrap().revision;
    let packet = clients[0].forget_history(ID, revision, &A, 1).unwrap();
    assert_eq!(packet.epoch, 2);
    let epochs = push_outbox(&fixtures[0], &mut clients[0], &mut relay);
    assert_eq!(epochs.len(), 1);
    assert_eq!(epochs[0].seq, 5);
    assert_eq!(epochs[0].item.context.kind, sync_item_v1::Kind::Epoch);
    let mut context = epochs[0].item.context.clone();
    context.kind = sync_item_v1::Kind::Snapshot;
    context.item_id = [90; 16];
    context.covers_up_to_seq = Some(5);
    let snapshot = EncryptedItem {
        ciphertext: sync_item_v1::seal(&A, &context, &packet.bytes).unwrap(),
        context,
    };
    let snapshot_seq = relay.push(snapshot.clone()).unwrap();
    assert_eq!(snapshot_seq, 6);
    assert_eq!(relay.latest_snapshot_seq(ID), Some(6));
    let checkpoint =
        Checkpoint::open(O, 5, std::slice::from_ref(&snapshot), &A, 1, vec![]).unwrap();
    for s in &mut clients {
        assert_eq!(
            s.install_checkpoint(&checkpoint, &A, 1, 999).unwrap(),
            ResetResult::Installed
        );
        assert!(
            !s.load(ID)
                .unwrap()
                .unwrap()
                .entry
                .markdown()
                .contains("SECRET")
        );
    }
    for (f, s) in fixtures.iter().zip(clients.iter_mut()) {
        f.transport()
            .receive(&Delivery {
                seq: snapshot_seq,
                item: snapshot.clone(),
            })
            .unwrap();
        assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Applied(6));
    }
    let notice = clients[1].notices().unwrap();
    assert_eq!(notice.len(), 1);
    let copy = notice[0].copy.unwrap();
    assert_eq!(
        clients[1].load(copy).unwrap().unwrap().entry.markdown(),
        "offline-B"
    );
    let copies = push_outbox(&fixtures[1], &mut clients[1], &mut relay);
    assert_eq!(copies.len(), 1);
    assert_eq!(copies[0].seq, 7);
    for (f, s) in fixtures.iter().zip(clients.iter_mut()) {
        f.transport().receive(&copies[0]).unwrap();
        assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Applied(7));
        assert_eq!(s.load(copy).unwrap().unwrap().entry.markdown(), "offline-B");
        assert_eq!(s.cursor().unwrap(), 7);
    }
}
#[test]
fn pending_review_notices_are_deduplicated_and_stale_ack_cannot_remove_a_new_one() {
    let f = Fixture::new();
    let mut s = f.create();
    let mut e = doc(&s);
    s.local_commit(&e, None, &A, 1).unwrap();
    let mut r = remote(&e);
    r.splice(0, 0, "remote").unwrap();
    let c = Checkpoint {
        owner: O,
        covers: 1,
        snapshots: vec![r.forget_history().unwrap()],
        purged: vec![],
    };
    for _ in 0..3 {
        assert_eq!(
            s.install_checkpoint(&c, &A, 1, 9).unwrap(),
            ResetResult::NeedsReview
        );
    }
    let n = s.notices().unwrap();
    assert_eq!(n.len(), 1);
    s.acknowledge_notice(n[0].token).unwrap();
    assert_eq!(
        s.install_checkpoint(&c, &A, 1, 9).unwrap(),
        ResetResult::NeedsReview
    );
    let newer = s.notices().unwrap();
    assert_eq!(newer.len(), 1);
    assert_ne!(newer[0].token, n[0].token);
    s.acknowledge_notice(n[0].token).unwrap();
    assert_eq!(s.notices().unwrap().len(), 1);
    assert_eq!(s.cursor().unwrap(), 0);
    e.splice(0, 0, "not dropped").unwrap();
}
#[test]
fn durable_notice_token_is_bound_to_the_store_generation() {
    let f = Fixture::new();
    let mut s = f.create();
    let e = doc(&s);
    s.local_commit(&e, None, &A, 1).unwrap();
    let mut r = remote(&e);
    r.splice(0, 0, "remote").unwrap();
    let c = Checkpoint {
        owner: O,
        covers: 1,
        snapshots: vec![r.forget_history().unwrap()],
        purged: vec![],
    };
    assert_eq!(
        s.install_checkpoint(&c, &A, 1, 9).unwrap(),
        ResetResult::NeedsReview
    );
    let old = s.notices().unwrap()[0].token;
    drop(s);
    let mut restored =
        SyncStore::new(Store::restore(&f.path(), &K, O, D, [12; 32], budget()).unwrap()).unwrap();
    assert_eq!(
        restored.acknowledge_notice(old),
        Err(Error::RestoreRequired)
    );
    let current = restored.notices().unwrap();
    assert_eq!(current.len(), 1);
    assert_ne!(current[0].token, old);
    restored.acknowledge_notice(current[0].token).unwrap();
    assert!(restored.notices().unwrap().is_empty());
}
#[test]
fn locked_queue_has_a_real_byte_cap_before_any_plaintext_apply() {
    let f = Fixture::new();
    let s = f.create();
    let e = doc(&s);
    let mut t = f.transport();
    let mut d = delivery(&e.snapshot().unwrap(), 1);
    d.item.ciphertext = vec![0; sync_item_v1::MAX_INLINE];
    d.item.ciphertext[..4].copy_from_slice(b"PTI1");
    let mut accepted = 0;
    for seq in 1..=(QUEUE_LIMIT as u64 + 1) {
        d.seq = seq;
        d.item.context.item_id = [0; 16];
        d.item.context.item_id[..8].copy_from_slice(&seq.to_be_bytes());
        match t.receive(&d) {
            Ok(true) => accepted += 1,
            Err(Error::QueueFull) => break,
            other => panic!("unexpected queue result {other:?}"),
        }
    }
    assert!(accepted > 0 && accepted <= QUEUE_LIMIT);
    assert!((accepted as usize) * sync_item_v1::MAX_INLINE <= QUEUE_BYTES as usize);
    assert_eq!(t.pending().unwrap(), accepted);
    assert_eq!(s.cursor().unwrap(), 0);
    assert!(s.load(ID).unwrap().is_none());
}
#[test]
fn checkpoint_coverage_and_owner_are_aead_bound_not_unverified_cursor_hints() {
    let f = Fixture::new();
    let mut s = f.create();
    let e = doc(&s);
    let p = e.snapshot().unwrap();
    let mut item = delivery(&p, 1).item;
    item.context.kind = sync_item_v1::Kind::Snapshot;
    item.context.covers_up_to_seq = Some(3);
    item.ciphertext = sync_item_v1::seal(&A, &item.context, &p.bytes).unwrap();
    assert!(matches!(
        Checkpoint::open(O, 4, &[item.clone()], &A, 1, vec![]),
        Err(Error::InvalidSequence)
    ));
    assert!(matches!(
        Checkpoint::open([99; 16], 3, &[item.clone()], &A, 1, vec![]),
        Err(Error::WrongOwner)
    ));
    let mut bad = item.clone();
    bad.context.covers_up_to_seq = Some(4);
    assert!(matches!(
        Checkpoint::open(O, 4, &[bad], &A, 1, vec![]),
        Err(Error::Crypto)
    ));
    let c = Checkpoint::open(O, 3, &[item], &A, 1, vec![]).unwrap();
    assert_eq!(c.covers(), 3);
    assert_eq!(
        s.install_checkpoint(&c, &A, 1, 9).unwrap(),
        ResetResult::Installed
    );
    assert_eq!(s.cursor().unwrap(), 3);
    assert_eq!(s.load(ID).unwrap().unwrap().entry.markdown(), "SECRET");
}

#[test]
fn a_waiting_change_applies_when_the_snapshot_it_needs_arrives() {
    let f = Fixture::new();
    let mut s = f.create();
    let mut e = doc(&s);
    let initial = e.snapshot().unwrap();
    let v = e.version();
    e.splice(0, 0, "later").unwrap();
    let delta = e.changes_since(&v).unwrap();
    f.transport().receive(&delivery(&delta, 1)).unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Waiting(1));
    let mut snapshot = delivery(&initial, 3);
    snapshot.item.context.kind = sync_item_v1::Kind::Snapshot;
    snapshot.item.context.covers_up_to_seq = Some(0);
    snapshot.item.ciphertext =
        sync_item_v1::seal(&A, &snapshot.item.context, &initial.bytes).unwrap();
    f.transport().receive(&snapshot).unwrap();
    // The snapshot is not applied out of turn; the cursor is where it was.
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Gap);
    assert_eq!(s.cursor().unwrap(), 1);
    assert_eq!(f.transport().pending().unwrap(), 1);
    let other =
        Entry::create([42; 16], 1, s.replica(), budget(), 1, "2026-11-12", "other").unwrap();
    f.transport()
        .receive(&delivery(&other.snapshot().unwrap(), 2))
        .unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Applied(2));
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Applied(3));
    assert_eq!(s.load(ID).unwrap().unwrap().entry.markdown(), e.markdown());
    assert_eq!(s.waiting_items().unwrap(), 0);
}
#[test]
fn review_checkpoint_keeps_observed_replay_fingerprints() {
    let f = Fixture::new();
    let mut s = f.create();
    let e = doc(&s);
    let p = e.snapshot().unwrap();
    let d = delivery(&p, 1);
    f.transport().receive(&d).unwrap();
    s.install_checkpoint(
        &Checkpoint {
            owner: O,
            covers: 2,
            snapshots: vec![p],
            purged: vec![],
        },
        &A,
        1,
        9,
    )
    .unwrap();
    drop(s);
    let s = f.open();
    let mut t = f.transport();
    assert!(!t.receive(&d).unwrap());
    let mut bad = d.clone();
    let end = bad.item.ciphertext.len() - 1;
    bad.item.ciphertext[end] ^= 1;
    assert_eq!(t.receive(&bad), Err(Error::InvalidSequence));
    bad = d.clone();
    bad.item.context.device_id = [99; 16];
    assert_eq!(t.receive(&bad), Err(Error::InvalidSequence));
    assert_eq!(s.cursor().unwrap(), 2);
    assert_eq!(t.pending().unwrap(), 0);
    assert_eq!(s.load(ID).unwrap().unwrap().entry.markdown(), "SECRET");
}
#[test]
fn review_unobserved_checkpoint_covered_delivery_is_not_a_proven_duplicate() {
    let f = Fixture::new();
    let mut s = f.create();
    let e = doc(&s);
    let p = e.snapshot().unwrap();
    let d = delivery(&p, 1);
    s.install_checkpoint(
        &Checkpoint {
            owner: O,
            covers: 2,
            snapshots: vec![p],
            purged: vec![],
        },
        &A,
        1,
        9,
    )
    .unwrap();
    assert_eq!(f.transport().receive(&d), Err(Error::InvalidSequence));
    assert_eq!(s.cursor().unwrap(), 2);
}
#[test]
fn review_purge_success_keeps_none_reason_and_real_deleted_target_stays_distinct() {
    for local in [false, true] {
        let f = Fixture::new();
        let mut s = f.create();
        let mut e = bootstrap(&f, &mut s);
        if local {
            e.splice(0, 0, "LOCAL").unwrap();
            let rev = s.load(ID).unwrap().unwrap().revision;
            s.local_commit(&e, Some(rev), &A, 1).unwrap();
        }
        assert_eq!(
            s.install_checkpoint(
                &Checkpoint {
                    owner: O,
                    covers: 1,
                    snapshots: vec![],
                    purged: vec![ID]
                },
                &A,
                1,
                9
            )
            .unwrap(),
            ResetResult::Installed
        );
        drop(s);
        let s = f.open();
        let n = s.notices().unwrap();
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].reason, None);
        assert!(s.load(ID).unwrap().is_none());
        if local {
            assert_eq!(
                s.load(n[0].copy.unwrap())
                    .unwrap()
                    .unwrap()
                    .entry
                    .markdown(),
                "LOCAL"
            );
        } else {
            assert!(n[0].copy.is_none());
        }
    }
    let f = Fixture::new();
    let mut s = f.create();
    let mut e = bootstrap(&f, &mut s);
    let mut r = remote(&e);
    e.splice(0, 0, "LOCAL").unwrap();
    let rev = s.load(ID).unwrap().unwrap().revision;
    s.local_commit(&e, Some(rev), &A, 1).unwrap();
    r.mark_deleted(100).unwrap();
    let p = r.forget_history().unwrap();
    s.install_checkpoint(
        &Checkpoint {
            owner: O,
            covers: 2,
            snapshots: vec![p],
            purged: vec![],
        },
        &A,
        1,
        9,
    )
    .unwrap();
    let n = s.notices().unwrap();
    assert_eq!(n[0].reason, Some(RecoveryReason::DeletedTarget));
    assert_eq!(
        s.load(n[0].copy.unwrap())
            .unwrap()
            .unwrap()
            .entry
            .markdown(),
        "LOCAL"
    );
}
/// Receive every relay item after the cursor; the page is attested complete
/// through `through` (missing numbers were removed by the server).
fn pull_from(f: &Fixture, s: &mut SyncStore, items: &[Delivery], through: u64) -> Vec<ApplyResult> {
    pull_keys(f, s, items, through, &A, 1).unwrap()
}
fn pull_keys(
    f: &Fixture,
    s: &mut SyncStore,
    items: &[Delivery],
    through: u64,
    amk: &[u8; 32],
    version: u32,
) -> Result<Vec<ApplyResult>, Error> {
    let mut t = f.transport();
    for d in items.iter().filter(|d| d.seq > s.cursor().unwrap()) {
        t.receive(d).unwrap();
    }
    drop(t);
    let mut out = Vec::new();
    loop {
        match s.apply_next_at(amk, version, 1_000)? {
            ApplyResult::Gap => {
                let before = s.cursor().unwrap();
                if s.skip_empty(through).unwrap() == before {
                    break;
                }
            }
            r @ (ApplyResult::PendingDependencies | ApplyResult::NeedsReview(_)) => {
                out.push(r);
                break;
            }
            r => out.push(r),
        }
    }
    Ok(out)
}
fn second(fb: &Fixture) -> SyncStore {
    SyncStore::new(Store::create(&fb.path(), &K, O, [7; 16], M, budget()).unwrap()).unwrap()
}
fn outbox(f: &Fixture) -> Vec<EncryptedItem> {
    LockedMailbox::open(&f.path(), O).unwrap().outbox().unwrap()
}
fn edit(s: &mut SyncStore, id: DocumentId, at: usize, text: &str) {
    let mut d = s.load(id).unwrap().unwrap();
    d.entry.splice(at, 0, text).unwrap();
    s.local_commit(&d.entry, Some(d.revision), &A, 1).unwrap();
}
#[test]
fn history_removal_discards_sealed_payloads_after_confirmation() {
    for purge in [false, true] {
        let (fa, fb) = (Fixture::new(), Fixture::new());
        let (mut a, mut b) = (fa.create(), second(&fb));
        let mut relay = MemoryRelay::new(O);
        a.local_commit(&doc(&a), None, &A, 1).unwrap();
        let log = push_outbox(&fa, &mut a, &mut relay);
        pull_from(&fa, &mut a, &log, 1);
        pull_from(&fb, &mut b, &log, 1);
        assert!(a.compaction_snapshot(ID, &A, 1).unwrap().is_some());
        assert!(b.compaction_snapshot(ID, &A, 1).unwrap().is_some());

        let old = &log[0].item;
        // Model sealed deferred input on the receiving device. These rows
        // must be removed even when the source's transition is acknowledged.
        unverified(&b.store.db, 40, old).unwrap();
        insert_waiting(&b.store.db, 41, old, WAIT_UNAPPLIED, 0).unwrap();
        let mailbox_contains_old_payload = || {
            fs::read(fb.path().join("mailbox.db"))
                .unwrap()
                .windows(32)
                .any(|w| w == &old.ciphertext[..32])
        };
        assert!(
            mailbox_contains_old_payload(),
            "positive raw mailbox payload control"
        );
        let ciphertext_count = |s: &SyncStore, table: &str| -> i64 {
            let payload = if table == "quarantine" {
                " AND length(ciphertext)>0"
            } else {
                ""
            };
            s.store
                .db
                .query_row(
                    &format!(
                        "SELECT count(*) FROM mailbox.{table}
                          WHERE doc=?1 AND epoch=?2{payload}"
                    ),
                    params![ID.as_slice(), 1u64.to_be_bytes().as_slice()],
                    |row| row.get(0),
                )
                .unwrap()
        };
        assert_eq!(ciphertext_count(&a, "snapshot_inflight"), 1);
        for table in ["snapshot_inflight", "waiting", "unverified"] {
            assert_eq!(ciphertext_count(&b, table), 1, "positive {table} control");
        }

        let mut saved = a.load(ID).unwrap().unwrap();
        if purge {
            saved.entry.mark_deleted(5).unwrap();
            let revision = a
                .local_commit(&saved.entry, Some(saved.revision), &A, 1)
                .unwrap()
                .revision;
            a.purge(ID, revision, &A, 1, 5).unwrap();
        } else {
            a.request_forget(ID, saved.revision).unwrap();
            assert_eq!(a.prepare_forgets(&A, 1).unwrap(), 1);
            assert!(a.backup_history_pending(&A).unwrap());
        }
        let transition = push_outbox(&fa, &mut a, &mut relay);
        let through = transition.last().unwrap().seq;
        pull_from(&fa, &mut a, &transition, through);
        pull_from(&fb, &mut b, &transition, through);

        assert!(
            !mailbox_contains_old_payload(),
            "retired payload survives in raw mailbox"
        );
        for (f, store) in [(&fa, &a), (&fb, &b)] {
            assert!(!store.backup_history_pending(&A).unwrap());
            assert!(store.inflight_snapshots().unwrap().is_empty());
            for table in [
                "outbox",
                "inbox",
                "waiting",
                "unverified",
                "quarantine",
                "snapshot_inflight",
            ] {
                assert_eq!(ciphertext_count(store, table), 0, "old payload in {table}");
            }
            if purge {
                assert!(store.load(ID).unwrap().is_none());
            } else {
                assert_eq!(store.load(ID).unwrap().unwrap().entry.epoch(), 2);
            }
            // Replay classification survives removal of the payload.
            assert!(!f.transport().receive(&transition[0]).unwrap());
        }
    }
}

#[test]
fn pulled_epoch_rebases_clean_offline_work_and_replaces_old_history() {
    let (fa, fb) = (Fixture::new(), Fixture::new());
    let (mut a, mut b) = (fa.create(), second(&fb));
    let mut relay = MemoryRelay::new(O);
    a.local_commit(&doc(&a), None, &A, 1).unwrap();
    let mut log = push_outbox(&fa, &mut a, &mut relay);
    assert_eq!(pull_from(&fb, &mut b, &log, 1), [ApplyResult::Applied(1)]);
    edit(&mut b, ID, 6, " offline-B");
    let revision = a.load(ID).unwrap().unwrap().revision;
    migration::retain_test_copy(&mut a.store.db, &K, &fa.path()).unwrap();
    migration::retain_test_copy(&mut b.store.db, &K, &fb.path()).unwrap();
    a.forget_history(ID, revision, &A, 1).unwrap();
    assert_eq!(migration_backup_version(&fa.path()).unwrap(), None);
    log.extend(push_outbox(&fa, &mut a, &mut relay));
    fb.transport().receive(&log[1]).unwrap();
    // Without a clock the transition is refused and nothing moves.
    assert_eq!(b.apply_next(&A, 1), Err(Error::WrongEpoch));
    assert_eq!(b.cursor().unwrap(), 1);
    assert!(migration_backup_version(&fb.path()).unwrap().is_some());
    assert_eq!(pull_from(&fb, &mut b, &log, 2), [ApplyResult::Applied(2)]);
    assert_eq!(migration_backup_version(&fb.path()).unwrap(), None);
    let got = b.load(ID).unwrap().unwrap().entry;
    assert_eq!(got.epoch(), 2);
    assert_eq!(got.markdown(), "SECRET offline-B");
    assert!(b.notices().unwrap().is_empty());
    let queued = outbox(&fb);
    assert_eq!(queued.len(), 1, "old-epoch edit replaced by a rebased one");
    assert_eq!(queued[0].context.epoch, 2);
    assert_eq!(fb.transport().quarantine_count().unwrap(), 1);
    log.extend(push_outbox(&fb, &mut b, &mut relay));
    assert_eq!(pull_from(&fa, &mut a, &log, 3).len(), 3);
    assert_eq!(
        a.load(ID).unwrap().unwrap().entry.markdown(),
        "SECRET offline-B"
    );
}
#[test]
fn pulled_epoch_with_changed_text_moves_offline_work_into_a_notified_copy() {
    let (fa, fb) = (Fixture::new(), Fixture::new());
    let (mut a, mut b) = (fa.create(), second(&fb));
    let mut relay = MemoryRelay::new(O);
    a.local_commit(&doc(&a), None, &A, 1).unwrap();
    let mut log = push_outbox(&fa, &mut a, &mut relay);
    pull_from(&fb, &mut b, &log, 1);
    edit(&mut b, ID, 6, " offline-B");
    let mut d = a.load(ID).unwrap().unwrap();
    d.entry.splice(0, 6, "[removed]").unwrap();
    a.local_commit(&d.entry, Some(d.revision), &A, 1).unwrap();
    log.extend(push_outbox(&fa, &mut a, &mut relay));
    let revision = a.load(ID).unwrap().unwrap().revision;
    a.forget_history(ID, revision, &A, 1).unwrap();
    log.extend(push_outbox(&fa, &mut a, &mut relay));
    assert_eq!(log.len(), 3);
    // The server removed the old-epoch change (seq 2); the page is (1, 3].
    let visible: Vec<_> = log.iter().filter(|d| d.seq != 2).cloned().collect();
    assert_eq!(
        pull_from(&fb, &mut b, &visible, 3),
        [ApplyResult::Applied(3)]
    );
    assert_eq!(b.load(ID).unwrap().unwrap().entry.markdown(), "[removed]");
    let n = b.notices().unwrap();
    assert_eq!(n.len(), 1);
    let copy = n[0].copy.expect("conflict copy");
    let copied = b.load(copy).unwrap().unwrap().entry.markdown();
    assert!(copied.contains("offline-B") && !copied.contains("SECRET"));
    let queued = outbox(&fb);
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].context.doc_id, copy);
}
#[test]
fn newer_epoch_change_waits_for_the_snapshot_that_compacted_its_epoch_item() {
    let (fa, fb) = (Fixture::new(), Fixture::new());
    let (mut a, mut b) = (fa.create(), second(&fb));
    let mut relay = MemoryRelay::new(O);
    a.local_commit(&doc(&a), None, &A, 1).unwrap();
    let mut log = push_outbox(&fa, &mut a, &mut relay);
    pull_from(&fb, &mut b, &log, 1);
    let revision = a.load(ID).unwrap().unwrap().revision;
    let start = a.forget_history(ID, revision, &A, 1).unwrap();
    log.extend(push_outbox(&fa, &mut a, &mut relay));
    edit(&mut a, ID, 0, "new ");
    log.extend(push_outbox(&fa, &mut a, &mut relay));
    let context = sync_item_v1::Context {
        owner_id: O,
        doc_id: ID,
        item_id: [91; 16],
        device_id: D,
        key_version: 1,
        kind: sync_item_v1::Kind::Snapshot,
        epoch: 2,
        covers_up_to_seq: Some(2),
    };
    let snapshot = EncryptedItem {
        ciphertext: sync_item_v1::seal(&A, &context, &start.bytes).unwrap(),
        context,
    };
    let seq = relay.push(snapshot.clone()).unwrap();
    assert_eq!(seq, 4);
    // The epoch item (2) was compacted; the change (3) of epoch 2 comes first.
    let change: Vec<_> = log.iter().filter(|d| d.seq == 3).cloned().collect();
    assert_eq!(
        pull_from(&fb, &mut b, &change, 3),
        [ApplyResult::Waiting(3)]
    );
    assert_eq!(b.cursor().unwrap(), 3);
    assert_eq!(waiting_reasons(&b), [4]);
    assert_eq!(b.load(ID).unwrap().unwrap().entry.epoch(), 1);
    let both = [
        change[0].clone(),
        Delivery {
            seq,
            item: snapshot,
        },
    ];
    assert_eq!(pull_from(&fb, &mut b, &both, 4), [ApplyResult::Applied(4)]);
    assert_eq!(b.waiting_items().unwrap(), 0);
    let got = b.load(ID).unwrap().unwrap().entry;
    assert_eq!(got.epoch(), 2);
    assert_eq!(
        got.markdown(),
        a.load(ID).unwrap().unwrap().entry.markdown()
    );
}
#[test]
fn local_purge_is_final_and_a_pulled_marker_rescues_unsent_edits_into_a_copy() {
    let (fa, fb) = (Fixture::new(), Fixture::new());
    let (mut a, mut b) = (fa.create(), second(&fb));
    let mut relay = MemoryRelay::new(O);
    a.local_commit(&doc(&a), None, &A, 1).unwrap();
    let mut log = push_outbox(&fa, &mut a, &mut relay);
    pull_from(&fb, &mut b, &log, 1);
    pull_from(&fa, &mut a, &log, 1);
    edit(&mut b, ID, 6, " offline-B");
    let d = a.load(ID).unwrap().unwrap();
    assert_eq!(
        a.purge(ID, d.revision, &A, 1, 5),
        Err(Error::InvalidDocument),
        "only a trashed document can be purged"
    );
    let mut e = d.entry;
    e.edit_at(5_000, |x| x.mark_deleted(5)).unwrap();
    a.local_commit(&e, Some(d.revision), &A, 1).unwrap();
    let revision = a.load(ID).unwrap().unwrap().revision;
    assert_eq!(
        a.purge(ID, revision - 1, &A, 1, 5),
        Err(Error::StaleRevision)
    );
    a.purge(ID, revision, &A, 1, 5).unwrap();
    assert!(a.load(ID).unwrap().is_none());
    let queued = outbox(&fa);
    assert_eq!(queued.len(), 1, "unsent delete is superseded by the marker");
    assert_eq!(queued[0].context.kind, sync_item_v1::Kind::Purge);
    log.extend(push_outbox(&fa, &mut a, &mut relay));
    assert!(
        outbox(&fa).is_empty(),
        "acknowledged marker leaves the outbox"
    );
    assert_eq!(a.purge(ID, revision, &A, 1, 5), Err(Error::WrongEpoch));
    assert_eq!(pull_from(&fa, &mut a, &log, 2), [ApplyResult::Applied(2)]);
    assert!(a.notices().unwrap().is_empty());
    assert_eq!(pull_from(&fb, &mut b, &log, 2), [ApplyResult::Applied(2)]);
    assert!(b.load(ID).unwrap().is_none());
    let n = b.notices().unwrap();
    assert_eq!(n.len(), 1);
    let copy = n[0].copy.expect("copy of unsent work");
    assert!(
        b.load(copy)
            .unwrap()
            .unwrap()
            .entry
            .markdown()
            .contains("offline-B")
    );
    let queued = outbox(&fb);
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].context.doc_id, copy);
    // A late item of the purged document never resurrects it.
    fb.transport()
        .receive(&delivery(&doc(&b).snapshot().unwrap(), 3))
        .unwrap();
    assert_eq!(
        b.apply_next_at(&A, 1, 1).unwrap(),
        ApplyResult::Quarantined(3)
    );
    assert!(b.load(ID).unwrap().is_none());
}
#[test]
fn compaction_snapshot_is_offered_only_for_an_exactly_applied_log() {
    let f = Fixture::new();
    let mut s = f.create();
    let mut relay = MemoryRelay::new(O);
    s.local_commit(&doc(&s), None, &A, 1).unwrap();
    let mut log = push_outbox(&f, &mut s, &mut relay);
    for n in 0..3 {
        edit(&mut s, ID, 0, &n.to_string());
        log.extend(push_outbox(&f, &mut s, &mut relay));
    }
    assert!(
        s.compaction_due(0, 0).unwrap().is_empty(),
        "counts applied items"
    );
    assert_eq!(
        s.compaction_snapshot(ID, &A, 1).unwrap().map(|_| ()),
        None,
        "own acknowledged items not pulled back yet"
    );
    assert_eq!(pull_from(&f, &mut s, &log, 4).len(), 4);
    assert_eq!(s.compaction_due(3, u64::MAX).unwrap(), [ID]);
    assert!(s.compaction_due(4, u64::MAX).unwrap().is_empty());
    assert_eq!(s.compaction_due(u64::MAX, 1).unwrap(), [ID]);
    edit(&mut s, ID, 0, "x");
    assert!(
        s.compaction_snapshot(ID, &A, 1).unwrap().is_none(),
        "unsent edit"
    );
    log.extend(push_outbox(&f, &mut s, &mut relay));
    pull_from(&f, &mut s, &log, 5);
    let item = s.compaction_snapshot(ID, &A, 1).unwrap().expect("eligible");
    assert_eq!(item.context.kind, sync_item_v1::Kind::Snapshot);
    assert_eq!(item.context.covers_up_to_seq, Some(5));
    let state = Ring::new(&A, 1, &Default::default())
        .open(&item.context, &item.ciphertext)
        .unwrap();
    let restored = Entry::from_snapshot(
        &Packet {
            doc_id: ID,
            epoch: 1,
            bytes: state.to_vec(),
        },
        s.replica(),
        budget(),
    )
    .unwrap();
    assert_eq!(
        restored.markdown(),
        s.load(ID).unwrap().unwrap().entry.markdown()
    );
    let seq = relay.push(item.clone()).unwrap();
    log.push(Delivery { seq, item });
    assert_eq!(
        pull_from(&f, &mut s, &log, seq),
        [ApplyResult::Applied(seq)]
    );
    assert!(
        s.compaction_due(0, 0).unwrap().is_empty(),
        "snapshot restarts the count"
    );
}
#[test]
fn rotated_key_waits_for_the_new_version_and_older_items_still_apply_conf13() {
    const A2: [u8; 32] = [9; 32];
    let (fa, fb) = (Fixture::new(), Fixture::new());
    let (mut a, mut b) = (fa.create(), second(&fb));
    let mut relay = MemoryRelay::new(O);
    a.local_commit(&doc(&a), None, &A, 1).unwrap();
    let mut log = push_outbox(&fa, &mut a, &mut relay);
    assert_eq!(pull_from(&fb, &mut b, &log, 1), [ApplyResult::Applied(1)]);
    // A rotates: new items use version 2, version 1 stays for older items.
    a.add_key(1, &A).unwrap();
    let mut d = a.load(ID).unwrap().unwrap();
    d.entry.splice(0, 0, "new ").unwrap();
    a.local_commit(&d.entry, Some(d.revision), &A2, 2).unwrap();
    log.extend(push_outbox(&fa, &mut a, &mut relay));
    assert_eq!(log[1].item.context.key_version, 2);
    // B was offline: it edits and sends with version 1 (accepted, CONF-13).
    edit(&mut b, ID, 6, " old-key");
    log.extend(push_outbox(&fb, &mut b, &mut relay));
    assert_eq!(log[2].item.context.key_version, 1);
    // Without version 2, B stops before the item and moves nothing.
    assert_eq!(
        pull_keys(&fb, &mut b, &log, 3, &A, 1),
        Err(Error::MissingKey)
    );
    assert_eq!(b.cursor().unwrap(), 1);
    // B receives the envelope: it switches to 2 and keeps 1.
    b.add_key(1, &A).unwrap();
    assert_eq!(
        pull_keys(&fb, &mut b, &log, 3, &A2, 2).unwrap(),
        [ApplyResult::Applied(2), ApplyResult::Applied(3)]
    );
    assert_eq!(pull_keys(&fa, &mut a, &log, 3, &A2, 2).unwrap().len(), 3);
    let text = |s: &SyncStore| s.load(ID).unwrap().unwrap().entry.markdown();
    assert_eq!(text(&a), "new SECRET old-key");
    assert_eq!(text(&b), text(&a));
    // A store that never got version 2 cannot open it (a revoked device).
    let fc = Fixture::new();
    let mut c =
        SyncStore::new(Store::create(&fc.path(), &K, O, [8; 16], M, budget()).unwrap()).unwrap();
    assert_eq!(
        pull_keys(&fc, &mut c, &log, 3, &A, 1),
        Err(Error::MissingKey)
    );
    assert_eq!(c.cursor().unwrap(), 1);
    assert_eq!(text(&c), "SECRET");
}
#[test]
fn large_document_travels_as_a_blob_backed_item_sto06() {
    let big = Budget {
        encoded_bytes: 8 * 1024 * 1024,
        text_bytes: 4 * 1024 * 1024,
    };
    let (fa, fb) = (Fixture::new(), Fixture::new());
    let mut a = SyncStore::new(Store::create(&fa.path(), &K, O, D, M, big).unwrap()).unwrap();
    let mut b = SyncStore::new(Store::create(&fb.path(), &K, O, [7; 16], M, big).unwrap()).unwrap();
    let mut x: u32 = 1;
    let text: String = (0..3 * 1024 * 1024)
        .map(|_| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (b'a' + (x >> 16) as u8 % 26) as char
        })
        .collect();
    let e = Entry::create(ID, 1, a.replica(), big, 1, "2026-11-14", &text).unwrap();
    a.local_commit(&e, None, &A, 1).unwrap();
    let queued = outbox(&fa);
    assert_eq!(queued.len(), 1);
    let (blob, stream) = large_parts(&queued[0].ciphertext).expect("blob-backed");
    assert!(queued[0].ciphertext.len() > sync_item_v1::MAX_INLINE);
    assert!(!stream.windows(16).any(|w| w == &text.as_bytes()[..16]));
    let mut relay = MemoryRelay::new(O);
    let mut log = push_outbox(&fa, &mut a, &mut relay);
    // The receiver rebuilds the same local bytes from the downloaded blob.
    log[0].item.ciphertext = large_join(blob, stream);
    assert_eq!(pull_from(&fb, &mut b, &log, 1), [ApplyResult::Applied(1)]);
    assert_eq!(b.load(ID).unwrap().unwrap().entry.markdown(), text);
    // A snapshot of a large document is also blob-backed instead of skipped.
    pull_from(&fa, &mut a, &log, 1);
    let snap = a.compaction_snapshot(ID, &A, 1).unwrap().expect("eligible");
    assert!(large_parts(&snap.ciphertext).is_some());
    let seq = relay.push(snap.clone()).unwrap();
    log.push(Delivery { seq, item: snap });
    assert_eq!(
        pull_from(&fb, &mut b, &log, seq),
        [ApplyResult::Applied(seq)]
    );
    // A corrupted stream is refused before anything is applied.
    let fc = Fixture::new();
    let mut c = SyncStore::new(Store::create(&fc.path(), &K, O, [8; 16], M, big).unwrap()).unwrap();
    let mut bad = log[0].clone();
    let n = bad.item.ciphertext.len();
    bad.item.ciphertext[n - 100] ^= 1;
    fc.transport().receive(&bad).unwrap();
    assert_eq!(c.apply_next(&A, 1), Ok(ApplyResult::Quarantined(1)));
    assert!(c.load(ID).unwrap().is_none());
    assert_eq!(c.unverified().unwrap().len(), 1, "KEY-03 keeps it whole");
}

#[test]
fn key03_unverified_item_is_quarantined_and_later_items_still_apply() {
    let f = Fixture::new();
    let mut s = f.create();
    let e = doc(&s);
    let mut r = remote(&e);
    let base = r.version();
    r.splice(0, 0, "R1 ").unwrap();
    let one = r.changes_since(&base).unwrap();
    let after_one = r.version();
    r.splice(0, 0, "R2 ").unwrap();
    let two = r.changes_since(&after_one).unwrap();
    // A well-formed item that does not authenticate (bit rot, a buggy or
    // hostile writer), a later change that depends on it, and another record.
    let mut bad = delivery(&one, 2);
    bad.item.ciphertext[40] ^= 1;
    let other = Entry::create([7; 16], 1, s.replica(), budget(), 1, "2026-11-12", "OTHER").unwrap();
    let mut t = f.transport();
    for d in [
        delivery(&e.snapshot().unwrap(), 1),
        bad.clone(),
        delivery(&two, 3),
        delivery(&other.snapshot().unwrap(), 4),
    ] {
        t.receive(&d).unwrap();
    }
    let got: Vec<_> = (0..4).map(|_| s.apply_next(&A, 1).unwrap()).collect();
    assert_eq!(
        got,
        [
            ApplyResult::Applied(1),
            ApplyResult::Quarantined(2),
            ApplyResult::Quarantined(3),
            ApplyResult::Applied(4)
        ]
    );
    assert_eq!(s.cursor().unwrap(), 4);
    assert_eq!(s.load([7; 16]).unwrap().unwrap().entry.markdown(), "OTHER");
    let kept = s.unverified().unwrap();
    assert_eq!(kept.len(), 2, "kept whole, never applied or deleted");
    assert_eq!(
        fingerprint(&kept[0]).unwrap(),
        fingerprint(&bad.item).unwrap()
    );
    let unverified = s
        .notices()
        .unwrap()
        .iter()
        .filter(|n| n.reason == Some(RecoveryReason::Unverified))
        .count();
    assert_eq!(unverified, 1, "one notice for the document");
    // A later full snapshot of the document restores what was missed.
    t.receive(&delivery(&r.snapshot().unwrap(), 5)).unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Applied(5));
    assert_eq!(s.load(ID).unwrap().unwrap().entry.markdown(), r.markdown());
    // An item whose AMK version cannot be obtained authentically is put aside
    // on request (the caller found its envelope forged).
    let mut v2 = delivery(&r.snapshot().unwrap(), 6);
    v2.item.context.key_version = 2;
    v2.item.ciphertext = sync_item_v1::seal(&[9; 32], &v2.item.context, b"x").unwrap();
    t.receive(&v2).unwrap();
    assert_eq!(s.apply_next(&A, 1), Err(Error::MissingKey));
    assert_eq!(s.cursor().unwrap(), 5, "a missing key moves nothing");
    assert_eq!(s.quarantine_next().unwrap(), Some(6));
    assert_eq!(s.cursor().unwrap(), 6);
    assert_eq!(s.unverified().unwrap().len(), 3);
    assert_eq!(s.quarantine_next().unwrap(), None);
}

/// A pulled own forget can require review when later work cannot be carried.
/// Make the saved frontiers unusable for carrying, then exercise both explicit
/// choices as well as the normal automatic retry.
#[test]
fn a_pulled_own_epoch_that_cannot_carry_waits_apart_for_its_review() {
    for keep in [None, Some(false), Some(true)] {
        review_pulled_own_epoch(keep);
    }
}

fn review_pulled_own_epoch(keep: Option<bool>) {
    let f = Fixture::new();
    let mut s = f.create();
    bootstrap(&f, &mut s);
    let rev = s.load(ID).unwrap().unwrap().revision;
    s.request_forget(ID, rev).unwrap();
    assert_eq!(s.prepare_forgets(&A, 1).unwrap(), 1);
    let epoch = LockedMailbox::open(&f.path(), O)
        .unwrap()
        .outbox()
        .unwrap()
        .remove(0);
    assert_eq!(epoch.context.kind, sync_item_v1::Kind::Epoch);
    let mut d = s.load(ID).unwrap().unwrap();
    d.entry.splice(0, 0, "later ").unwrap();
    s.local_commit(&d.entry, Some(d.revision), &A, 1).unwrap();
    s.store
        .db
        .execute(
            "UPDATE sync_forget SET frontiers=?1",
            [loro::Frontiers::default().encode()],
        )
        .unwrap();
    s.acknowledge_at(epoch.context.item_id, 2, &A, 1).unwrap();
    assert!(
        s.backup_history_pending(&A).unwrap(),
        "ACK before pull keeps backups fenced"
    );
    assert!(outbox(&f).is_empty());
    f.transport()
        .receive(&Delivery {
            seq: 2,
            item: epoch,
        })
        .unwrap();
    assert_eq!(
        s.apply_next_at(&A, 1, 9).unwrap(),
        ApplyResult::NeedsReview(2)
    );
    // It is kept apart and the cursor passes it: only this record waits.
    assert_eq!(s.cursor().unwrap(), 2);
    assert_eq!(waiting_reasons(&s), [2]);
    assert_eq!(s.waiting_reviews().unwrap(), 1);
    assert_eq!(s.load(ID).unwrap().unwrap().entry.epoch(), 1);
    assert!(
        s.notices()
            .unwrap()
            .iter()
            .any(|n| n.reason == Some(RecoveryReason::MetadataNeedsReview))
    );
    assert!(!s.forget_requested(ID).unwrap());
    let expected = if let Some(keep) = keep {
        let review = s.sync_review(ID).unwrap().unwrap();
        let choice = if keep {
            SyncReviewChoice::KeepCopy(
                s.prepare_review_copy(review, 9, |_, _| panic!("no media"))
                    .unwrap(),
            )
        } else {
            SyncReviewChoice::AcceptRemote
        };
        let result = s.resolve_sync_review(review, choice, &A, 1, 9).unwrap();
        assert_eq!(result.copy.is_some(), keep);
        if let Some(copy) = result.copy {
            assert_eq!(
                s.load(copy).unwrap().unwrap().entry.markdown(),
                "later SECRET"
            );
        }
        assert!(!s.forget_requested(ID).unwrap());
        assert!(s.sync_review(ID).unwrap().is_none());
        assert_eq!(s.cursor().unwrap(), 2);
        assert!(outbox(&f).iter().all(|item| item.context.doc_id != ID));
        "SECRET"
    } else {
        // Asked again, the epoch installs with the later edit rebased (CONF-08).
        s.retry_waiting(&A, 1, 9).unwrap();
        "later SECRET"
    };
    assert_eq!(s.waiting_items().unwrap(), 0);
    let e = s.load(ID).unwrap().unwrap().entry;
    assert_eq!((e.epoch(), e.markdown().as_str()), (2, expected));
}

/// Н17 (sync-v1 §5.7): a purge deletes the record for every device, so it waits
/// while a received item of it is not applied yet (it may be a restore).
#[test]
fn a_purge_waits_for_a_received_item_not_yet_applied() {
    let f = Fixture::new();
    let mut s = f.create();
    let e = bootstrap(&f, &mut s);
    // A remote change whose dependency has not arrived: it is kept apart.
    let mut r = remote(&e);
    r.splice(0, 0, "first ").unwrap();
    let first = r.version();
    r.splice(0, 0, "second ").unwrap();
    f.transport()
        .receive(&delivery(&r.changes_since(&first).unwrap(), 2))
        .unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Waiting(2));
    let mut d = s.load(ID).unwrap().unwrap();
    d.entry.mark_deleted(5).unwrap();
    s.local_commit(&d.entry, Some(d.revision), &A, 1).unwrap();
    let rev = s.load(ID).unwrap().unwrap().revision;
    assert_eq!(s.purge(ID, rev, &A, 1, 9), Err(Error::Unseen));
    assert!(!s.is_retired(ID).unwrap());
}

/// The on-disk layout of both databases, as SQLite records it. A refactor
/// that is meant to leave the disk format alone must leave this text alone.
fn schema(s: &SyncStore) -> String {
    let mut out = String::new();
    for name in ["main", "mailbox"] {
        let version: i64 = s
            .store
            .db
            .query_row(&format!("PRAGMA {name}.user_version"), [], |r| r.get(0))
            .unwrap();
        out.push_str(&format!("{name} user_version={version}\n"));
        let mut q = s
            .store
            .db
            .prepare(&format!(
                "SELECT type,name,tbl_name,coalesce(sql,'') FROM {name}.sqlite_master ORDER BY type,name"
            ))
            .unwrap();
        let rows = q
            .query_map([], |r| {
                Ok(format!(
                    "{}|{}|{}|{}\n",
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?
                ))
            })
            .unwrap();
        for row in rows {
            out.push_str(&row.unwrap());
        }
    }
    out
}
#[test]
fn the_disk_schema_is_the_recorded_one() {
    const RECORDED: &str = "b1eb66be5086aad1ac31df7857a77991736361e79c3c60a9d6f6bc41285c19d5";
    let f = Fixture::new();
    let mut s = f.create();
    let fresh = schema(&s);
    bootstrap(&f, &mut s);
    assert_eq!(schema(&s), fresh, "use added to the schema");
    drop(s);
    assert_eq!(schema(&f.open()), fresh, "reopening changed the schema");
    let digest: String = Sha256::digest(fresh.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(digest, RECORDED, "schema text:\n{fresh}");
}
/// What storing the first waiting item does to the files: one row, and both
/// layout versions moved to 2 in the same transaction.
fn store_waiting_row(s: &SyncStore) {
    s.store
        .db
        .execute_batch(
            "BEGIN IMMEDIATE;
            INSERT INTO mailbox.waiting(doc,seq,reason,kind,epoch,ciphertext) VALUES(X'06060606060606060606060606060606',X'0000000000000009',1,1,X'0000000000000001',X'00');
            PRAGMA main.user_version=2; PRAGMA mailbox.user_version=2;
            COMMIT;",
        )
        .unwrap();
}
#[test]
fn a_store_without_waiting_items_keeps_the_first_layout_version() {
    let f = Fixture::new();
    let mut s = f.create();
    bootstrap(&f, &mut s);
    assert_eq!(s.waiting_items().unwrap(), 0);
    assert!(schema(&s).starts_with("main user_version=1\n"));
    assert!(schema(&s).contains("mailbox user_version=1\n"));
}
#[test]
fn a_store_with_a_waiting_item_opens_at_the_second_layout_version() {
    let f = Fixture::new();
    let mut s = f.create();
    bootstrap(&f, &mut s);
    // A handle that was open before the row was stored keeps working.
    let mut open_before = f.open();
    store_waiting_row(&s);
    drop(s);
    edit(&mut open_before, ID, 0, "x");
    assert_eq!(open_before.waiting_items().unwrap(), 1);
    drop(open_before);
    let mut s = f.open();
    assert_eq!(s.waiting_items().unwrap(), 1);
    assert!(schema(&s).starts_with("main user_version=2\n"));
    assert!(schema(&s).contains("mailbox user_version=2\n"));
    edit(&mut s, ID, 0, "y");
    assert_eq!(
        LockedMailbox::open(&f.path(), O)
            .unwrap()
            .outbox()
            .unwrap()
            .len(),
        2
    );
    f.transport();
}
fn delivery_as(p: &Packet, seq: u64, kind: sync_item_v1::Kind, covers: Option<u64>) -> Delivery {
    let mut d = delivery(p, seq);
    d.item.context.kind = kind;
    d.item.context.covers_up_to_seq = covers;
    d.item.ciphertext = sync_item_v1::seal(&A, &d.item.context, &p.bytes).unwrap();
    d
}
/// Three changes of another device, each depending on the one before, and
/// that device's document after each.
fn chain(e: &Entry) -> (Vec<Packet>, Vec<Entry>) {
    let mut r = remote(e);
    let (mut changes, mut states) = (Vec::new(), Vec::new());
    for word in ["first ", "second ", "third "] {
        let v = r.version();
        r.splice(0, 0, word).unwrap();
        changes.push(r.changes_since(&v).unwrap());
        states.push(remote(&r));
    }
    (changes, states)
}
fn waiting_reasons(s: &SyncStore) -> Vec<u8> {
    let mut q = s
        .store
        .db
        .prepare("SELECT reason FROM mailbox.waiting ORDER BY n")
        .unwrap();
    q.query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn versions(s: &SyncStore) -> (i64, i64) {
    let v = |name: &str| -> i64 {
        s.store
            .db
            .query_row(&format!("PRAGMA {name}.user_version"), [], |r| r.get(0))
            .unwrap()
    };
    (v("main"), v("mailbox"))
}
#[test]
fn an_independent_change_and_an_own_item_apply_while_another_waits() {
    let f = Fixture::new();
    let mut s = f.create();
    let e = bootstrap(&f, &mut s);
    let (c, states) = chain(&e);
    assert_eq!(versions(&s), (1, 1));
    f.transport().receive(&delivery(&c[1], 2)).unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Waiting(2));
    assert_eq!(versions(&s), (2, 2), "the first kept item moves both");
    assert_eq!(s.load(ID).unwrap().unwrap().entry.markdown(), "SECRET");
    // A third device's change does not depend on the waiting one.
    let mut other = Entry::from_snapshot(
        &e.snapshot().unwrap(),
        Replica {
            device_id: [9; 16],
            peer_id: 888,
        },
        budget(),
    )
    .unwrap();
    let v = other.version();
    other.splice(6, 0, " tail").unwrap();
    f.transport()
        .receive(&delivery(&other.changes_since(&v).unwrap(), 3))
        .unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Applied(3));
    assert_eq!(s.load(ID).unwrap().unwrap().entry.markdown(), "SECRET tail");
    // Neither does this device's own edit, pulled back.
    edit(&mut s, ID, 0, "own ");
    let own = outbox(&f).remove(0);
    f.transport()
        .receive(&Delivery { seq: 4, item: own })
        .unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Applied(4));
    assert_eq!(waiting_reasons(&s), [1]);
    // What the waiting change needs arrives: it is applied with it.
    f.transport().receive(&delivery(&c[0], 5)).unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Applied(5));
    assert_eq!(s.waiting_items().unwrap(), 0);
    let text = s.load(ID).unwrap().unwrap().entry.markdown();
    for part in ["own ", "first ", "second ", "SECRET tail"] {
        assert!(text.contains(part), "{text}");
    }
    let mut all = remote(&s.load(ID).unwrap().unwrap().entry);
    all.apply(&states[1].snapshot().unwrap()).unwrap();
    assert_eq!(
        all.markdown(),
        text,
        "nothing of the other device is missing"
    );
    assert_eq!(versions(&s), (2, 2), "never lowered");
}
#[test]
fn waiting_changes_that_depend_on_each_other_apply_in_one_go() {
    let f = Fixture::new();
    let mut s = f.create();
    let e = bootstrap(&f, &mut s);
    let (c, states) = chain(&e);
    f.transport().receive(&delivery(&c[2], 2)).unwrap();
    f.transport().receive(&delivery(&c[1], 3)).unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Waiting(2));
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Waiting(3));
    assert_eq!(s.cursor().unwrap(), 3);
    f.transport().receive(&delivery(&c[0], 4)).unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Applied(4));
    assert_eq!(s.waiting_items().unwrap(), 0);
    assert_eq!(
        s.load(ID).unwrap().unwrap().entry.markdown(),
        states[2].markdown()
    );
    // The applied waiting items count toward compaction like any other.
    assert_eq!(s.compaction_due(2, u64::MAX).unwrap(), [ID]);
}
#[test]
fn an_epoch_of_another_device_replaces_what_waited_for_the_old_one() {
    let f = Fixture::new();
    let mut s = f.create();
    let e = bootstrap(&f, &mut s);
    let (c, _) = chain(&e);
    f.transport().receive(&delivery(&c[1], 2)).unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Waiting(2));
    let mut r = remote(&e);
    let epoch = r.forget_history().unwrap();
    f.transport()
        .receive(&delivery_as(&epoch, 3, sync_item_v1::Kind::Epoch, None))
        .unwrap();
    assert_eq!(s.apply_next_at(&A, 1, 9).unwrap(), ApplyResult::Applied(3));
    assert_eq!(s.load(ID).unwrap().unwrap().entry.epoch(), 2);
    assert_eq!(s.waiting_items().unwrap(), 0);
    let kept = f.transport().quarantined().unwrap();
    assert_eq!(kept.len(), 1);
    assert!(kept[0].ciphertext.is_empty(), "routing only");
    assert_eq!(s.apply_next_at(&A, 1, 9).unwrap(), ApplyResult::Gap);
}
#[test]
fn a_covering_snapshot_applies_or_replaces_what_waited() {
    // The snapshot brings what the waiting change needed: it is applied.
    let f = Fixture::new();
    let mut s = f.create();
    let e = bootstrap(&f, &mut s);
    let (c, states) = chain(&e);
    f.transport().receive(&delivery(&c[1], 2)).unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Waiting(2));
    let snapshot = states[0].snapshot().unwrap();
    f.transport()
        .receive(&delivery_as(
            &snapshot,
            3,
            sync_item_v1::Kind::Snapshot,
            Some(2),
        ))
        .unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Applied(3));
    assert_eq!(s.waiting_items().unwrap(), 0);
    assert_eq!(
        s.load(ID).unwrap().unwrap().entry.markdown(),
        states[1].markdown(),
        "the snapshot did not hold the change; it is not lost"
    );
    assert_eq!(f.transport().quarantine_count().unwrap(), 0);
    // It does not, and what the change needs is not here either: the change
    // stays. Whether its dependency is on this page or the next must not
    // decide what the document ends up holding.
    for same_page in [false, true] {
        let g = Fixture::new();
        let mut t = g.create();
        let e = bootstrap(&g, &mut t);
        let (c, states) = chain(&e);
        g.transport().receive(&delivery(&c[2], 2)).unwrap();
        assert_eq!(t.apply_next(&A, 1).unwrap(), ApplyResult::Waiting(2));
        let snapshot = states[0].snapshot().unwrap();
        g.transport()
            .receive(&delivery_as(
                &snapshot,
                3,
                sync_item_v1::Kind::Snapshot,
                Some(2),
            ))
            .unwrap();
        if same_page {
            g.transport().receive(&delivery(&c[1], 4)).unwrap();
        }
        assert_eq!(t.apply_next(&A, 1).unwrap(), ApplyResult::Applied(3));
        if !same_page {
            assert_eq!(waiting_reasons(&t), [1], "kept, not replaced");
            assert!(t.compaction_snapshot(ID, &A, 1).unwrap().is_none());
            g.transport().receive(&delivery(&c[1], 4)).unwrap();
        }
        assert_eq!(t.apply_next(&A, 1).unwrap(), ApplyResult::Applied(4));
        assert_eq!(t.waiting_items().unwrap(), 0);
        assert_eq!(
            t.load(ID).unwrap().unwrap().entry.markdown(),
            states[2].markdown(),
            "same page: {same_page}"
        );
        assert_eq!(g.transport().quarantine_count().unwrap(), 0);
    }
}
#[test]
fn an_item_whose_content_is_refused_is_kept_and_stops_nothing() {
    let f = Fixture::new();
    let mut s = f.create();
    let e = bootstrap(&f, &mut s);
    let bad = Packet {
        doc_id: ID,
        epoch: 1,
        bytes: vec![1, 2, 3],
    };
    f.transport().receive(&delivery(&bad, 2)).unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Waiting(2));
    assert_eq!(waiting_reasons(&s), [6]);
    assert_eq!(s.load(ID).unwrap().unwrap().entry.markdown(), e.markdown());
    let notices = s.notices().unwrap();
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].reason, Some(RecoveryReason::Unapplied));
    // The document keeps syncing, and so do the others.
    let (c, states) = chain(&e);
    f.transport().receive(&delivery(&c[0], 3)).unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Applied(3));
    assert_eq!(waiting_reasons(&s), [6], "not tried again");
    assert!(s.compaction_snapshot(ID, &A, 1).unwrap().is_none());
    // A snapshot that covers it takes its place.
    let snapshot = states[0].snapshot().unwrap();
    f.transport()
        .receive(&delivery_as(
            &snapshot,
            4,
            sync_item_v1::Kind::Snapshot,
            Some(3),
        ))
        .unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Applied(4));
    assert_eq!(s.waiting_items().unwrap(), 0);
}
#[test]
fn a_change_that_would_wait_stays_in_the_inbox_when_there_is_no_room() {
    let f = Fixture::new();
    let mut s = f.create();
    let e = bootstrap(&f, &mut s);
    s.store
        .db
        .execute_batch(
            "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<1024)
            INSERT INTO mailbox.waiting(doc,seq,reason,kind,epoch,ciphertext)
            SELECT X'2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',CAST(printf('%08d',i) AS BLOB),1,1,X'0000000000000001',X'00' FROM c;",
        )
        .unwrap();
    let (c, _) = chain(&e);
    f.transport().receive(&delivery(&c[1], 2)).unwrap();
    assert_eq!(
        s.apply_next(&A, 1).unwrap(),
        ApplyResult::PendingDependencies
    );
    assert_eq!((s.cursor().unwrap(), s.waiting_items().unwrap()), (1, 1024));
    assert_eq!(f.transport().pending().unwrap(), 1, "nothing is dropped");
    let missing = delivery(&c[0], 3);
    f.transport().receive(&missing).unwrap();
    assert!(s.relieve_waiting(&A, 1, 10, 3).unwrap());
    assert_eq!(s.cursor().unwrap(), 1);
    drop(s);
    let mut s = f.open();
    assert!(!f.transport().receive(&missing).unwrap());
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Applied(2));
    assert_eq!(s.skip_empty(3).unwrap(), 3);
}
#[test]
fn a_purge_of_another_device_removes_what_waited() {
    let (fa, fb) = (Fixture::new(), Fixture::new());
    let (mut a, mut b) = (fa.create(), second(&fb));
    let mut relay = MemoryRelay::new(O);
    a.local_commit(&doc(&a), None, &A, 1).unwrap();
    let mut log = push_outbox(&fa, &mut a, &mut relay);
    pull_from(&fb, &mut b, &log, 1);
    pull_from(&fa, &mut a, &log, 1);
    let (c, _) = chain(&a.load(ID).unwrap().unwrap().entry);
    let item = delivery(&c[1], 2).item;
    let seq = relay.push(item.clone()).unwrap();
    log.push(Delivery { seq, item });
    assert_eq!(pull_from(&fb, &mut b, &log, 2), [ApplyResult::Waiting(2)]);
    let d = a.load(ID).unwrap().unwrap();
    let mut e = d.entry;
    e.edit_at(5_000, |x| x.mark_deleted(5)).unwrap();
    a.local_commit(&e, Some(d.revision), &A, 1).unwrap();
    let revision = a.load(ID).unwrap().unwrap().revision;
    a.purge(ID, revision, &A, 1, 5).unwrap();
    log.extend(push_outbox(&fa, &mut a, &mut relay));
    assert_eq!(pull_from(&fb, &mut b, &log, 3), [ApplyResult::Applied(3)]);
    assert!(b.is_retired(ID).unwrap());
    assert_eq!(b.waiting_items().unwrap(), 0);
}
#[test]
fn a_kill_while_an_item_is_kept_apart_leaves_it_in_one_place() {
    for phase in 1..=4 {
        let f = Fixture::new();
        let mut s = f.create();
        let e = bootstrap(&f, &mut s);
        let (c, _) = chain(&e);
        f.transport().receive(&delivery(&c[1], 2)).unwrap();
        drop(s);
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "native_store::sync::tests::crash_child_helper",
                "--nocapture",
            ])
            .env("PT_SYNC_CRASH", &f.0)
            .env("PT_SYNC_PHASE", phase.to_string())
            .env("PT_SYNC_MODE", "apply")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while !f.0.join("ready").exists() {
            if let Some(exit) = child.try_wait().unwrap() {
                panic!("child ended early {phase}: {exit}")
            }
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "timed out {phase}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        // The mailbox alone, before the main store, sees a whole state.
        LockedMailbox::open(&f.path(), O).unwrap();
        let pending = f.transport().pending().unwrap();
        let mut s = f.open();
        let kept = s.waiting_items().unwrap();
        assert_eq!(pending as u64 + kept, 1, "phase {phase}");
        if phase < 4 {
            assert_eq!((kept, s.cursor().unwrap(), versions(&s)), (0, 1, (1, 1)));
            assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Waiting(2));
        } else {
            assert_eq!((kept, s.cursor().unwrap(), versions(&s)), (1, 2, (2, 2)));
            assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Gap);
        }
        f.transport().receive(&delivery(&c[0], 3)).unwrap();
        assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Applied(3));
        assert_eq!(s.waiting_items().unwrap(), 0);
    }
}
fn checkpoint_review_snapshot(s: &SyncStore) -> Delivery {
    let mut r = remote(&s.load(ID).unwrap().unwrap().entry);
    r.forget_history().unwrap();
    let start = r.forget_history().unwrap();
    delivery_as(&start, 6, sync_item_v1::Kind::Snapshot, Some(4))
}

#[test]
fn checkpoint_kill_and_changed_coverage_discard_only_provisional_review_and_receipt() {
    use std::os::unix::process::ExitStatusExt;
    for mode in ["checkpoint-snapshot", "checkpoint-purge"] {
        for phase in [1, 2, 3] {
            let f = Fixture::new();
            let mut s = f.create();
            under_review(&f, &mut s);
            let old = s.sync_review(ID).unwrap().unwrap();
            let notice_token = s.notices().unwrap()[0].token;
            // A separate, successfully installed snapshot already has a receipt
            // above the cursor. The failed attempt must not remove it.
            const OTHER: DocumentId = [42; 16];
            let e =
                Entry::create(OTHER, 1, s.replica(), budget(), 1, "2026-11-12", "other").unwrap();
            let live = delivery_as(
                &e.snapshot().unwrap(),
                8,
                sync_item_v1::Kind::Snapshot,
                Some(4),
            );
            s.begin_checkpoint().unwrap();
            assert_eq!(
                s.checkpoint_document(2, Some(&live), OTHER, &A, 1, 9)
                    .unwrap(),
                DocumentReset::Installed
            );
            let revision = s.load(OTHER).unwrap().unwrap().revision;
            s.finish_checkpoint(2).unwrap();
            drop(s);
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "native_store::sync::tests::crash_child_helper"])
                .env("PT_SYNC_CRASH", &f.0)
                .env("PT_SYNC_PHASE", phase.to_string())
                .env("PT_SYNC_MODE", mode)
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let start = Instant::now();
            while !f.0.join("ready").exists() {
                assert!(
                    child.try_wait().unwrap().is_none(),
                    "checkpoint child failed"
                );
                if start.elapsed() > Duration::from_secs(15) {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!("checkpoint child timed out");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            child.kill().unwrap();
            assert_eq!(child.wait().unwrap().signal(), Some(9));
            // Recover the attached transaction even when opening the mailbox first.
            assert!(!f.transport().receive(&live).unwrap());
            let mut s = f.open();
            assert_eq!(s.cursor().unwrap(), 2);
            assert_eq!(s.waiting_items().unwrap(), if phase == 3 { 2 } else { 1 });
            assert_eq!(s.sync_review(ID).unwrap(), Some(old));
            let rejected = queued_row(&s.store.db, "mailbox.waiting", 6, O).unwrap();
            let staged: Option<Vec<u8>> = s
                .store
                .db
                .query_row(
                    "SELECT digest FROM mailbox.handled WHERE seq=?1",
                    [6u64.to_be_bytes().as_slice()],
                    |r| r.get(0),
                )
                .optional()
                .unwrap();
            assert_eq!(
                staged.is_some(),
                mode == "checkpoint-snapshot" && phase == 3
            );
            // The new cut omits the record. The old pull review and its
            // receipt survive, but the abandoned heads and notices do not.
            s.begin_checkpoint().unwrap();
            s.finish_checkpoint(4).unwrap();
            assert_eq!(s.cursor().unwrap(), 4);
            assert_eq!(s.sync_review(ID).unwrap(), Some(old));
            assert_eq!(s.waiting_items().unwrap(), 1);
            assert_eq!(s.notices().unwrap()[0].token, notice_token);
            assert_eq!(s.notices().unwrap().len(), 1);
            assert_eq!(s.load(OTHER).unwrap().unwrap().revision, revision);
            let d = rejected.map_or_else(
                || checkpoint_review_snapshot(&s),
                |item| Delivery { seq: 6, item },
            );
            assert!(!f.transport().receive(&live).unwrap());
            assert!(f.transport().receive(&d).unwrap());
        }
    }
}

#[test]
fn nonempty_authenticated_marker_replaces_itemless_review_and_resolves() {
    let f = Fixture::new();
    let mut s = f.create();
    under_review(&f, &mut s);
    s.begin_checkpoint().unwrap();
    s.checkpoint_document(3, None, ID, &A, 1, 9).unwrap();
    s.finish_checkpoint(3).unwrap();
    let marker = delivery_as(
        &Packet {
            doc_id: ID,
            epoch: 2,
            bytes: vec![42],
        },
        4,
        sync_item_v1::Kind::Purge,
        None,
    );
    assert!(f.transport().receive(&marker).unwrap());
    s.apply_next_at(&A, 1, 10).unwrap();
    let review = s.sync_review(ID).unwrap().unwrap();
    assert_eq!(review.sequence, 4);
    s.resolve_sync_review(review, SyncReviewChoice::AcceptRemote, &A, 1, 10)
        .unwrap();
    assert!(s.is_retired(ID).unwrap());
    assert_eq!(s.waiting_items().unwrap(), 0);
}

#[test]
fn itemless_checkpoint_purge_can_be_resolved_before_its_marker() {
    let f = Fixture::new();
    let mut s = f.create();
    under_review(&f, &mut s);
    s.begin_checkpoint().unwrap();
    assert_eq!(
        s.checkpoint_document(3, None, ID, &A, 1, 9).unwrap(),
        DocumentReset::NeedsReview
    );
    s.finish_checkpoint(3).unwrap();
    drop(s);
    let mut s = f.open();
    s.begin_checkpoint().unwrap();
    let review = s.sync_review(ID).unwrap().unwrap();
    assert!(review.purge && review.sequence > i64::MAX as u64);
    assert_eq!(s.waiting_items().unwrap(), 1);
    assert_eq!(s.notices().unwrap().len(), 1);
    let prepared = s
        .prepare_review_copy(review, 10, |_, _| panic!("no attachments"))
        .unwrap();
    let copy = s
        .resolve_sync_review(review, SyncReviewChoice::KeepCopy(prepared), &A, 1, 10)
        .unwrap()
        .copy
        .unwrap();
    assert_eq!(
        s.load(copy).unwrap().unwrap().entry.copy_origin().unwrap(),
        Some((ID, review.revision))
    );
    let purge = delivery_as(
        &Packet {
            doc_id: ID,
            epoch: 2,
            bytes: vec![],
        },
        4,
        sync_item_v1::Kind::Purge,
        None,
    );
    assert!(f.transport().receive(&purge).unwrap());
    assert_eq!(s.apply_next_at(&A, 1, 10).unwrap(), ApplyResult::Applied(4));
    assert!(!f.transport().receive(&purge).unwrap());
    assert!(s.is_retired(ID).unwrap());
    assert_eq!(s.document_ids(10).unwrap(), [copy]);
    assert_eq!(s.waiting_items().unwrap(), 0);
    assert_eq!(s.notices().unwrap().len(), 1);
}

#[test]
fn a_completed_checkpoint_replaces_the_review_but_keeps_the_old_replay_receipt() {
    let f = Fixture::new();
    let mut s = f.create();
    under_review(&f, &mut s);
    let old = s.sync_review(ID).unwrap().unwrap();
    let n = s.notices().unwrap()[0].token;
    let d = checkpoint_review_snapshot(&s);
    // This snapshot was already received but pull has not yet reached it.
    assert!(f.transport().receive(&d).unwrap());
    s.begin_checkpoint().unwrap();
    assert_eq!(
        s.checkpoint_document(3, Some(&d), ID, &A, 1, 9).unwrap(),
        DocumentReset::NeedsReview
    );
    assert_eq!(s.sync_review(ID).unwrap(), Some(old));
    s.finish_checkpoint(3).unwrap();
    drop(s);
    let mut s = f.open();
    s.begin_checkpoint().unwrap();
    s.finish_checkpoint(4).unwrap(); // This later attempt omitted ID.
    assert_eq!(s.waiting_items().unwrap(), 1);
    assert_eq!(f.transport().pending().unwrap(), 0);
    let review = s.sync_review(ID).unwrap().unwrap();
    assert_eq!(review.sequence, d.seq);
    assert_eq!(s.notices().unwrap().len(), 1);
    assert_ne!(s.notices().unwrap()[0].token, n);
    assert!(!f.transport().receive(&d).unwrap());
    assert!(matches!(
        s.resolve_sync_review(old, SyncReviewChoice::AcceptRemote, &A, 1, 9),
        Err(Error::StaleRevision)
    ));
    s.resolve_sync_review(review, SyncReviewChoice::AcceptRemote, &A, 1, 9)
        .unwrap();
    assert!(!f.transport().receive(&d).unwrap());
    assert_eq!(s.skip_empty(6).unwrap(), 6);
    assert_eq!(s.waiting_items().unwrap(), 0);
    assert_eq!(s.load(ID).unwrap().unwrap().entry.epoch(), 3);
}

#[test]
fn checkpoint_install_settles_only_its_snapshot_and_retired_records() {
    use sync_item_v1::Kind;
    const RETIRED: DocumentId = [41; 16];
    const OMITTED: DocumentId = [42; 16];
    let f = Fixture::new();
    let mut s = f.create();
    let e = bootstrap(&f, &mut s);
    let (changes, states) = chain(&e);
    let late = delivery(&changes[1], 2);
    f.transport().receive(&late).unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Waiting(2));
    for (id, seq) in [(ID, 3), (RETIRED, 4), (OMITTED, 5)] {
        let bad = delivery(
            &Packet {
                doc_id: id,
                epoch: 1,
                bytes: vec![1, 2, 3],
            },
            seq,
        );
        f.transport().receive(&bad).unwrap();
        assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Waiting(seq));
    }
    let mut damaged = delivery(
        &Packet {
            doc_id: RETIRED,
            epoch: 1,
            bytes: vec![1, 2, 3],
        },
        6,
    );
    *damaged.item.ciphertext.last_mut().unwrap() ^= 1;
    f.transport().receive(&damaged).unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Quarantined(6));
    assert_eq!(s.unverified().unwrap().len(), 1);
    // Seed two unapplied rows above the transport cursor to distinguish
    // the snapshot's own watermark from the checkpoint's owner-wide cut.
    for seq in [7, 8] {
        let item = delivery(
            &Packet {
                doc_id: ID,
                epoch: 1,
                bytes: vec![1, 2, 3],
            },
            seq,
        )
        .item;
        let tx = s.store.db.transaction().unwrap();
        insert_waiting(&tx, seq, &item, WAIT_UNAPPLIED, 0).unwrap();
        tx.execute(
            "INSERT INTO mailbox.handled VALUES(?1,?2)",
            params![seq.to_be_bytes().as_slice(), fingerprint(&item).unwrap()],
        )
        .unwrap();
        tx.commit().unwrap();
    }
    let snap = delivery_as(&states[0].snapshot().unwrap(), 9, Kind::Snapshot, Some(7));
    s.begin_checkpoint().unwrap();
    assert_eq!(
        s.checkpoint_document(6, Some(&snap), ID, &A, 1, 9).unwrap(),
        DocumentReset::Installed
    );
    assert_eq!(
        s.load(ID).unwrap().unwrap().entry.markdown(),
        states[1].markdown()
    );
    assert_eq!(
        s.checkpoint_document(6, None, RETIRED, &A, 1, 9).unwrap(),
        DocumentReset::Installed
    );
    assert!(s.is_retired(RETIRED).unwrap());
    assert!(s.unverified().unwrap().is_empty());
    assert_eq!(waiting_seqs(&s.store.db, OMITTED, "1").unwrap(), [5]);
    assert_eq!(waiting_seqs(&s.store.db, ID, "1").unwrap(), [8]);
    assert_eq!(s.waiting_items().unwrap(), 2);
    s.finish_checkpoint(6).unwrap();
    assert!(!f.transport().receive(&late).unwrap());
    assert!(!f.transport().receive(&damaged).unwrap());
    assert!(!f.transport().receive(&snap).unwrap());
    assert_eq!(s.waiting_items().unwrap(), 2);
}

/// A store with an unsent edit and no recovery base receives another
/// device's epoch (seq 2): it cannot carry the edit and waits for review,
/// every time it is tried. Returns what the other device holds after that
/// epoch; [`give_base_back`] lets the next try carry the edit.
fn under_review(f: &Fixture, s: &mut SyncStore) -> Entry {
    let e = bootstrap(f, s);
    edit(s, ID, 0, "later ");
    s.store
        .db
        .execute_batch(
            "CREATE TEMP TABLE kept_base AS SELECT * FROM sync_bases; DELETE FROM sync_bases;",
        )
        .unwrap();
    let mut r = remote(&e);
    let start = r.forget_history().unwrap();
    f.transport()
        .receive(&delivery_as(&start, 2, sync_item_v1::Kind::Epoch, None))
        .unwrap();
    assert_eq!(
        s.apply_next_at(&A, 1, 9).unwrap(),
        ApplyResult::NeedsReview(2)
    );
    r
}
#[test]
fn legacy_tag_conversion_resumes_at_both_commit_boundaries() {
    use crate::operations::{self, Code, Host, Key, tags};
    struct Clock;
    impl Host for Clock {
        fn now_ms(&self) -> operations::Result<u64> {
            Ok(1000)
        }
        fn new_id(&self) -> operations::Result<DocumentId> {
            Ok([77; 16])
        }
    }
    let key = Key {
        amk: &A,
        version: 1,
    };
    let docs = Fixture::new();
    let tags_db = Fixture::new();
    let mut store = docs.create();
    let mut catalogue = tags_db.create();
    let mut entry = doc(&store);
    entry.set_tag("work", true).unwrap();
    let original = store.local_commit(&entry, None, &A, 1).unwrap().revision;
    store.migrate_journal(&K, &A).unwrap();

    for code in ["E_MODULE_RELEASED", "E_RELEASE_IN_PROGRESS"] {
        assert_eq!(
            tags::resume_names::<SyncStore>(&mut store, &Clock, key, Err(code.into())),
            Ok(false)
        );
    }
    assert_eq!(
        tags::resume_names::<SyncStore>(&mut store, &Clock, key, Err(Code::STORE)),
        Err(Code::STORE)
    );
    // TEMP triggers disappear on close. Each restart sees only durable commits.
    for (boundary, expected) in [
        ("UPDATE ON documents", original),
        ("DELETE ON pending_tag_names", original + 1),
    ] {
        store
            .store
            .db
            .execute_batch(&format!(
                "CREATE TEMP TRIGGER interrupt_conversion BEFORE {boundary}
             BEGIN SELECT RAISE(ABORT, 'interrupted'); END;"
            ))
            .unwrap();
        assert_eq!(
            tags::migrate_names(&mut store, &mut catalogue, &Clock, key),
            Err(Code::STORE)
        );
        drop(store);
        drop(catalogue);
        store = docs.open();
        catalogue = tags_db.open();
        assert_eq!(store.pending_tag_names().unwrap(), [ID]);
        assert_eq!(store.load(ID).unwrap().unwrap().revision, expected);
        let cat = tags::catalog(&catalogue, false).unwrap();
        assert_eq!(cat.tags.len(), 1);
        assert_eq!(cat.named("work"), Some([77; 16]));
    }
    tags::migrate_names(&mut store, &mut catalogue, &Clock, key).unwrap();
    assert!(store.pending_tag_names().unwrap().is_empty());
    let saved = store.load(ID).unwrap().unwrap();
    assert_eq!(saved.revision, original + 1);
    assert!(saved.entry.tag_references().unwrap()[&[77; 16]].1);
    assert_eq!(catalogue.load([77; 16]).unwrap().unwrap().revision, 1);
    // Simulate an adapter returning a cursor for a nonexistent document.
    store
        .store
        .db
        .execute_batch(
            "CREATE TEMP TABLE pending_tag_names(id BLOB PRIMARY KEY);
         INSERT INTO pending_tag_names VALUES(zeroblob(16));",
        )
        .unwrap();
    assert_eq!(
        tags::migrate_names(&mut store, &mut catalogue, &Clock, key),
        Err(Code::STORE)
    );
}

#[test]
fn operations_report_the_pending_review_and_its_resolution() {
    use crate::operations::{self, Code, Host, Key, format_id, journal};
    use serde_json::{json, to_value};
    struct Unused;
    impl Host for Unused {
        fn now_ms(&self) -> operations::Result<u64> {
            panic!("no decision to date")
        }
        fn new_id(&self) -> operations::Result<DocumentId> {
            panic!("no record to create")
        }
    }
    let f = Fixture::new();
    let mut store = f.create();
    under_review(&f, &mut store);
    let id = format_id(&ID);
    let revision = store.load(ID).unwrap().unwrap().revision;
    assert_eq!(
        to_value(journal::reviews(&store).unwrap()).unwrap(),
        json!([{"source": id, "revision":revision, "sequence":2, "purge":false}])
    );
    // The received change is settled before a conflict inside the record.
    let key = Key {
        amk: &A,
        version: 1,
    };
    assert_eq!(
        journal::resolve_entry_review(&mut store, &Unused, key, &id, Some(revision), "restore"),
        Err(Code::TRASH_REVIEW_REQUIRED)
    );
    let (review, action) =
        journal::select_review(&store, &id, Some(revision), Some(2), "accept-remote").unwrap();
    let result = journal::resolve_review(
        &mut store,
        review,
        action,
        key,
        9,
        |_, _| panic!("no copy selected"),
        |_| panic!("no purge"),
    )
    .unwrap();
    assert_eq!(
        to_value(journal::Resolved::from(result)).unwrap(),
        json!({"copy":null,"missingAttachments":0,"omittedAttachments":[],"followersDeferred":false})
    );
    assert!(journal::reviews(&store).unwrap().is_empty());
}

#[test]
fn outgoing_holds_require_a_transition_head_and_a_definitive_outcome() {
    let f = Fixture::new();
    let mut s = f.create();
    under_review(&f, &mut s);
    let id = outbox(&f)[0].context.item_id;
    let other =
        Entry::create([42; 16], 1, s.replica(), budget(), 1, "2026-11-12", "other").unwrap();
    s.local_commit(&other, None, &A, 1).unwrap();
    let change_reason = |s: &SyncStore, reason: u8| {
        s.store
            .db
            .execute("UPDATE mailbox.waiting SET reason=?1", [reason])
            .unwrap();
    };
    for reason in [WAIT_DEPENDENCIES, WAIT_UNAPPLIED, WAIT_BEHIND] {
        change_reason(&s, reason);
        assert!(s.transition_holds().unwrap().is_empty(), "reason {reason}");
    }
    change_reason(&s, WAIT_START);
    assert_eq!(s.transition_holds().unwrap(), BTreeSet::from([id]));
    s.mark_sent(&[id]).unwrap();
    assert!(s.transition_holds().unwrap().is_empty());
    assert!(!s.refused(id, Refusal::BlobMissing).unwrap());
    assert!(s.transition_holds().unwrap().is_empty());
    assert!(!s.refused(id, Refusal::DocPurged).unwrap());
    drop(s);
    let mut s = f.open();
    assert_eq!(s.transition_holds().unwrap(), BTreeSet::from([id]));
    change_reason(&s, WAIT_BEHIND);
    assert!(s.transition_holds().unwrap().is_empty());
    s.mark_sent(&[id]).unwrap();
    change_reason(&s, WAIT_REVIEW);
    assert!(
        s.transition_holds().unwrap().is_empty(),
        "new attempt unanswered"
    );
}

#[test]
fn a_never_sent_purge_is_not_a_transition_hold() {
    let f = Fixture::new();
    let mut s = f.create();
    let e = bootstrap(&f, &mut s);
    let mut d = s.load(ID).unwrap().unwrap();
    d.entry.edit_at(5_000, |e| e.mark_deleted(5)).unwrap();
    s.local_commit(&d.entry, Some(d.revision), &A, 1).unwrap();
    let revision = s.load(ID).unwrap().unwrap().revision;
    s.purge(ID, revision, &A, 1, 5).unwrap();
    let queue = LockedMailbox::open(&f.path(), O).unwrap().queued().unwrap();
    assert_eq!(queue.len(), 1);
    assert_eq!(queue[0].item.context.kind, sync_item_v1::Kind::Purge);
    assert!(!queue[0].sent);

    // Seed the overlap directly: the public purge operation itself refuses
    // records that already have waiting items.
    let mut newer = remote(&e);
    newer.forget_history().unwrap();
    let later = delivery(&newer.snapshot().unwrap(), 2);
    let tx = s.store.db.transaction().unwrap();
    assert!(keep_waiting(&tx, later.seq, &later.item, WAIT_START, false).unwrap());
    tx.commit().unwrap();
    assert_eq!(s.waiting_items().unwrap(), 1);
    assert!(s.transition_holds().unwrap().is_empty());
}

#[test]
fn killing_refusal_writer_keeps_hold_and_unsettled_marker_atomic() {
    for phase in 1..=3 {
        let f = Fixture::new();
        let mut s = f.create();
        under_review(&f, &mut s);
        let id = outbox(&f)[0].context.item_id;
        s.mark_sent(&[id]).unwrap();
        s.mark_sent(&[id]).unwrap();
        drop(s);
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "native_store::sync::tests::crash_child_helper"])
            .env("PT_SYNC_CRASH", &f.0)
            .env("PT_SYNC_PHASE", phase.to_string())
            .env("PT_SYNC_MODE", "refuse")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while !f.0.join("ready").exists() {
            assert!(
                child.try_wait().unwrap().is_none(),
                "child exited in phase {phase}"
            );
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "timed out in phase {phase}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        let mut s = f.open();
        let suspect: Option<Vec<u8>> = s
            .store
            .db
            .query_row("SELECT suspect FROM sync_control WHERE id=1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(s.transition_holds().unwrap().contains(&id), phase == 3);
        assert_eq!(suspect.is_some(), phase == 3);
        assert_eq!(outbox(&f)[0].context.item_id, id);
        if phase < 3 {
            assert!(!s.refused(id, Refusal::StaleEpoch).unwrap());
        }
        assert_eq!(s.verify_device_progress(10), Ok(()));
        assert_eq!(s.verify_device_progress(11), Err(Error::RestoreRequired));
    }
}

fn give_base_back(s: &SyncStore) {
    s.store
        .db
        .execute_batch("INSERT INTO sync_bases SELECT * FROM kept_base;")
        .unwrap();
}
#[test]
fn a_review_holds_only_its_document_and_what_follows_queues_behind_it() {
    let f = Fixture::new();
    let mut s = f.create();
    let mut r = under_review(&f, &mut s);
    assert_eq!((s.cursor().unwrap(), s.waiting_reviews().unwrap()), (2, 1));
    // A later change of the document queues behind the epoch, in order.
    let v = r.version();
    r.splice(0, 0, "remote ").unwrap();
    f.transport()
        .receive(&delivery(&r.changes_since(&v).unwrap(), 3))
        .unwrap();
    assert_eq!(s.apply_next_at(&A, 1, 9).unwrap(), ApplyResult::Waiting(3));
    // Another document is applied and can be compacted.
    let other =
        Entry::create([42; 16], 1, s.replica(), budget(), 1, "2026-11-12", "other").unwrap();
    f.transport()
        .receive(&delivery(&other.snapshot().unwrap(), 4))
        .unwrap();
    assert_eq!(s.apply_next_at(&A, 1, 9).unwrap(), ApplyResult::Applied(4));
    assert_eq!(s.load([42; 16]).unwrap().unwrap().entry.markdown(), "other");
    assert!(s.compaction_snapshot(ID, &A, 1).unwrap().is_none());
    // Later snapshots of the new epoch are starts too: each takes the place
    // of the start that waited, so one waits, not one per compaction.
    for seq in [5, 6] {
        f.transport()
            .receive(&delivery_as(
                &r.snapshot().unwrap(),
                seq,
                sync_item_v1::Kind::Snapshot,
                Some(seq - 1),
            ))
            .unwrap();
        assert_eq!(
            s.apply_next_at(&A, 1, 9).unwrap(),
            ApplyResult::NeedsReview(seq)
        );
    }
    assert_eq!(waiting_reasons(&s), [3, 2]);
    assert_eq!(s.waiting_reviews().unwrap(), 1);
    assert_eq!(s.cursor().unwrap(), 6);
    assert_eq!(s.load(ID).unwrap().unwrap().entry.epoch(), 1);
    // Tried again it still needs the review, and nothing behind it moves.
    s.retry_waiting(&A, 1, 9).unwrap();
    assert_eq!(waiting_reasons(&s), [3, 2]);
    assert_eq!(
        s.load(ID).unwrap().unwrap().entry.markdown(),
        "later SECRET"
    );
    // Once it can carry the edit, it installs and what queued follows.
    give_base_back(&s);
    s.retry_waiting(&A, 1, 9).unwrap();
    assert_eq!(s.waiting_items().unwrap(), 0);
    let e = s.load(ID).unwrap().unwrap().entry;
    assert_eq!(e.epoch(), 2);
    assert_eq!(e.markdown(), "remote SECRET");
    // The unsent edit is not lost: it went into a copy the notice points at.
    let copy = s
        .notices()
        .unwrap()
        .iter()
        .find_map(|n| n.copy)
        .expect("a copy of the unsent edit");
    assert!(
        s.load(copy)
            .unwrap()
            .unwrap()
            .entry
            .markdown()
            .contains("later")
    );
    drop(s);
    assert_eq!(f.open().waiting_items().unwrap(), 0);
}
#[test]
fn a_newer_epoch_takes_the_place_of_one_that_waited_for_review() {
    let f = Fixture::new();
    let mut s = f.create();
    let mut r = under_review(&f, &mut s);
    let next = r.forget_history().unwrap();
    assert_eq!(next.epoch, 3);
    f.transport()
        .receive(&delivery_as(&next, 3, sync_item_v1::Kind::Epoch, None))
        .unwrap();
    let step = s.apply_next_at(&A, 1, 9).unwrap();
    assert_eq!(s.cursor().unwrap(), 3);
    let epochs: Vec<Vec<u8>> = {
        let mut q = s
            .store
            .db
            .prepare("SELECT epoch FROM mailbox.waiting")
            .unwrap();
        q.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    match step {
        // It needs the review itself: it alone waits.
        ApplyResult::NeedsReview(3) => assert_eq!(epochs, [3u64.to_be_bytes().to_vec()]),
        // It carried the local work: nothing waits.
        ApplyResult::Applied(3) => {
            assert!(epochs.is_empty());
            assert_eq!(s.load(ID).unwrap().unwrap().entry.epoch(), 3);
        }
        other => panic!("{other:?}"),
    }
}
#[test]
fn a_change_that_waits_for_its_epoch_is_not_refused_by_an_older_document() {
    // A change of epoch 2 arrives for a document this store does not have.
    let f = Fixture::new();
    let mut s = f.create();
    let mut r = remote(&doc(&s));
    let first = r.snapshot().unwrap();
    let start = r.forget_history().unwrap();
    let v = r.version();
    r.splice(0, 0, "new ").unwrap();
    f.transport()
        .receive(&delivery(&r.changes_since(&v).unwrap(), 1))
        .unwrap();
    assert_eq!(s.apply_next_at(&A, 1, 9).unwrap(), ApplyResult::Waiting(1));
    // The document arrives in epoch 1: the change is left alone.
    f.transport().receive(&delivery(&first, 2)).unwrap();
    assert_eq!(s.apply_next_at(&A, 1, 9).unwrap(), ApplyResult::Applied(2));
    assert_eq!(waiting_reasons(&s), [1]);
    assert!(s.notices().unwrap().is_empty());
    // Its epoch starts: now it applies.
    f.transport()
        .receive(&delivery_as(&start, 3, sync_item_v1::Kind::Epoch, None))
        .unwrap();
    assert_eq!(s.apply_next_at(&A, 1, 9).unwrap(), ApplyResult::Applied(3));
    assert_eq!(s.waiting_items().unwrap(), 0);
    let e = s.load(ID).unwrap().unwrap().entry;
    assert_eq!((e.epoch(), e.markdown()), (2, r.markdown()));
}
#[test]
fn a_fault_of_this_store_does_not_mark_a_sound_item_as_refused() {
    let f = Fixture::new();
    let mut s = f.create();
    let e = bootstrap(&f, &mut s);
    let (c, states) = chain(&e);
    let good: Vec<u8> = s
        .store
        .db
        .query_row("SELECT snapshot FROM documents", [], |r| r.get(0))
        .unwrap();
    s.store
        .db
        .execute("UPDATE documents SET snapshot=X'010203'", [])
        .unwrap();
    f.transport().receive(&delivery(&c[0], 2)).unwrap();
    assert_eq!(s.apply_next(&A, 1), Err(Error::InvalidDocument));
    assert_eq!((s.cursor().unwrap(), s.waiting_items().unwrap()), (1, 0));
    assert!(s.notices().unwrap().is_empty());
    // The same fault while a row is tried again leaves the row as it was.
    s.store
        .db
        .execute("UPDATE documents SET snapshot=?1", [&good])
        .unwrap();
    f.transport().receive(&delivery(&c[2], 3)).unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Applied(2));
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Waiting(3));
    s.store
        .db
        .execute("UPDATE sync_bases SET snapshot=X'010203'", [])
        .unwrap();
    f.transport().receive(&delivery(&c[1], 4)).unwrap();
    let _ = s.apply_next(&A, 1);
    assert!(!waiting_reasons(&s).contains(&6));
    assert!(s.notices().unwrap().is_empty());
    let _ = states;
}
#[test]
fn a_refused_item_stays_in_the_inbox_when_there_is_no_room() {
    let f = Fixture::new();
    let mut s = f.create();
    bootstrap(&f, &mut s);
    // One waiting item of the whole byte allowance.
    s.store
        .db
        .execute_batch(
            "INSERT INTO mailbox.waiting(doc,seq,reason,kind,epoch,ciphertext)
            VALUES(X'2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a',X'00',1,1,X'0000000000000001',zeroblob(67108864));",
        )
        .unwrap();
    let bad = Packet {
        doc_id: ID,
        epoch: 1,
        bytes: vec![1, 2, 3],
    };
    f.transport().receive(&delivery(&bad, 2)).unwrap();
    assert_eq!(
        s.apply_next(&A, 1).unwrap(),
        ApplyResult::PendingDependencies
    );
    assert_eq!((s.cursor().unwrap(), s.waiting_items().unwrap()), (1, 1));
    assert!(s.notices().unwrap().is_empty());
    s.store
        .db
        .execute("DELETE FROM mailbox.waiting", [])
        .unwrap();
    assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Waiting(2));
    assert_eq!(waiting_reasons(&s), [6]);
}
#[test]
fn a_kill_while_a_waiting_item_is_applied_leaves_both_or_neither() {
    for phase in 1..=4 {
        let f = Fixture::new();
        let mut s = f.create();
        let e = bootstrap(&f, &mut s);
        let (c, states) = chain(&e);
        f.transport().receive(&delivery(&c[1], 2)).unwrap();
        assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Waiting(2));
        f.transport().receive(&delivery(&c[0], 3)).unwrap();
        drop(s);
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "native_store::sync::tests::crash_child_helper",
                "--nocapture",
            ])
            .env("PT_SYNC_CRASH", &f.0)
            .env("PT_SYNC_PHASE", phase.to_string())
            .env("PT_SYNC_MODE", "apply")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while !f.0.join("ready").exists() {
            if let Some(exit) = child.try_wait().unwrap() {
                panic!("child ended early {phase}: {exit}")
            }
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "timed out {phase}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        let mut s = f.open();
        let text = s.load(ID).unwrap().unwrap().entry.markdown();
        let state = (s.cursor().unwrap(), s.waiting_items().unwrap(), text);
        if phase < 4 {
            assert_eq!(state, (2, 1, e.markdown()), "phase {phase}");
            assert_eq!(s.apply_next(&A, 1).unwrap(), ApplyResult::Applied(3));
        } else {
            assert_eq!(state, (3, 0, states[1].markdown()), "phase {phase}");
        }
        assert_eq!(s.waiting_items().unwrap(), 0);
        assert_eq!(
            s.load(ID).unwrap().unwrap().entry.markdown(),
            states[1].markdown()
        );
    }
}
/// Another connection moves the layout version of one file or both.
fn set_versions(f: &Fixture, main: i64, mailbox: i64) {
    let db = keyed(&f.path(), &K).unwrap();
    attach(&db, &f.path()).unwrap();
    db.execute_batch(&format!(
        "BEGIN IMMEDIATE; PRAGMA main.user_version={main}; PRAGMA mailbox.user_version={mailbox}; COMMIT;"
    ))
    .unwrap();
}
#[test]
fn an_open_store_stops_writing_when_the_layout_versions_stop_agreeing() {
    let f = Fixture::new();
    let mut s = f.create();
    bootstrap(&f, &mut s);
    let mut transport = f.transport();
    let item = outbox_item(&f, &mut s);
    let state = |s: &SyncStore| {
        (
            s.load(ID).unwrap().unwrap().revision,
            queue_text(&f),
            queued(s),
        )
    };
    let before = state(&s);
    for (main, mailbox) in [(1, 2), (2, 1), (99, 99)] {
        set_versions(&f, main, mailbox);
        let mut d = s.load(ID).unwrap().unwrap();
        d.entry.splice(0, 0, "x").unwrap();
        assert_eq!(
            s.local_commit(&d.entry, Some(d.revision), &A, 1)
                .map(|_| ()),
            Err(Error::InvalidSchema),
            "{main}/{mailbox}"
        );
        assert_eq!(
            s.request_forget(ID, d.revision),
            Err(Error::InvalidSchema),
            "{main}/{mailbox}"
        );
        set_versions(&f, 1, 1);
        assert_eq!(state(&s), before, "{main}/{mailbox}");
    }
    // The transport sees only the mailbox file; an unknown layout stops it.
    set_versions(&f, 99, 99);
    assert_eq!(
        transport.receive(&Delivery {
            seq: 2,
            item: item.clone()
        }),
        Err(Error::InvalidSchema)
    );
    set_versions(&f, 2, 2);
    assert_eq!(transport.receive(&Delivery { seq: 2, item }), Ok(true));
    edit(&mut s, ID, 0, "y");
}
/// An item of this store, taken out of its queue to be delivered back.
fn outbox_item(f: &Fixture, s: &mut SyncStore) -> EncryptedItem {
    edit(s, ID, 0, "q");
    let item = outbox(f).remove(0);
    drop_queue(s);
    item
}
fn drop_queue(s: &SyncStore) {
    s.store
        .db
        .execute_batch(
            "DELETE FROM mailbox.outbox_kind; DELETE FROM mailbox.outbox_order;
            DELETE FROM mailbox.outbox; DELETE FROM sync_pending;",
        )
        .unwrap();
}
/// The queued items, as bytes that compare.
fn queue_text(f: &Fixture) -> Vec<Vec<u8>> {
    outbox(f).into_iter().map(|i| i.ciphertext).collect()
}
fn fenced(s: &SyncStore) -> i64 {
    s.store
        .db
        .query_row("SELECT count(*) FROM mailbox.quarantine", [], |r| r.get(0))
        .unwrap()
}
fn drop_waiting_rows(s: &SyncStore) {
    s.store
        .db
        .execute("DELETE FROM mailbox.waiting", [])
        .unwrap();
}
#[test]
fn backup_waits_for_inbound_purge_until_a_valid_disposition() {
    let f = Fixture::new();
    let mut store = f.create();
    let entry = bootstrap(&f, &mut store);
    let mut incoming = delivery(&entry.snapshot().unwrap(), 2);
    incoming.item.context.kind = sync_item_v1::Kind::Purge; // invalidates tag
    f.transport().receive(&incoming).unwrap();
    assert!(store.backup_history_pending(&A).unwrap());
    store.apply_next(&A, 1).unwrap();
    assert_eq!(store.unverified().unwrap().len(), 1);
    assert!(!store.backup_history_pending(&A).unwrap());
}
#[test]
fn backup_waits_for_future_epoch_change_before_the_epoch_arrives() {
    let f = Fixture::new();
    let mut store = f.create();
    let entry = bootstrap(&f, &mut store);
    let mut next = remote(&entry);
    next.forget_history().unwrap();
    let version = next.version();
    next.splice(0, 0, "later").unwrap();
    let change = next.changes_since(&version).unwrap();
    let delivery = delivery_as(&change, 2, sync_item_v1::Kind::Change, None);
    f.transport().receive(&delivery).unwrap();
    assert!(store.backup_history_pending(&A).unwrap());
    assert_eq!(store.apply_next(&A, 1), Err(Error::WrongEpoch));
    assert!(store.backup_history_pending(&A).unwrap());
}

#[test]
fn backup_waits_for_a_new_epoch_snapshot_including_a_missing_key() {
    let f = Fixture::new();
    let mut store = f.create();
    let entry = bootstrap(&f, &mut store);
    let mut next = remote(&entry);
    let first = entry.snapshot().unwrap();
    let later = next.forget_history().unwrap();
    let ordinary = delivery_as(&first, 2, sync_item_v1::Kind::Snapshot, Some(1));
    f.transport().receive(&ordinary).unwrap();
    assert!(!store.backup_history_pending(&A).unwrap());
    assert_eq!(
        store.apply_next_at(&A, 1, 10).unwrap(),
        ApplyResult::Applied(2)
    );

    let new_amk = [33; 32];
    let mut replacement = delivery_as(&later, 3, sync_item_v1::Kind::Snapshot, Some(2));
    replacement.item.context.key_version = 3;
    replacement.item.ciphertext =
        sync_item_v1::seal(&new_amk, &replacement.item.context, &later.bytes).unwrap();
    f.transport().receive(&replacement).unwrap();
    assert!(store.backup_history_pending(&A).unwrap());
    assert_eq!(store.quarantine_next().unwrap(), Some(3));
    assert!(
        store.backup_history_pending(&A).unwrap(),
        "a missing key is not a rejection"
    );
    store.add_key(3, &new_amk).unwrap();
    assert!(
        store.backup_history_pending(&A).unwrap(),
        "a verified replacement still awaits application"
    );
}

#[test]
fn a_document_with_a_waiting_item_is_not_compacted_forgotten_or_purged() {
    let f = Fixture::new();
    let mut s = f.create();
    bootstrap(&f, &mut s);
    assert!(s.compaction_snapshot(ID, &A, 1).unwrap().is_some());
    store_waiting_row(&s);
    assert!(
        s.compaction_snapshot(ID, &A, 1).unwrap().is_none(),
        "its snapshot would cover the item it has not applied"
    );
    // A new forget request is refused and leaves the store as it was: the
    // queued edit stays queued, nothing is fenced and no request is kept.
    edit(&mut s, ID, 0, "x");
    let before = (queue_text(&f), queued(&s), fenced(&s));
    let rev = s.load(ID).unwrap().unwrap().revision;
    assert_eq!(s.request_forget(ID, rev), Err(Error::Unseen));
    assert!(!s.forget_requested(ID).unwrap());
    assert_eq!(s.forget_requests().unwrap(), 0);
    assert!(!s.backup_history_pending(&A).unwrap());
    assert_eq!((queue_text(&f), queued(&s), fenced(&s)), before);
    assert_eq!(before.0.len(), 1);
    // Neither is the immediate forget of a store that has synced.
    let kept = s.load(ID).unwrap().unwrap();
    assert_eq!(
        s.forget_history(ID, rev, &A, 1).map(|_| ()),
        Err(Error::Unseen)
    );
    let now = s.load(ID).unwrap().unwrap();
    assert_eq!(
        (now.revision, now.entry.snapshot().unwrap().bytes),
        (kept.revision, kept.entry.snapshot().unwrap().bytes)
    );
    assert_eq!((queue_text(&f), queued(&s), fenced(&s)), before);
    // A request made before the item arrived makes no epoch while it waits.
    drop_waiting_rows(&s);
    let rev = s.load(ID).unwrap().unwrap().revision;
    s.request_forget(ID, rev).unwrap();
    store_waiting_row(&s);
    assert_eq!(s.prepare_forgets(&A, 1).unwrap(), 0);
    assert_eq!(s.forget_requests().unwrap(), 1);
    assert!(s.backup_history_pending(&A).unwrap());
    assert!(outbox(&f).is_empty(), "no epoch item was queued");
    drop_waiting_rows(&s);
    assert_eq!(s.prepare_forgets(&A, 1).unwrap(), 1);
}
#[test]
fn a_document_with_a_waiting_item_is_not_purged_and_the_store_is_not_local() {
    let f = Fixture::new();
    let mut s = f.create();
    bootstrap(&f, &mut s);
    let mut d = s.load(ID).unwrap().unwrap();
    d.entry.mark_deleted(5).unwrap();
    s.local_commit(&d.entry, Some(d.revision), &A, 1).unwrap();
    let rev = s.load(ID).unwrap().unwrap().revision;
    store_waiting_row(&s);
    assert_eq!(s.purge(ID, rev, &A, 1, 9), Err(Error::Unseen));
    assert!(!s.is_retired(ID).unwrap());
    assert_eq!(s.waiting_items().unwrap(), 1);
    // Thirty days in the trash: due, and still refused, so a round skips it.
    let late = 5 + 31 * 24 * 60 * 60;
    assert!(s.purge_due(ID, late).unwrap().is_some());
    assert_eq!(s.purge(ID, rev, &A, 1, late), Err(Error::Unseen));
    assert!(!s.is_retired(ID).unwrap());
    drop_waiting_rows(&s);
    s.purge(ID, rev, &A, 1, 9).unwrap();
    assert!(s.is_retired(ID).unwrap());
    assert!(s.backup_history_pending(&A).unwrap());
    let marker = outbox(&f).pop().unwrap();
    s.acknowledge(marker.context.item_id, 2).unwrap();
    assert!(!s.backup_history_pending(&A).unwrap());
    // A waiting item is a sign of a server: such a store never turns local.
    let g = Fixture::new();
    let mut t = g.create();
    t.local_commit(&doc(&t), None, &A, 1).unwrap();
    store_waiting_row(&t);
    assert!(!t.keep_local().unwrap());
    drop_waiting_rows(&t);
    assert!(t.keep_local().unwrap());
}
fn queued(s: &SyncStore) -> (i64, i64) {
    let n = |sql: &str| -> i64 { s.store.db.query_row(sql, [], |r| r.get(0)).unwrap() };
    (
        n("SELECT count(*) FROM mailbox.outbox")
            + n("SELECT count(*) FROM mailbox.outbox_kind")
            + n("SELECT count(*) FROM mailbox.outbox_order"),
        n("SELECT count(*) FROM sync_pending"),
    )
}
#[test]
fn paused_edits_fold_existing_queue_and_pending_snapshots_across_reopen() {
    let f = Fixture::new();
    let mut s = f.create();
    let mut entry = doc(&s);
    let first = s.local_commit(&entry, None, &A, 1).unwrap();
    entry.splice(0, 0, "B").unwrap();
    let second = s.local_commit(&entry, Some(first.revision), &A, 1).unwrap();
    s.set_sync_selected(false).unwrap();
    drop(s);
    let mut s = f.open();
    assert_eq!(queued(&s), (4, 2));
    entry.splice(0, 0, "C").unwrap();
    let last = s
        .local_commit(&entry, Some(second.revision), &A, 1)
        .unwrap();
    // A sender that read the queue before this commit must re-read the batch.
    assert_eq!(
        s.mark_sent(&[last.item_id, first.item_id]),
        Err(Error::StaleRevision)
    );
    drop(s);
    let s = f.open();
    assert_eq!(queued(&s), (2, 1));
    let queue = LockedMailbox::open(&f.path(), O).unwrap().queued().unwrap();
    assert!(!queue[0].sent);
    assert_eq!(queue[0].item.context.item_id, last.item_id);
    assert_eq!(s.load(ID).unwrap().unwrap().entry.markdown(), "CBSECRET");
}

fn numbered(n: u32) -> DocumentId {
    let mut id = [7; 16];
    id[..4].copy_from_slice(&n.to_be_bytes());
    id
}
#[test]
fn enrolled_without_any_round_preserves_unattempted_work_after_reopen() {
    let f = Fixture::new();
    let mut s = f.create();
    s.mark_account().unwrap();
    s.local_commit(&doc(&s), None, &A, 1).unwrap();
    let before = queued(&s);
    drop(s);
    let mut s = f.open();
    assert!(!s.keep_local().unwrap());
    assert!(!s.is_local());
    assert_eq!(before, queued(&s));
    assert!(before.1 > 0);
}

#[test]
fn a_store_without_an_account_queues_nothing_and_has_no_record_limit() {
    let f = Fixture::new();
    let mut s = f.create();
    assert!(s.keep_local().unwrap());
    for n in 0..=QUEUE_LIMIT as u32 {
        let e = Entry::create(numbered(n), 1, s.replica(), budget(), 1, "2026-11-12", "x").unwrap();
        s.local_commit(&e, None, &A, 1).unwrap();
    }
    assert_eq!(queued(&s), (0, 0));
    let mut first = s.load(numbered(0)).unwrap().unwrap();
    first.entry.splice(0, 0, "y").unwrap();
    let c = s
        .local_commit(&first.entry, Some(first.revision), &A, 1)
        .unwrap();
    assert_eq!(c.revision, 2);
    assert!(s.is_local());
    assert_eq!(
        s.request_forget(numbered(0), c.revision),
        Err(Error::InvalidSequence),
        "nothing would ever make its epoch item"
    );
    drop(s);
    let mut s = f.open();
    assert!(!s.is_local(), "the mode is not stored");
    assert!(s.keep_local().unwrap());
    assert_eq!(s.load(numbered(0)).unwrap().unwrap().entry.markdown(), "yx");
    assert_eq!(
        s.load(numbered(QUEUE_LIMIT as u32))
            .unwrap()
            .unwrap()
            .revision,
        1
    );
    assert_eq!(queued(&s), (0, 0));
}
#[test]
fn keeping_local_drops_what_an_older_version_queued_and_keeps_the_records() {
    let f = Fixture::new();
    let mut s = f.create();
    let mut e = doc(&s);
    let first = s.local_commit(&e, None, &A, 1).unwrap();
    e.splice(0, 0, "more ").unwrap();
    let second = s.local_commit(&e, Some(first.revision), &A, 1).unwrap();
    assert_eq!(queued(&s), (4, 2));
    drop(s);
    let mut s = f.open();
    assert!(s.keep_local().unwrap());
    assert_eq!(queued(&s), (0, 0));
    let kept = s.load(ID).unwrap().unwrap();
    assert_eq!(
        (kept.revision, kept.entry.markdown()),
        (second.revision, "more SECRET".into())
    );
    // History and deletion work at once and queue nothing either.
    s.forget_history(ID, kept.revision, &A, 1).unwrap();
    let mut e = s.load(ID).unwrap().unwrap();
    assert_eq!(
        (e.entry.epoch(), e.entry.markdown()),
        (2, "more SECRET".into())
    );
    e.entry.splice(0, 5, "").unwrap();
    s.local_commit(&e.entry, Some(e.revision), &A, 1).unwrap();
    assert_eq!(queued(&s), (0, 0));
    let mut e = s.load(ID).unwrap().unwrap();
    e.entry.edit_at(5_000, |x| x.mark_deleted(5)).unwrap();
    let c = s.local_commit(&e.entry, Some(e.revision), &A, 1).unwrap();
    s.purge(ID, c.revision, &A, 1, 5).unwrap();
    assert!(s.load(ID).unwrap().is_none() && s.is_retired(ID).unwrap());
    assert_eq!(queued(&s), (0, 0));
}
#[test]
fn a_store_that_has_synced_is_never_kept_local() {
    let f = Fixture::new();
    let mut s = f.create();
    let mut e = bootstrap(&f, &mut s);
    e.splice(0, 0, "unsent ").unwrap();
    let rev = s.load(ID).unwrap().unwrap().revision;
    s.local_commit(&e, Some(rev), &A, 1).unwrap();
    let before = queued(&s);
    assert_eq!(before, (2, 1));
    assert!(!s.keep_local().unwrap());
    assert_eq!(queued(&s), before);
    e.splice(0, 0, "again ").unwrap();
    s.local_commit(&e, Some(rev + 1), &A, 1).unwrap();
    assert_eq!(queued(&s), (4, 2));
    // So is one queued item that was handed to a transport, ...
    let h = Fixture::new();
    let mut u = h.create();
    let c = u.local_commit(&doc(&u), None, &A, 1).unwrap();
    u.mark_sent(&[c.item_id]).unwrap();
    assert!(!u.keep_local().unwrap());
    assert_eq!(queued(&u), (2, 1));
    // ... and a forget request that waits for a server.
    let i = Fixture::new();
    let mut v = i.create();
    let c = v.local_commit(&doc(&v), None, &A, 1).unwrap();
    v.request_forget(ID, c.revision).unwrap();
    assert!(!v.keep_local().unwrap());
    // A received item that is not applied yet is evidence too.
    let g = Fixture::new();
    let mut t = g.create();
    g.transport()
        .receive(&delivery(&remote(&doc(&t)).snapshot().unwrap(), 1))
        .unwrap();
    assert!(!t.keep_local().unwrap());
}

#[test]
fn latest_snapshot_review_installs_its_head_and_shelves_only_covered_refusals() {
    use sync_item_v1::Kind;
    let f = Fixture::new();
    let mut s = f.create();
    let mut r = under_review(&f, &mut s);
    let old_review = s.sync_review(ID).unwrap().unwrap();
    let invalid = Packet {
        doc_id: ID,
        epoch: r.epoch(),
        bytes: vec![1, 2, 3],
    };
    for seq in [3, 4] {
        f.transport().receive(&delivery(&invalid, seq)).unwrap();
        assert_eq!(
            s.apply_next_at(&A, 1, 9).unwrap(),
            ApplyResult::Waiting(seq)
        );
    }
    // While this start is waiting, incoming changes of its epoch are put
    // behind it, not tried. Seed same-epoch refusals to exercise the coverage
    // filter independently of the later old-epoch cleanup.
    s.store
        .db
        .execute(
            "UPDATE mailbox.waiting SET reason=?1 WHERE reason=?2",
            params![WAIT_UNAPPLIED, WAIT_BEHIND],
        )
        .unwrap();
    r.splice(0, 0, "snapshot head ").unwrap();
    let snapshot = r.snapshot().unwrap();
    f.transport()
        .receive(&delivery_as(&snapshot, 5, Kind::Snapshot, Some(3)))
        .unwrap();
    assert_eq!(
        s.apply_next_at(&A, 1, 9).unwrap(),
        ApplyResult::NeedsReview(5)
    );
    let selected = s.sync_review(ID).unwrap().unwrap();
    assert_eq!(selected.sequence, 5);
    assert!(matches!(
        s.resolve_sync_review(old_review, SyncReviewChoice::AcceptRemote, &A, 1, 10),
        Err(Error::StaleRevision)
    ));
    assert_eq!(s.sync_review(ID).unwrap(), Some(selected));
    assert_eq!(
        waiting_reasons(&s),
        [WAIT_UNAPPLIED, WAIT_UNAPPLIED, WAIT_REVIEW]
    );
    let result = s
        .resolve_sync_review(selected, SyncReviewChoice::AcceptRemote, &A, 1, 10)
        .unwrap();
    assert!(!result.followers_deferred);
    assert_eq!(s.cursor().unwrap(), 5);
    assert!(s.sync_review(ID).unwrap().is_none());
    assert_eq!(s.load(ID).unwrap().unwrap().entry.markdown(), r.markdown());
    assert_eq!(waiting_seqs(&s.store.db, ID, "1").unwrap(), [4]);
    assert!(
        f.transport()
            .quarantined()
            .unwrap()
            .iter()
            .any(|i| { i.context.item_id == [3; 16] && i.ciphertext.is_empty() })
    );
}

#[test]
fn full_notice_queue_defers_followers_but_bad_content_gets_its_own_notice() {
    let f = Fixture::new();
    let mut s = f.create();
    let mut r = under_review(&f, &mut s);
    let v = r.version();
    r.splice(0, 0, "valid follower ").unwrap();
    let invalid = Packet {
        doc_id: ID,
        epoch: r.epoch(),
        bytes: vec![1, 2, 3],
    };
    for (seq, packet) in [(3, r.changes_since(&v).unwrap()), (4, invalid)] {
        f.transport().receive(&delivery(&packet, seq)).unwrap();
        assert_eq!(
            s.apply_next_at(&A, 1, 9).unwrap(),
            ApplyResult::Waiting(seq)
        );
    }
    // Leave just enough space for the decision's notice (which replaces its
    // old review notice), but no space for the invalid follower's notice.
    const FILLER: DocumentId = [42; 16];
    s.store
        .db
        .execute(
            "WITH RECURSIVE c(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM c WHERE i+1<?1)
         INSERT INTO sync_notices(source, old_epoch, new_epoch, reason, edits)
         SELECT ?2, X'0000000000000001', X'0000000000000001', 8, X'' FROM c",
            params![QUEUE_LIMIT, FILLER.as_slice()],
        )
        .unwrap();
    let review = s.sync_review(ID).unwrap().unwrap();
    let result = s
        .resolve_sync_review(review, SyncReviewChoice::AcceptRemote, &A, 1, 10)
        .unwrap();
    assert!(result.followers_deferred);
    drop(s);
    let mut s = f.open();
    assert!(s.sync_review(ID).unwrap().is_none());
    let head = s.load(ID).unwrap().unwrap().entry;
    assert_eq!((head.epoch(), head.markdown().as_str()), (2, "SECRET"));
    assert_eq!(waiting_reasons(&s), [WAIT_BEHIND, WAIT_BEHIND]);
    assert_eq!(s.cursor().unwrap(), 4);
    s.store
        .db
        .execute(
            "DELETE FROM sync_notices WHERE source=?1",
            [FILLER.as_slice()],
        )
        .unwrap();
    s.retry_waiting(&A, 1, 10).unwrap();
    assert_eq!(s.load(ID).unwrap().unwrap().entry.markdown(), r.markdown());
    assert_eq!(waiting_reasons(&s), [WAIT_UNAPPLIED]);
    let notices = s.notices().unwrap();
    assert_eq!(notices.len(), 2);
    assert!(notices.iter().any(|n| n.reason.is_none()));
    assert!(
        notices
            .iter()
            .any(|n| n.reason == Some(RecoveryReason::Unapplied))
    );
    s.retry_waiting(&A, 1, 10).unwrap();
    assert_eq!(waiting_reasons(&s), [WAIT_UNAPPLIED]);
}

#[test]
fn hard_follower_store_error_does_not_report_the_committed_choice_as_failed() {
    let f = Fixture::new();
    let mut s = f.create();
    let mut r = under_review(&f, &mut s);
    let v = r.version();
    r.splice(0, 0, "follower ").unwrap();
    f.transport()
        .receive(&delivery(&r.changes_since(&v).unwrap(), 3))
        .unwrap();
    assert_eq!(s.apply_next_at(&A, 1, 9).unwrap(), ApplyResult::Waiting(3));
    // Invalid persisted routing cannot be classified as bad item content.
    s.store
        .db
        .execute(
            "UPDATE mailbox.waiting SET kind=255 WHERE reason=?1",
            [WAIT_BEHIND],
        )
        .unwrap();
    let review = s.sync_review(ID).unwrap().unwrap();
    let result = s
        .resolve_sync_review(review, SyncReviewChoice::AcceptRemote, &A, 1, 10)
        .unwrap();
    assert!(result.followers_deferred);
    drop(s);
    let mut s = f.open();
    assert!(s.sync_review(ID).unwrap().is_none());
    assert_eq!(s.load(ID).unwrap().unwrap().entry.epoch(), 2);
    assert_eq!(s.retry_waiting(&A, 1, 10), Err(Error::InvalidSchema));
    assert_eq!(waiting_reasons(&s), [WAIT_BEHIND]);
}

#[test]
fn review_kills_leave_only_the_selected_record_atomic_and_restart_followers_in_order() {
    use std::os::unix::process::ExitStatusExt;
    use sync_item_v1::Kind;
    const OTHER: DocumentId = [42; 16];
    for keep in [false, true] {
        for purge in [false, true] {
            for phase in [1, 2] {
                let f = Fixture::new();
                let mut s = f.create();
                let mut r = if purge {
                    let e = bootstrap(&f, &mut s);
                    edit(&mut s, ID, 0, "later ");
                    s.store.db.execute("DELETE FROM sync_bases", []).unwrap();
                    let marker = Packet {
                        doc_id: ID,
                        epoch: 1,
                        bytes: Vec::new(),
                    };
                    f.transport()
                        .receive(&delivery_as(&marker, 2, Kind::Purge, None))
                        .unwrap();
                    assert_eq!(
                        s.apply_next_at(&A, 1, 9).unwrap(),
                        ApplyResult::NeedsReview(2)
                    );
                    remote(&e)
                } else {
                    under_review(&f, &mut s)
                };
                let mut followers = Vec::new();
                for (seq, text) in [(3, " one"), (4, " two")] {
                    let v = r.version();
                    r.splice(r.markdown().chars().count(), 0, text).unwrap();
                    f.transport()
                        .receive(&delivery(&r.changes_since(&v).unwrap(), seq))
                        .unwrap();
                    assert_eq!(
                        s.apply_next_at(&A, 1, 9).unwrap(),
                        ApplyResult::Waiting(seq)
                    );
                    followers.push(r.markdown());
                }
                let other = Entry::create(
                    OTHER,
                    1,
                    s.replica(),
                    budget(),
                    1,
                    "2026-11-12",
                    "another local record",
                )
                .unwrap();
                let mut remote_other = remote(&other);
                let other_start = remote_other.forget_history().unwrap();
                s.local_commit(&other, None, &A, 1).unwrap();
                f.transport()
                    .receive(&delivery_as(&other_start, 5, Kind::Epoch, None))
                    .unwrap();
                assert_eq!(
                    s.apply_next_at(&A, 1, 9).unwrap(),
                    ApplyResult::NeedsReview(5)
                );
                let other_review = s.sync_review(OTHER).unwrap().unwrap();
                let old_review = s.sync_review(ID).unwrap().unwrap();
                let before: Vec<_> = outbox(&f).iter().map(|i| i.context.item_id).collect();
                let other_item = outbox(&f)
                    .into_iter()
                    .find(|i| i.context.doc_id == OTHER)
                    .unwrap()
                    .context
                    .item_id;
                assert_eq!(s.sync_reviews().unwrap().len(), 2);
                drop(s);

                let child = Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "native_store::sync::tests::crash_child_helper"])
                    .env("PT_SYNC_CRASH", &f.0)
                    .env("PT_SYNC_PHASE", phase.to_string())
                    .env(
                        "PT_SYNC_MODE",
                        if keep { "review-copy" } else { "review-accept" },
                    )
                    .spawn()
                    .unwrap();
                let mut child = child;
                let start = Instant::now();
                while !f.0.join("ready").exists() {
                    assert!(
                        child.try_wait().unwrap().is_none(),
                        "child failed for keep={keep} purge={purge} phase={phase}"
                    );
                    if start.elapsed() > Duration::from_secs(20) {
                        child.kill().unwrap();
                        child.wait().unwrap();
                        panic!("review child timed out");
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                child.kill().unwrap();
                assert_eq!(child.wait().unwrap().signal(), Some(9));

                let mut s = f.open();
                assert_eq!(s.cursor().unwrap(), 5);
                assert_eq!(s.sync_review(OTHER).unwrap(), Some(other_review));
                assert_eq!(
                    s.load(OTHER).unwrap().unwrap().entry.markdown(),
                    "another local record"
                );
                if phase == 1 {
                    assert_eq!(s.sync_review(ID).unwrap(), Some(old_review));
                    assert_eq!(s.waiting_items().unwrap(), 4);
                    assert_eq!(
                        s.load(ID).unwrap().unwrap().entry.markdown(),
                        "later SECRET"
                    );
                    assert_eq!(s.document_ids(10).unwrap().len(), 2);
                    assert_eq!(
                        outbox(&f)
                            .iter()
                            .map(|i| i.context.item_id)
                            .collect::<Vec<_>>(),
                        before
                    );
                    assert!(
                        s.notices()
                            .unwrap()
                            .iter()
                            .all(|n| n.copy.is_none() && n.reason.is_some())
                    );
                    // A changed local head invalidates an already prepared copy.
                    let prepared = s
                        .prepare_review_copy(old_review, 10, |_, _| panic!("no media"))
                        .unwrap();
                    edit(&mut s, ID, 0, "new ");
                    assert!(matches!(
                        s.resolve_sync_review(
                            old_review,
                            SyncReviewChoice::KeepCopy(prepared),
                            &A,
                            1,
                            10
                        ),
                        Err(Error::StaleRevision)
                    ));
                    assert_eq!(
                        s.sync_review(ID).unwrap().unwrap().sequence,
                        old_review.sequence
                    );
                    assert_eq!(s.document_ids(10).unwrap().len(), 2);
                    continue;
                }

                assert!(s.sync_review(ID).unwrap().is_none());
                assert_eq!(s.waiting_items().unwrap(), if purge { 1 } else { 3 });
                let notices = s.notices().unwrap();
                let related: Vec<_> = notices.iter().filter(|n| n.source == ID).collect();
                assert_eq!(related.len(), 1);
                assert!(related[0].reason.is_none());
                assert_eq!(related[0].copy.is_some(), keep);
                let queue = outbox(&f);
                assert_eq!(queue.len(), if keep { 2 } else { 1 });
                assert!(queue.iter().any(|i| i.context.item_id == other_item));
                if let Some(copy) = related[0].copy {
                    assert_eq!(
                        s.load(copy).unwrap().unwrap().entry.markdown(),
                        "later SECRET"
                    );
                    assert!(queue.iter().any(|i| i.context.doc_id == copy));
                }
                if purge {
                    assert!(s.is_retired(ID).unwrap());
                    assert!(s.load(ID).unwrap().is_none());
                } else {
                    assert_eq!(s.load(ID).unwrap().unwrap().entry.markdown(), "SECRET");
                    // Capture each actual intermediate save, not only CRDT convergence.
                    s.store.db.execute_batch("CREATE TEMP TABLE applied(epoch, snapshot); CREATE TEMP TRIGGER capture AFTER UPDATE ON documents BEGIN INSERT INTO applied VALUES(new.epoch,new.snapshot); END;").unwrap();
                    let v = r.version();
                    r.splice(r.markdown().chars().count(), 0, " three").unwrap();
                    followers.push(r.markdown());
                    f.transport()
                        .receive(&delivery(&r.changes_since(&v).unwrap(), 6))
                        .unwrap();
                    assert_eq!(s.apply_next_at(&A, 1, 10).unwrap(), ApplyResult::Applied(6));
                    let actual: Vec<_> = s
                        .store
                        .db
                        .prepare("SELECT epoch,snapshot FROM applied ORDER BY rowid")
                        .unwrap()
                        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                        .unwrap()
                        .map(|x| {
                            let (epoch, bytes) = x.unwrap();
                            Entry::from_snapshot(
                                &Packet {
                                    doc_id: ID,
                                    epoch: number(epoch).unwrap(),
                                    bytes,
                                },
                                s.replica(),
                                budget(),
                            )
                            .unwrap()
                            .markdown()
                        })
                        .collect();
                    assert_eq!(actual, followers);
                }
                assert_eq!(s.waiting_items().unwrap(), 1);
                assert_eq!(s.sync_review(OTHER).unwrap(), Some(other_review));
                assert!(matches!(
                    s.resolve_sync_review(old_review, SyncReviewChoice::AcceptRemote, &A, 1, 10),
                    Err(Error::StaleRevision)
                ));
            }
        }
    }
}

#[test]
fn purge_discard_only_covers_classified_rows_after_restart() {
    for reason in 1u8..=7 {
        let f = Fixture::new();
        let mut s = f.create();
        bootstrap(&f, &mut s);
        let mut d = s.load(ID).unwrap().unwrap();
        d.entry.mark_deleted(5).unwrap();
        s.local_commit(&d.entry, Some(d.revision), &A, 1).unwrap();
        let rev = s.load(ID).unwrap().unwrap().revision;
        s.store.db.execute("INSERT INTO mailbox.waiting(doc,seq,reason,kind,epoch,ciphertext) VALUES(?1,?2,?3,1,?4,X'FF')",
            params![ID.as_slice(),10u64.to_be_bytes().as_slice(),reason,1u64.to_be_bytes().as_slice()]).unwrap();
        for discard in [false, true] {
            assert_eq!(
                s.purge_confirmed(ID, rev, &A, 1, 9, discard),
                if discard && matches!(reason, 6 | 7) {
                    Ok(())
                } else {
                    Err(Error::Unseen)
                }
            );
            drop(s);
            s = f.open();
            if discard && matches!(reason, 6 | 7) {
                assert!(s.is_retired(ID).unwrap());
            } else {
                assert_eq!(s.load(ID).unwrap().unwrap().revision, rev);
                assert_eq!(waiting_reasons(&s), [reason]);
            }
        }
    }
}

#[test]
fn abandon_and_confirmed_purge_preserve_transition_and_rollback_on_veto() {
    let f = Fixture::new();
    let mut s = f.create();
    bootstrap(&f, &mut s);
    let mut d = s.load(ID).unwrap().unwrap();
    d.entry.mark_deleted(5).unwrap();
    s.local_commit(&d.entry, Some(d.revision), &A, 1).unwrap();
    let rev = s.load(ID).unwrap().unwrap().revision;
    migration::retain_test_copy(&mut s.store.db, &K, &f.path()).unwrap();
    for (seq, reason, kind, epoch) in [
        (10u64, 1, 1, 1u64),
        (11, 6, 1, 1),
        (12, 2, 3, 2),
        (13, 3, 1, 1),
        (14, 4, 1, 2),
    ] {
        s.store.db.execute("INSERT INTO mailbox.waiting(doc,seq,reason,kind,epoch,ciphertext) VALUES(?1,?2,?3,?4,?5,X'FF')",params![ID.as_slice(),seq.to_be_bytes().as_slice(),reason,kind,epoch.to_be_bytes().as_slice()]).unwrap();
    }
    s.abandon_waiting(ID).unwrap();
    s.abandon_waiting(ID).unwrap();
    let (docs, counts) = s.waiting_counts().unwrap();
    assert_eq!(docs, 1);
    assert_eq!(counts.into_iter().collect::<Vec<_>>(), [(2, 1), (7, 1)]);
    let marker: (Vec<u8>, Vec<u8>) = s
        .store
        .db
        .query_row(
            "SELECT seq,epoch FROM mailbox.waiting WHERE reason=7",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        marker,
        (14u64.to_be_bytes().to_vec(), 2u64.to_be_bytes().to_vec())
    );
    assert_eq!(
        s.purge_confirmed(ID, rev, &A, 1, 9, true),
        Err(Error::Unseen)
    );
    assert_eq!(s.waiting_items().unwrap(), 2);
    assert!(migration_backup_version(&f.path()).unwrap().is_some());
    s.store
        .db
        .execute("DELETE FROM mailbox.waiting WHERE reason=2", [])
        .unwrap();
    assert!(!s.transition_holds().unwrap().is_empty());
    s.store
        .db
        .execute(
            "UPDATE mailbox.waiting SET epoch=?1",
            [1u64.to_be_bytes().as_slice()],
        )
        .unwrap();
    assert!(s.transition_holds().unwrap().is_empty());
    assert_eq!(s.purge(ID, rev, &A, 1, 9), Err(Error::Unseen));
    s.purge_confirmed(ID, rev, &A, 1, 9, true).unwrap();
    assert!(s.is_retired(ID).unwrap());
    assert_eq!(migration_backup_version(&f.path()).unwrap(), None);
}

#[test]
fn module_reader_parks_across_restart_applies_other_record_and_purges() {
    use sync_item_v1::Kind;
    let f = Fixture::new();
    let stream = crate::stream_v1::module_id(&A, &O, "test-record");
    let key = crate::stream_v1::item_base(&A, &O, &stream);
    let raw = Store::create(&f.path(), &K, O, D, M, budget()).unwrap();
    let mut store = SyncStore::for_stream(raw, stream).unwrap();
    let other_id = [42; 16];
    let other = Entry::create(
        other_id,
        1,
        store.replica(),
        budget(),
        1,
        "2026-11-12",
        "other",
    )
    .unwrap();
    let make = |seq: u64, id, kind, covers, bytes: &[u8]| {
        let context = sync_item_v1::Context {
            owner_id: O,
            doc_id: id,
            item_id: [seq as u8; 16],
            device_id: [8; 16],
            key_version: 1,
            kind,
            epoch: 1,
            covers_up_to_seq: covers,
        };
        let ciphertext = sync_item_v1::seal(&key, &context, bytes).unwrap();
        Delivery {
            seq,
            item: EncryptedItem {
                context,
                ciphertext,
            },
        }
    };
    let mut known = b"PTT1\x00\x01\x00\x01\x00\x01".to_vec();
    known.extend(other.snapshot().unwrap().bytes);
    let unknown = make(
        1,
        ID,
        Kind::Change,
        None,
        b"PTT1\x00\x01\x00\x01\x00\x02future",
    );
    f.transport().receive(&unknown).unwrap();
    assert_eq!(
        store.apply_next_at(&A, 1, 10).unwrap(),
        ApplyResult::Waiting(1)
    );
    drop(store);
    let raw = Store::open(&f.path(), &K, O, D, M, budget()).unwrap();
    let mut store = SyncStore::for_stream(raw, stream).unwrap();
    assert_eq!(store.waiting_counts().unwrap().1[&WAIT_PARKED], 1);
    assert_eq!(
        queued_row(&store.store.db, "mailbox.waiting", 1, O)
            .unwrap()
            .unwrap()
            .ciphertext,
        unknown.item.ciphertext
    );
    assert!(!f.transport().receive(&unknown).unwrap());
    let behind = doc(&store).snapshot().unwrap();
    f.transport()
        .receive(&make(2, ID, Kind::Change, None, &behind.bytes))
        .unwrap();
    assert_eq!(
        store.apply_next_at(&A, 1, 10).unwrap(),
        ApplyResult::Waiting(2)
    );
    f.transport()
        .receive(&make(3, other_id, Kind::Change, None, &known))
        .unwrap();
    assert_eq!(
        store.apply_next_at(&A, 1, 10).unwrap(),
        ApplyResult::Applied(3)
    );
    assert_eq!(
        store.load(other_id).unwrap().unwrap().entry.markdown(),
        "other"
    );
    assert!(store.load(ID).unwrap().is_none());
    let snapshot = make(
        4,
        ID,
        Kind::Snapshot,
        Some(3),
        b"PTT1\x00\x02\x00\x01\x00\x01future",
    );
    for _ in 0..2 {
        assert_eq!(
            store
                .checkpoint_document(3, Some(&snapshot), ID, &A, 1, 10)
                .unwrap(),
            DocumentReset::Parked
        );
    }
    store.finish_checkpoint(3).unwrap();
    f.transport().receive(&snapshot).unwrap();
    f.transport()
        .receive(&make(5, ID, Kind::Purge, None, &[]))
        .unwrap();
    // Replayed checkpoint snapshot already has a durable receipt.
    assert_eq!(store.skip_empty(5).unwrap(), 4);
    assert_eq!(
        store.apply_next_at(&A, 1, 10).unwrap(),
        ApplyResult::Applied(5)
    );
    assert_eq!(store.waiting_items().unwrap(), 0);
    assert!(is_retired(&store.store.db, ID).unwrap());
    assert!(store.load(other_id).unwrap().is_some());
}

#[test]
fn registered_reader_retries_a_previously_parked_body_once() {
    let f = Fixture::new();
    let raw = Store::create(&f.path(), &K, O, D, M, budget()).unwrap();
    let stream = crate::stream_v1::module_id(&A, &O, "test-record");
    let mut s = SyncStore::for_stream(raw, stream).unwrap();
    let packet = doc(&s).snapshot().unwrap();
    let mut d = delivery(&packet, 1);
    let body = [b"PTT1\x00\x01\x00\x01\x00\x01".as_slice(), &packet.bytes].concat();
    let key = crate::stream_v1::item_base(&A, &O, &stream);
    d.item.ciphertext = sync_item_v1::seal(&key, &d.item.context, &body).unwrap();
    f.transport().receive(&d).unwrap();
    // State left by a reader that did not register this schema yet.
    let tx = s.store.db.transaction().unwrap();
    assert!(keep_waiting(&tx, 1, &d.item, WAIT_PARKED, false).unwrap());
    finish(tx, 1, &d.item, Step::Waiting, &mut |_| {}).unwrap();
    for _ in 0..2 {
        s.retry_waiting(&A, 1, 10).unwrap();
        assert_eq!(s.cursor().unwrap(), 1);
        assert_eq!(s.waiting_items().unwrap(), 0);
        assert_eq!(s.load(ID).unwrap().unwrap().entry.markdown(), "SECRET");
        assert!(!f.transport().receive(&d).unwrap());
    }
}

#[test]
fn parked_limit_keeps_ciphertext_in_inbox_until_a_purge_releases_room() {
    use sync_item_v1::Kind;
    let f = Fixture::new();
    let mut s = f.create();
    // Fill the existing shared waiting budget for one synthetic document.
    for seq in 0..WAITING_ROWS {
        s.store.db.execute(
            "INSERT INTO mailbox.waiting(doc,reason,kind,epoch,ciphertext) VALUES(?1,?2,1,?3,?4)",
            params![ID.as_slice(),WAIT_PARKED,1u64.to_be_bytes().as_slice(),seq.to_be_bytes().as_slice()],
        ).unwrap();
    }
    let other = [42; 16];
    let future = delivery(
        &Packet {
            doc_id: other,
            epoch: 1,
            bytes: b"PTT1\0\x01\0\x01\0\x02future".to_vec(),
        },
        1,
    );
    f.transport().receive(&future).unwrap();
    assert_eq!(
        s.apply_next_at(&A, 1, 10).unwrap(),
        ApplyResult::PendingDependencies
    );
    assert_eq!(s.cursor().unwrap(), 0);
    assert_eq!(
        inbox_row(&s.store.db, 1, O).unwrap().unwrap().ciphertext,
        future.item.ciphertext
    );
    let purge = delivery_as(
        &Packet {
            doc_id: ID,
            epoch: 1,
            bytes: Vec::new(),
        },
        2,
        Kind::Purge,
        None,
    );
    f.transport().receive(&purge).unwrap();
    assert!(s.relieve_waiting(&A, 1, 10, 2).unwrap());
    assert_eq!(s.apply_next_at(&A, 1, 10).unwrap(), ApplyResult::Waiting(1));
    assert_eq!(s.parked_items().unwrap(), 1);
    let malformed = delivery(
        &Packet {
            doc_id: [43; 16],
            epoch: 1,
            bytes: b"PTX1\0\x01\0\x01\0\x01future".to_vec(),
        },
        3,
    );
    f.transport().receive(&malformed).unwrap();
    assert_eq!(s.skip_empty(3).unwrap(), 2);
    assert_eq!(s.apply_next_at(&A, 1, 10).unwrap(), ApplyResult::Waiting(3));
    assert_eq!(s.waiting_counts().unwrap().1[&WAIT_UNAPPLIED], 1);
    assert_eq!(s.parked_items().unwrap(), 1);
}

#[test]
fn stream_retries_survive_reopen_and_ignore_missing_connectivity() {
    let fixture = Fixture::new();
    let store = fixture.create();
    let now = 1200;
    store
        .record_retry("main", now, Some("E_SYNC_OFFLINE"))
        .unwrap();
    assert!(store.retry_due("main", now).unwrap());
    for attempt in 0..15 {
        store
            .record_retry("main", now, Some("E_SYNC_UNAVAILABLE"))
            .unwrap();
        let base = (60u64 << attempt).min(21600);
        assert!(!store.retry_due("main", now + base * 80 / 100 - 1).unwrap());
        assert!(
            store
                .retry_due("main", now + (base * 120 / 100).min(21600))
                .unwrap()
        );
    }
    assert!(store.retry_due("contacts", now).unwrap());
    store
        .record_retry("contacts", now, Some("E_SYNC_TLS"))
        .unwrap();
    drop(store);
    let store = fixture.open();
    assert!(!store.retry_due("contacts", now + 99999).unwrap());
    store.record_retry("contacts", now, None).unwrap();
    assert!(store.retry_due("contacts", now).unwrap());
}

#[test]
fn diagnostics_report_disabled_protections_and_unreadable_queues() {
    let fixture = Fixture::new();
    let store = fixture.create();
    assert_eq!(store.diagnostic_checks(), (true, true, Some(0)));
    for (off, on) in [
        ("PRAGMA temp_store=FILE", "PRAGMA temp_store=MEMORY"),
        (
            "PRAGMA main.secure_delete=OFF",
            "PRAGMA main.secure_delete=ON",
        ),
        (
            "PRAGMA mailbox.secure_delete=OFF",
            "PRAGMA mailbox.secure_delete=ON",
        ),
    ] {
        store.store.db.execute_batch(off).unwrap();
        assert!(!store.diagnostic_checks().0);
        store.store.db.execute_batch(on).unwrap();
        assert!(store.diagnostic_checks().0);
    }
    store
        .store
        .db
        .execute_batch("DROP TABLE mailbox.outbox")
        .unwrap();
    assert_eq!(store.diagnostic_checks(), (true, true, None));
    store
        .store
        .db
        .execute_batch("PRAGMA mailbox.user_version=99")
        .unwrap();
    assert_eq!(store.diagnostic_checks(), (true, false, None));
}

#[test]
fn history_removal_scrubs_plaintext_databases_and_search() {
    const CANARY: &str = "privatalehistoryscrubcanary";
    for (module, purge, legacy_index, account) in [
        (false, false, false, false),
        (false, true, false, false),
        (true, false, false, false),
        (true, true, false, false),
        (false, false, true, false),
        (false, true, true, false),
        (false, true, false, true),
        (false, false, false, true),
    ] {
        let fixture = Fixture::new();
        let dir = if module {
            fixture.0.join("test-record")
        } else {
            fixture.path()
        };
        // Exercise the real schema and production pragmas without SQLCipher
        // hiding stale bytes. Only this disposable synthetic fixture omits a key.
        let raw = Store::create_with(&dir, O, D, M, budget(), |dir| {
            let db = open_state(dir)?;
            configure_state(&db)?;
            Ok(db)
        })
        .unwrap();
        let stream = if module {
            crate::stream_v1::module_id(&A, &O, "test-record")
        } else {
            O
        };
        let mut store = SyncStore::for_stream(raw, stream).unwrap();
        if account {
            store.mark_account().unwrap();
        } else {
            assert!(store.keep_local().unwrap());
        }
        let mut relay = MemoryRelay::new(O);
        let mut entry =
            Entry::create(ID, 1, store.replica(), budget(), 1, "2026-11-12", CANARY).unwrap();
        let first = store.local_commit(&entry, None, &A, 1).unwrap();
        let has_canary = |bytes: &[u8]| bytes.windows(CANARY.len()).any(|w| w == CANARY.as_bytes());
        let state = dir.join("state.db");
        assert!(
            has_canary(&fs::read(&state).unwrap()),
            "positive SQLite page control"
        );
        let db = &store.store.db;
        // Check a real rollback journal before completing the operation.
        db.execute_batch(
            "BEGIN IMMEDIATE; UPDATE documents SET snapshot=zeroblob(length(snapshot));",
        )
        .unwrap();
        let journal = dir.join("state.db-journal");
        assert!(
            has_canary(&fs::read(&journal).unwrap()),
            "positive rollback journal control"
        );
        db.execute_batch("ROLLBACK").unwrap();
        let other = [83; 16];
        notice(
            db,
            if purge { other } else { ID },
            purge.then_some(ID),
            1,
            2,
            Some(RecoveryReason::MetadataNeedsReview),
            &[TextEdit {
                position: 0,
                delete: 0,
                insert: CANARY.into(),
            }],
        )
        .unwrap();
        if !module {
            if legacy_index {
                db.execute_batch(
                    "CREATE TABLE journal_search_ids(id BLOB NOT NULL UNIQUE);
                     CREATE VIRTUAL TABLE journal_fts USING fts5(body);
                     INSERT INTO journal_fts(journal_fts,rank) VALUES('secure-delete',1);
                     CREATE TRIGGER invalidate_search_update AFTER UPDATE ON documents BEGIN
                         DELETE FROM journal_fts WHERE rowid=(SELECT rowid FROM journal_search_ids WHERE id=old.id);
                         DELETE FROM journal_search_ids WHERE id=old.id;
                     END;
                     CREATE TRIGGER invalidate_search_delete AFTER DELETE ON documents BEGIN
                         DELETE FROM journal_fts WHERE rowid=(SELECT rowid FROM journal_search_ids WHERE id=old.id);
                         DELETE FROM journal_search_ids WHERE id=old.id;
                     END;",
                )
                .unwrap();
                db.execute(
                    "INSERT INTO journal_search_ids(rowid,id) VALUES(20,?1)",
                    [ID.as_slice()],
                )
                .unwrap();
                db.execute(
                    "INSERT INTO journal_fts(rowid,body) VALUES(20,?1)",
                    [CANARY],
                )
                .unwrap();
                // Reproduce a legacy rowid mismatch independently of the
                // SQLite build's VACUUM rowid allocation.
                db.execute_batch("UPDATE journal_search_ids SET rowid=1")
                    .unwrap();
            } else {
                assert_eq!(store.search_journal(CANARY).unwrap(), [ID]);
            }
            let body: String = db
                .query_row("SELECT c0 FROM journal_fts_content", [], |row| row.get(0))
                .unwrap();
            assert_eq!(body, CANARY, "positive FTS content control");
        }

        entry
            .edit_at(5_000, |entry| {
                if purge {
                    entry.mark_deleted(5)
                } else {
                    entry.update_markdown("surviving text")
                }
            })
            .unwrap();
        store
            .local_commit(&entry, Some(first.revision), &A, 1)
            .unwrap();
        if legacy_index {
            let body: String = store
                .store
                .db
                .query_row(
                    "SELECT c0 FROM journal_fts_content WHERE id=20",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(body, CANARY, "stale legacy row survived a normal update");
        }
        assert!(
            has_canary(&fs::read(&state).unwrap()),
            "ordinary edits and trash retain history"
        );
        let sync = |store: &mut SyncStore, relay: &mut MemoryRelay| {
            let deliveries = push_outbox(&fixture, store, relay);
            pull_from(&fixture, store, &deliveries, deliveries.last().unwrap().seq);
        };
        if account {
            sync(&mut store, &mut relay);
        }
        let revision = store.load(ID).unwrap().unwrap().revision;
        if purge {
            store.purge(ID, revision, &A, 1, 5).unwrap();
            assert!(store.load(ID).unwrap().is_none());
        } else {
            if account {
                store.request_forget(ID, revision).unwrap();
                assert_eq!(store.prepare_forgets(&A, 1).unwrap(), 1);
                sync(&mut store, &mut relay);
            } else {
                store.forget_history(ID, revision, &A, 1).unwrap();
            }
            let saved = store.load(ID).unwrap().unwrap().entry;
            assert_eq!(
                (saved.epoch(), saved.markdown()),
                (2, "surviving text".into())
            );
        }

        if account && purge {
            sync(&mut store, &mut relay);
        }

        let scan = || {
            for entry in fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_file() {
                    assert!(
                        !has_canary(&fs::read(&path).unwrap()),
                        "canary survives in {} (module={module}, purge={purge})",
                        path.file_name().unwrap().to_string_lossy()
                    );
                }
            }
        };
        // Inspect the files before a read can rebuild the derived projection.
        scan();
        assert!(!journal.exists());
        assert!(
            store
                .notices()
                .unwrap()
                .iter()
                .all(|notice| notice.edits.is_empty())
        );
        if !module {
            assert!(store.search_journal(CANARY).unwrap().is_empty());
        }
        drop(store);
        scan();
    }
}

#[test]
fn journal_search_rebuilds_early_projection_and_respects_privacy_after_vacuum() {
    let fixture = Fixture::new();
    let mut store = fixture.create();
    let mut entry = doc(&store);
    store.local_commit(&entry, None, &A, 1).unwrap();
    store
        .store
        .db
        .execute_batch(
            "CREATE TABLE journal_search_ids(id BLOB NOT NULL UNIQUE);
        INSERT INTO journal_search_ids VALUES(zeroblob(16))",
        )
        .unwrap();
    assert_eq!(store.search_journal("SECRET").unwrap(), vec![ID]);
    store.store.db.execute_batch("VACUUM main").unwrap();
    assert_eq!(store.search_journal("SECRET").unwrap(), vec![ID]);
    let revision = store.load(ID).unwrap().unwrap().revision;
    entry
        .set_privacy(crate::documents::PrivacyFlag::EncryptedOnly, true)
        .unwrap();
    store.local_commit(&entry, Some(revision), &A, 1).unwrap();
    assert!(store.search_journal("SECRET").unwrap().is_empty());
    for text in ["-missing", "-tag:missing", "date:none", "SECRET"] {
        let query = crate::documents::query::Query::parse(text).unwrap();
        assert!(store.search_query(&query, None).unwrap().is_empty());
    }
}

#[test]
fn import_backup_entry_preserves_epoch_and_trash_without_sync_work() {
    let fixture = Fixture::new();
    let mut store = fixture.create();
    let foreign = Replica {
        device_id: [8; 16],
        peer_id: 777,
    };
    let mut entry = Entry::create(ID, 4, foreign, budget(), 1, "2026-11-12", "retained").unwrap();
    assert!(matches!(
        store.import_backup_entry(&entry),
        Err(Error::WrongOwner)
    ));
    assert!(store.keep_local().unwrap());
    store.import_backup_entry(&entry).unwrap();
    assert!(matches!(
        store.import_backup_entry(&entry),
        Err(Error::InvalidIdentity)
    ));

    let trashed_id = [79; 16];
    let mut trashed = Entry::create(
        trashed_id,
        6,
        foreign,
        budget(),
        1,
        "2026-11-12",
        "retained",
    )
    .unwrap();
    trashed.mark_deleted(5).unwrap();
    store.import_backup_entry(&trashed).unwrap();
    assert_eq!(store.search_journal("retained").unwrap(), vec![ID]);
    let no_outbox = || {
        LockedMailbox::open(&fixture.path(), O)
            .unwrap()
            .outbox()
            .unwrap()
            .is_empty()
    };
    assert!(no_outbox());

    drop(store);
    let mut store = fixture.open();
    assert!(store.keep_local().unwrap());
    let saved = store.load(ID).unwrap().unwrap();
    assert_eq!(saved.entry.epoch(), 4);
    assert_eq!(saved.revision, 1);
    assert_eq!(saved.entry.replica(), store.replica());
    assert_ne!(saved.entry.replica(), foreign);
    let saved_trash = store.load(trashed_id).unwrap().unwrap();
    assert_eq!(saved_trash.entry.epoch(), 6);
    assert!(saved_trash.entry.is_deleted().unwrap());
    assert_eq!(store.cursor().unwrap(), 0);

    entry = saved.entry;
    entry.splice(0, 0, "edit ").unwrap();
    store.local_commit(&entry, Some(1), &A, 1).unwrap();
    assert_eq!(
        store.load(ID).unwrap().unwrap().entry.markdown(),
        "edit retained"
    );
    assert!(no_outbox());
}

#[test]
fn backup_source_uses_live_rows_and_reports_missing_media() {
    use crate::backup_v1::{BackupSource, Error as BackupError};
    use crate::documents::{AttachmentSpec, FileKey};
    use std::io::Read;
    let journal = Fixture::new();
    let contacts = Fixture::new();
    let mut main = journal.create();
    let mut module = SyncStore::for_stream(
        Store::create(&contacts.path(), &K, O, D, M, budget()).unwrap(),
        [77; 16],
    )
    .unwrap();

    let mut entry = doc(&main);
    for n in [12, 13] {
        entry
            .add_attachment(&AttachmentSpec {
                id: [n; 16],
                blob_id: [n + 8; 16],
                mime: "image/png".into(),
                size: 3,
                created_at: 1,
                caption: String::new(),
                file_key: FileKey::new([n; 32]),
            })
            .unwrap();
    }
    main.local_commit(&entry, None, &A, 1).unwrap();
    // Retirement is authoritative even with a leftover document row.
    let retired = [99u8; 16];
    main.store
        .db
        .execute(
            "INSERT INTO documents SELECT ?1,epoch,snapshot,revision FROM documents",
            [retired],
        )
        .unwrap();
    main.store
        .db
        .execute("INSERT INTO sync_retired VALUES(?1)", [retired])
        .unwrap();

    let path = journal.0.join("media-fixture");
    let available = [20; 16];
    let context = crate::blob_v1::Context::Media {
        owner_id: O,
        doc_id: ID,
        blob_id: available,
        format_version: 1,
    };
    let mut media =
        crate::blob_v1::Encoder::fixture_new(context.clone(), &[12; 32], 3, &[8; 32]).unwrap();
    let mut valid = media.header().to_vec();
    valid.extend(media.fixture_next(b"abc", &[9; 24]).unwrap());
    media.finish().unwrap();
    fs::write(&path, &valid).unwrap();
    let opener = |_: &str, _: DocumentId, id| -> Result<_, BackupError> {
        Ok(if id == available {
            Some(BackupBlobFile {
                file: File::open(&path).unwrap(),
                sha256: None, // Uploaded media no longer has a retained digest.
            })
        } else {
            None
        })
    };
    let mut src =
        SqlBackupSource::new(&mut main, [("contacts", &mut module)], 123, opener).unwrap();
    let m = src.manifest().unwrap();
    assert_eq!(m.modules, ["contacts", "journal"]);
    assert_eq!(m.owner, O);
    assert_eq!(m.created_at, 123);
    assert_eq!(m.documents.len(), 1);
    let doc = &m.documents[0];
    assert_eq!(doc.id, ID);
    assert_eq!(doc.module, "journal");
    let mut bytes = vec![];
    src.document(doc).unwrap().read_to_end(&mut bytes).unwrap();
    let decoded = Entry::from_snapshot(
        &Packet {
            doc_id: ID,
            epoch: doc.epoch,
            bytes,
        },
        entry.replica(),
        budget(),
    )
    .unwrap();
    assert_eq!(decoded.version(), entry.version());
    assert_eq!(m.blobs.len(), 2);
    assert_eq!(m.blobs[0].size, Some(valid.len() as u64));
    assert_eq!(m.blobs[1].size, None);
    assert!(src.blob(&m.blobs[1]).is_err());
    let mut ciphertext = vec![];
    src.blob(&m.blobs[0])
        .unwrap()
        .read_to_end(&mut ciphertext)
        .unwrap();
    assert_eq!(ciphertext, valid);

    let replacement = path.with_extension("new");
    *valid.last_mut().unwrap() ^= 1;
    fs::write(&replacement, valid).unwrap();
    fs::rename(replacement, &path).unwrap();
    assert!(src.blob(&m.blobs[0]).is_err()); // same length, new inode
    assert!(src.manifest().is_err()); // same size, invalid inner AEAD tag
    // Valid tag and same padded length, but the authenticated document says three bytes.
    let mut media = crate::blob_v1::Encoder::fixture_new(context, &[12; 32], 2, &[8; 32]).unwrap();
    let mut wrong_size = media.header().to_vec();
    wrong_size.extend(media.fixture_next(b"ab", &[10; 24]).unwrap());
    media.finish().unwrap();
    fs::write(&path, wrong_size).unwrap();
    assert!(src.manifest().is_err());
}

/// Use the actual archive encoder, authentication, and offline importer.
#[cfg(target_os = "linux")]
fn round_trip_journal_backup(store: &mut SyncStore, dest: &mut SyncStore, count: usize) {
    use crate::backup_v1::{self, Blob, Document, Manifest, RestoreStage};
    struct JournalTarget<'a>(&'a mut SyncStore, usize);
    impl RestoreStage for JournalTarget<'_> {
        type Output = ();
        type BlobWriter = std::io::Sink;
        fn document(&mut self, _: &Document, entry: &Entry) -> Result<(), backup_v1::Error> {
            self.0
                .import_backup_entry(entry)
                .map_err(|_| backup_v1::Error::Source)
        }
        fn open_blob(&mut self, _: &Blob) -> Result<Self::BlobWriter, backup_v1::Error> {
            Err(backup_v1::Error::Source)
        }
        fn finish_blob(&mut self, _: &Blob, _: Self::BlobWriter) -> Result<(), backup_v1::Error> {
            Err(backup_v1::Error::Source)
        }
        fn commit(self, manifest: Manifest) -> Result<(), backup_v1::Error> {
            assert_eq!(manifest.documents.len(), self.1);
            Ok(())
        }
    }
    let code = [7; 32];
    let id = [1; 16];
    let keys = crate::recovery_v1::writer_keys(&code, &id).unwrap();
    let mut source = SqlBackupSource::new(store, [], 123, |_, _, _| Ok(None)).unwrap();
    let mut archive = Vec::new();
    backup_v1::encode_native(&mut archive, &mut source, &id, &keys).unwrap();
    assert!(dest.keep_local().unwrap());
    backup_v1::restore(
        archive.as_slice(),
        &code,
        budget(),
        |d, _| d.module == "journal",
        |_| Ok(JournalTarget(dest, count)),
    )
    .unwrap();
    dest.migrate_journal(&K, &A).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn partial_dates_survive_receive_backup_and_restore() {
    for date in ["", "2005", "2005-06", "2005-06-12/2005-07"] {
        let f = Fixture::new();
        let mut store = f.create();
        let entry = Entry::create(ID, 1, store.replica(), budget(), 1, date, "fixture").unwrap();
        let snapshot = delivery_as(
            &entry.snapshot().unwrap(),
            1,
            sync_item_v1::Kind::Snapshot,
            Some(0),
        );
        f.transport().receive(&snapshot).unwrap();
        assert_eq!(store.apply_next(&A, 1).unwrap(), ApplyResult::Applied(1));
        let other = Fixture::new();
        let mut restored = other.create();
        round_trip_journal_backup(&mut store, &mut restored, 1);
        assert_eq!(
            restored
                .load(ID)
                .unwrap()
                .unwrap()
                .entry
                .entry_date()
                .unwrap(),
            date
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn journal_unknown_kind_survives_sync_and_backup_without_entering_views() {
    use loro::{ExportMode, LoroDoc};

    let fixture = Fixture::new();
    let mut store = fixture.create();
    let mut packet = doc(&store).snapshot().unwrap();
    let raw = LoroDoc::new();
    raw.import(&packet.bytes).unwrap();
    raw.get_map("identity").insert("kind", "settings").unwrap();
    let registers = raw.get_map("registers");
    for key in registers.keys().collect::<Vec<_>>() {
        registers.delete(key.as_str()).unwrap();
    }
    packet.bytes = raw.export(ExportMode::Snapshot).unwrap();
    let mut received = delivery(&packet, 1);
    received.item.ciphertext = Ring::new(&A, 1, &Default::default())
        .seal(&received.item.context, &packet.bytes)
        .unwrap();
    fixture.transport().receive(&received).unwrap();
    assert_eq!(store.apply_next(&A, 1).unwrap(), ApplyResult::Applied(1));
    assert_eq!(store.document_page(None).unwrap(), [ID]);
    assert!(store.journal_page(None).unwrap().is_empty());
    assert!(store.search_journal("SECRET").unwrap().is_empty());
    assert!(store.purge_due(ID, u64::MAX).unwrap().is_none());

    assert!(
        store
            .load(ID)
            .unwrap()
            .unwrap()
            .entry
            .plaintext_export()
            .is_err()
    );
    let new_profile = Fixture::new();
    let mut dest = new_profile.create();
    round_trip_journal_backup(&mut store, &mut dest, 1);
    assert_eq!(
        dest.load(ID).unwrap().unwrap().entry.kind().unwrap(),
        "settings"
    );
    assert!(dest.journal_page(None).unwrap().is_empty());
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "scripts/check-legacy-journal.sh supplies a profile created by the archived writer"]
fn journal_migrates_historical_fixture() {
    let path = PathBuf::from(std::env::var_os("PT_JOURNAL_FIXTURE").unwrap());
    let live = path.join("live");
    let queue = || LockedMailbox::open(&live, O).unwrap().queued().unwrap();
    let before = queue();
    assert_eq!(before.len(), 2);
    assert!(before[0].sent && !before[1].sent);
    let mut relay = MemoryRelay::new(O);
    let first_seq = relay.push(before[0].item.clone()).unwrap();
    let mut s = SyncStore::new(Store::open(&live, &K, O, D, M, budget()).unwrap()).unwrap();
    assert_eq!(s.search_journal("later").unwrap(), [ID]);
    let recovered = Fixture::new();
    let mut dest = recovered.create();
    round_trip_journal_backup(&mut s, &mut dest, 1);
    assert_eq!(
        dest.load(ID).unwrap().unwrap().entry.markdown(),
        "later SECRET"
    );
    assert_eq!(dest.journal_page(None).unwrap(), [ID]);
    s.migrate_journal(&K, &A).unwrap();
    assert_eq!(migration_backup_version(&live).unwrap(), Some(1));
    // Rehearse recovery from the paired files published by the migrator.
    let scratch = Fixture::new();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(scratch.path())
        .unwrap();
    for file in ["state.db", "mailbox.db"] {
        fs::copy(
            live.join(".pre-migration").join(file),
            scratch.path().join(file),
        )
        .unwrap();
    }
    let mut rolled_back = scratch.open();
    rolled_back.migrate_journal(&K, &A).unwrap();
    assert!(!rolled_back.backup_history_pending(&A).unwrap());
    let restored = Fixture::new();
    let mut restored = restored.create();
    round_trip_journal_backup(&mut rolled_back, &mut restored, 1);
    assert_eq!(
        restored.load(ID).unwrap().unwrap().entry.markdown(),
        "later SECRET"
    );
    let after = queue();
    assert_eq!(before[0].item.ciphertext, after[0].item.ciphertext);
    assert_eq!(relay.push(after[0].item.clone()).unwrap(), first_seq);
    s.acknowledge(after[0].item.context.item_id, first_seq)
        .unwrap();
    assert_eq!(
        after[1].item.context.item_id,
        before[1].item.context.item_id
    );
    assert_ne!(after[1].item.ciphertext, before[1].item.ciphertext);
    let typed = &after[1].item;
    let bytes = sync_item_v1::open(&A, &typed.context, &typed.ciphertext).unwrap();
    assert!(bytes.starts_with(b"PTT1\0\x04\0\x01\0\x01loro"));
    fs::write(path.join("new-item"), &typed.ciphertext).unwrap();
    relay.push(typed.clone()).unwrap();
    let receiver = Fixture::new();
    let mut r = receiver.create();
    for item in relay.pull(0).unwrap() {
        receiver.transport().receive(&item).unwrap();
        assert_eq!(r.apply_next(&A, 1).unwrap(), ApplyResult::Applied(item.seq));
    }
    assert_eq!(
        r.load(ID).unwrap().unwrap().entry.markdown(),
        "later SECRET"
    );
}

#[test]
fn dated_layout_rolls_back_if_a_snapshot_is_unreadable() {
    let f = Fixture::new();
    let mut store = f.create();
    bootstrap(&f, &mut store);
    set_versions(&f, 3, 3);
    store
        .store
        .db
        .execute_batch(
            "DROP TABLE IF EXISTS journal_dates; UPDATE documents SET snapshot=X'010203'",
        )
        .unwrap();
    assert!(store.migrate_journal(&K, &A).is_err());
    for schema in ["main", "mailbox"] {
        let version: u32 = store
            .store
            .db
            .pragma_query_value(Some(schema), "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, 3);
    }
    assert!(!has_table(&store.store.db, "main", "journal_dates").unwrap());
    assert_eq!(migration_backup_version(&f.path()).unwrap(), Some(3));
}

#[test]
fn dated_layout_backfills_old_rows_and_keeps_both_cursor_orders() {
    let f = Fixture::new();
    let mut store = f.create();
    assert!(store.keep_local().unwrap());
    // Synthetic task-12 journal. Two entries have colliding full dates and
    // IDs in the opposite order to their creation times.
    set_versions(&f, 3, 3);
    for (id, created) in [(1, 200), (2, 100), (3, 100)] {
        let entry = Entry::create(
            [id; 16],
            1,
            store.replica(),
            budget(),
            created,
            "2005-06-12",
            "fixture",
        )
        .unwrap();
        store.local_commit(&entry, None, &A, 1).unwrap();
    }
    store.migrate_journal(&K, &A).unwrap();
    assert_eq!(migration_backup_version(&f.path()).unwrap(), Some(3));
    let scan = |s: &SyncStore, after: Option<&JournalDateKey>, legacy| {
        s.journal_date_page(after, None, None, Some(false), legacy)
            .unwrap()
    };
    let keys = scan(&store, None, false);
    assert_eq!(keys.iter().map(|k| k.3[0]).collect::<Vec<_>>(), [2, 3, 1]);
    let old = ("2005-06-12".into(), "2005-06-12".into(), 0, [1; 16]);
    store
        .store
        .db
        .execute("DELETE FROM documents WHERE id=?1", [[1u8; 16].as_slice()])
        .unwrap();
    assert_eq!(
        scan(&store, Some(&old), true)
            .iter()
            .map(|k| k.3[0])
            .collect::<Vec<_>>(),
        [2, 3]
    );
    let mut saved = store.load([2; 16]).unwrap().unwrap();
    saved.entry.set_entry_date("").unwrap();
    store
        .local_commit(&saved.entry, Some(saved.revision), &A, 1)
        .unwrap();
    assert_eq!(scan(&store, None, false).len(), 1);
    assert_eq!(
        store
            .journal_date_page(None, None, None, Some(true), false)
            .unwrap()[0]
            .3,
        [2; 16]
    );
}

#[test]
fn journal_parent_layout_backfills_v4_without_changing_revisions() {
    let f = Fixture::new();
    let mut store = f.create();
    let replica = store.replica();
    dates::build(&store.store.db, replica, budget()).unwrap();
    set_versions(&f, 4, 4);
    let mut old = Entry::create(ID, 1, replica, budget(), 100, "2026-01-01", "old").unwrap();
    store.local_commit(&old, None, &A, 1).unwrap();
    let revision = store.load(ID).unwrap().unwrap().revision;
    store.migrate_journal(&K, &A).unwrap();
    assert_eq!(versions(&store), (8, 8));
    assert_eq!(migration_backup_version(&f.path()).unwrap(), Some(4));
    assert_eq!(store.load(ID).unwrap().unwrap().revision, revision);
    assert_eq!(store.journal_node(ID).unwrap().unwrap().parent, None);
    let parent = [19; 16];
    old.set_journal_parent(Some(parent)).unwrap();
    store.local_commit(&old, Some(revision), &A, 1).unwrap();
    old.set_journal_parent(None).unwrap();
    assert!(store.local_commit(&old, Some(revision), &A, 1).is_err());
    // Looking up the projected parent must not deserialize the document.
    store
        .store
        .db
        .execute("UPDATE documents SET snapshot=X'00' WHERE id=?1", [ID])
        .unwrap();
    assert_eq!(
        store.journal_node(ID).unwrap().unwrap().parent,
        Some(parent)
    );
}

#[test]
fn reference_source_is_byte_identical_through_target_lifecycle() {
    use crate::references::{Document, TargetState::*};
    let f = Fixture::new();
    let mut store = f.create();
    assert!(store.keep_local().unwrap());
    let source_id = [9; 16];
    let address = Document::new(crate::stream_v1::JOURNAL, ID).unwrap();
    let markdown = format!("[target]({})", address.markdown());
    let source = Entry::create(source_id, 1, store.replica(), budget(), 1, "", &markdown).unwrap();
    store.local_commit(&source, None, &A, 1).unwrap();
    let stored_source = |s: &SyncStore| row(&s.store.db, source_id).unwrap().unwrap();
    let original = stored_source(&store);
    let canary = "synthetic-only-reference-target-canary";
    let check = |s: &SyncStore, expected| {
        assert_eq!(s.reference_state(address.id()).unwrap(), expected);
        let source = stored_source(s);
        assert_eq!(source, original);
        assert!(
            !source
                .1
                .windows(canary.len())
                .any(|bytes| bytes == canary.as_bytes())
        );
        assert_eq!(
            s.load(source_id).unwrap().unwrap().entry.markdown(),
            markdown
        );
    };
    check(&store, Unknown);
    let mut target = Entry::create(ID, 1, store.replica(), budget(), 1, "", canary).unwrap();
    let rev = store.local_commit(&target, None, &A, 1).unwrap().revision;
    check(&store, Active);
    target.mark_deleted(2).unwrap();
    let rev = store
        .local_commit(&target, Some(rev), &A, 1)
        .unwrap()
        .revision;
    check(&store, Trashed);
    target.restore().unwrap();
    target.splice(0, canary.len(), "current").unwrap();
    let rev = store
        .local_commit(&target, Some(rev), &A, 1)
        .unwrap()
        .revision;
    check(&store, Active);
    store.forget_history(ID, rev, &A, 1).unwrap();
    check(&store, Active);
    let mut saved = store.load(ID).unwrap().unwrap();
    saved.entry.mark_deleted(3).unwrap();
    let rev = store
        .local_commit(&saved.entry, Some(saved.revision), &A, 1)
        .unwrap()
        .revision;
    store.purge_confirmed(ID, rev, &A, 1, 4, false).unwrap();
    drop(store);
    check(&f.open(), Purged);
}

#[test]
fn tagged_queue_survives_layout_migration_and_late_legacy_delta() {
    let f = Fixture::new();
    let mut store = f.create();
    let mut entry = doc(&store);
    entry.set_tag("Work ", true).unwrap();
    store.local_commit(&entry, None, &A, 1).unwrap();
    let mut old_device = remote(&entry);
    let base = old_device.version();
    old_device.set_tag("Work ", false).unwrap();
    let delta = old_device.changes_since(&base).unwrap();

    store.migrate_journal(&K, &A).unwrap();
    assert_eq!(
        LockedMailbox::open(&f.path(), O)
            .unwrap()
            .queued()
            .unwrap()
            .len(),
        1
    );
    let names = BTreeMap::from([("Work ".to_owned(), [33; 16])]);
    for present in [true, false] {
        assert_eq!(store.pending_tag_names().unwrap(), [ID]);
        let mut item = store.load(ID).unwrap().unwrap();
        item.entry.migrate_tag_names(&names).unwrap();
        assert!(item.entry.tags().unwrap().is_empty());
        assert_eq!(item.entry.tag_references().unwrap()[&[33; 16]].1, present);
        let done = store
            .local_commit(&item.entry, Some(item.revision), &A, 1)
            .unwrap();
        store.finish_tag_names(ID, done.revision).unwrap();
        assert!(store.pending_tag_names().unwrap().is_empty());
        if present {
            f.transport().receive(&delivery(&delta, 1)).unwrap();
            assert_eq!(store.apply_next(&A, 1).unwrap(), ApplyResult::Applied(1));
        }
    }
    assert_eq!(
        LockedMailbox::open(&f.path(), O)
            .unwrap()
            .queued()
            .unwrap()
            .len(),
        3
    );
}

#[test]
fn legacy_contact_links_preserve_queue_and_apply_late_unlinks_after_restart() {
    use crate::stream_v1::{self, CONTACTS};
    let f = Fixture::new();
    let stream = stream_v1::module_id(&A, &O, CONTACTS);
    let key = stream_v1::item_base(&A, &O, &stream);
    let raw = Store::create(&f.path(), &K, O, D, M, budget()).unwrap();
    let mut store = SyncStore::for_stream(raw, stream).unwrap();
    let target = [32; 16];
    let legacy = "contact-not-an-id".to_owned();
    let name = format!("contact-{:032x}", u128::from_be_bytes(target));
    let mut e = doc(&store);
    e.set_tag(&name, true).unwrap();
    e.set_tag(&legacy, true).unwrap(); // not a canonical address
    store.local_commit(&e, None, &A, 1).unwrap();
    // Reproduce the on-disk unsent item emitted by a rules-v1 client.
    let mut original = outbox(&f).remove(0);
    let mut body = keys::open_item(&key, &original.context, &original.ciphertext).unwrap();
    assert_eq!(&body[..10], stream_v1::CONTACTS_HEADER);
    body[9] = 1;
    original.ciphertext = keys::seal_item(&key, &original.context, &body).unwrap();
    store
        .store
        .db
        .execute(
            "UPDATE mailbox.outbox SET ciphertext=?1 WHERE item=?2",
            params![&original.ciphertext, original.context.item_id.as_slice()],
        )
        .unwrap();
    let base = e.recovery_base();
    let mut epoch = remote(&e);
    epoch.forget_history().unwrap();
    let mut other = remote(&e);
    let version = other.version();
    other.set_tag(&name, false).unwrap();
    let delta = other.changes_since(&version).unwrap();
    store.migrate_contacts(&K, &A).unwrap();
    drop(store);
    let raw = Store::open(&f.path(), &K, O, D, M, budget()).unwrap();
    let mut store = SyncStore::for_stream(raw, stream).unwrap();
    assert!(store.normalize_contact_links(&A, 1).unwrap());
    assert_eq!(outbox(&f)[0].ciphertext, original.ciphertext);
    assert_eq!(outbox(&f).len(), 2);
    let migrated = store.load(ID).unwrap().unwrap().entry;
    assert_eq!(migrated.contact_links().unwrap(), [target].into());
    migrated.carry_onto(&base, &mut epoch).unwrap();
    assert_eq!(epoch.contact_links().unwrap(), [target].into());
    assert!(!epoch.tags().unwrap().contains_key(&name));
    assert!(!migrated.tags().unwrap().contains_key(&name));
    assert!(migrated.tags().unwrap()[&legacy]);
    assert!(migrated.tag_references().unwrap().is_empty());
    let mut late = delivery(&delta, 1);
    let body = [b"PTT1\x00\x03\x00\x01\x00\x01".as_slice(), &delta.bytes].concat();
    late.item.ciphertext = keys::seal_item(&key, &late.item.context, &body).unwrap();
    f.transport().receive(&late).unwrap();
    assert_eq!(store.apply_next(&A, 1).unwrap(), ApplyResult::Applied(1));
    assert!(
        store
            .load(ID)
            .unwrap()
            .unwrap()
            .entry
            .contact_links()
            .unwrap()
            .is_empty()
    );
    for _ in 0..2 {
        assert!(store.normalize_contact_links(&A, 1).unwrap());
        let item = store.load(ID).unwrap().unwrap();
        assert!(item.entry.contact_links().unwrap().is_empty());
        assert!(!item.entry.tags().unwrap().contains_key(&name));
        assert_eq!(outbox(&f).len(), 3);
    }
}

#[test]
#[cfg(target_os = "linux")]
fn imported_metadata_converges_and_survives_backup_restore() {
    use crate::documents::{ImportMetadata, ImportOrigin, front_matter::Value};
    let f = Fixture::new();
    let mut store = f.create();
    let setup = |instance: &str, format: &str| ImportMetadata {
        created_at: 123,
        origin: ImportOrigin {
            imported_from: format.into(),
            source_instance: instance.into(),
            source_id: "row-9".into(),
        },
    };
    let origin = setup("one", "json");
    let mut local =
        Entry::create_imported(ID, 1, store.replica(), budget(), &origin, "", "memo").unwrap();
    let fields = [
        ("title", "string", "true"),
        ("amount", "number", "-12.5"),
        ("when", "date", "2024-01/2025"),
        ("visible", "bool", "false"),
        (
            "link",
            "ref",
            "privatale:journal/01010101010101010101010101010101",
        ),
        ("list", "yaml", "[null, \"hello\", 007]"),
        ("x", "future-v2", "a:b\nvalue"),
    ];
    for (key, kind, text) in fields {
        local
            .set_metadata(key, &Value::new(kind, text).unwrap())
            .unwrap();
    }
    local.splice(0, 0, "new ").unwrap();
    store.local_commit(&local, None, &A, 1).unwrap();
    let lookup = |s: &SyncStore, instance: &str| s.find_import_origin(instance, "row-9").unwrap();
    let leftover = [99u8; 16];
    store
        .store
        .db
        .execute(
            "INSERT INTO documents SELECT ?1,epoch,snapshot,revision FROM documents",
            [leftover],
        )
        .unwrap();
    store
        .store
        .db
        .execute("INSERT INTO sync_retired VALUES(?1)", [leftover])
        .unwrap();
    assert_eq!(lookup(&store, "one"), OriginMatches::Existing(ID));
    assert_eq!(lookup(&store, "two"), OriginMatches::Missing);
    for (seq, id, metadata) in [
        (1, [7; 16], setup("one", "markdown")),
        (2, [8; 16], setup("two", "json")),
    ] {
        let mut incoming = Entry::create_imported(
            id,
            1,
            Replica {
                device_id: [88; 16],
                peer_id: 88,
            },
            budget(),
            &metadata,
            "",
            "remote",
        )
        .unwrap();
        for (k, v) in local.metadata_fields().unwrap() {
            incoming.set_metadata(&k, &v).unwrap();
        }
        let snapshot = delivery_as(
            &incoming.snapshot().unwrap(),
            seq,
            sync_item_v1::Kind::Snapshot,
            Some(0),
        );
        f.transport().receive(&snapshot).unwrap();
        assert_eq!(store.apply_next(&A, 1).unwrap(), ApplyResult::Applied(seq));
    }
    let dest = Fixture::new();
    let mut restored = dest.create();
    round_trip_journal_backup(&mut store, &mut restored, 3);
    for s in [&store, &restored] {
        assert_eq!(
            lookup(s, "one"),
            OriginMatches::Duplicates(vec![ID, [7; 16]])
        );
        assert_eq!(lookup(s, "two"), OriginMatches::Existing([8; 16]));
        let saved = s.load([7; 16]).unwrap().unwrap().entry;
        assert_eq!(saved.created_at(), "123");
        assert_eq!(
            saved.import_origin().unwrap(),
            Some(setup("one", "markdown").origin)
        );
        assert_eq!(
            saved.metadata_fields().unwrap(),
            local.metadata_fields().unwrap()
        );
    }
    store
        .store
        .db
        .execute("INSERT INTO sync_retired VALUES(?1)", [ID])
        .unwrap();
    assert_eq!(lookup(&store, "one"), OriginMatches::Existing([7; 16]));
}

#[test]
fn versioned_search_recovers_from_partial_build_and_missing_table() {
    let f = Fixture::new();
    let mut store = f.create();
    let e = doc(&store);
    store.local_commit(&e, None, &A, 1).unwrap();
    let version = schema_version(&store.store.db, "main").unwrap();
    // Search-id schema from 0ff32c3, before the date bounds were added.
    store.store.db.execute_batch("CREATE TABLE journal_search_ids(search_id INTEGER PRIMARY KEY,id BLOB NOT NULL UNIQUE);
        CREATE VIRTUAL TABLE journal_fts USING fts5(body);").unwrap();
    assert_eq!(store.search_journal("SECRET").unwrap(), [ID]);
    for damage in [
        "UPDATE derived_versions SET version=0",
        "DROP TABLE journal_fts",
        "UPDATE derived_versions SET ready=0; DELETE FROM journal_fts; DELETE FROM journal_search_ids",
    ] {
        store.store.db.execute_batch(damage).unwrap();
        drop(store);
        store = f.open();
        assert_eq!(store.search_journal("SECRET").unwrap(), [ID]);
        assert_eq!(schema_version(&store.store.db, "main").unwrap(), version);
        assert_eq!(
            store
                .store
                .db
                .query_row(
                    "SELECT ready FROM derived_versions WHERE name='journal-search'",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
    }
    let dest = Fixture::new();
    let mut restored = dest.create();
    round_trip_journal_backup(&mut store, &mut restored, 1);
    assert!(!has_table(&restored.store.db, "main", "journal_fts").unwrap());
    assert_eq!(restored.search_journal("SECRET").unwrap(), [ID]);
}

#[test]
fn backlinks_follow_only_visible_ast_and_register_targets_and_rebuild() {
    use crate::{
        documents::PrivacyFlag,
        references::{Document, TargetState},
        stream_v1::CONTACTS,
    };
    let f = Fixture::new();
    let mut store = f.create();
    let target = Document::new(CONTACTS, [9; 16]).unwrap();
    let link = format!("[reader]({})", target.markdown());
    let mut entry = doc(&store);
    entry
        .update_markdown(&format!("BACKLINK_TEXT_CANARY {link}"))
        .unwrap();
    store.local_commit(&entry, None, &A, 1).unwrap();
    let expected = vec![Backlink {
        id: ID,
        state: Some(TargetState::Active),
    }];
    assert_eq!(store.backlinks(target, false).unwrap(), expected);
    for damage in [
        "DROP TABLE backlink_targets",
        "UPDATE derived_versions SET version=0 WHERE name='backlinks'",
    ] {
        store.store.db.execute_batch(damage).unwrap();
        assert_eq!(store.backlinks(target, false).unwrap(), expected);
    }
    let payload:Vec<u8>=store.store.db.query_row("SELECT CAST(group_concat(module || hex(source) || hex(target)) AS BLOB) FROM backlink_targets",[],|r|r.get(0)).unwrap();
    assert!(!payload.windows(7).any(|s| s == b"CANARY "));
    entry
        .update_markdown(&format!(
            "```\n{link}\n```\n\n<div>\n{link}\n</div>\n\n[bad](privatale:nope)"
        ))
        .unwrap();
    store.local_commit(&entry, Some(1), &A, 1).unwrap();
    assert!(store.backlinks(target, false).unwrap().is_empty());
    entry.set_contact_link(target.id(), true).unwrap();
    store.local_commit(&entry, Some(2), &A, 1).unwrap();
    assert_eq!(store.backlinks(target, false).unwrap(), expected);
    entry.set_privacy(PrivacyFlag::EncryptedOnly, true).unwrap();
    store.local_commit(&entry, Some(3), &A, 1).unwrap();
    assert_eq!(
        store.backlinks(target, false).unwrap(),
        [Backlink {
            id: ID,
            state: None
        }]
    );
    entry.mark_deleted(10).unwrap();
    store.local_commit(&entry, Some(4), &A, 1).unwrap();
    assert!(store.backlinks(target, false).unwrap().is_empty());
    assert_eq!(
        store.backlinks(target, true).unwrap(),
        [Backlink {
            id: ID,
            state: None
        }]
    );
}

#[test]
fn interrupted_search_rebuild_keeps_only_complete_batches() {
    let fixture = Fixture::new();
    let mut store = fixture.create();
    assert!(store.keep_local().unwrap());
    for n in 1..=65 {
        let entry = Entry::create(
            [n; 16],
            1,
            store.replica(),
            budget(),
            1,
            "2026-03-01",
            "original",
        )
        .unwrap();
        store.local_commit(&entry, None, &A, 1).unwrap();
    }
    let db = &store.store.db;
    // The failed snapshot is in the second transaction, after 64 durable rows.
    let last = [65u8; 16];
    let snapshot: Vec<u8> = db
        .query_row("SELECT snapshot FROM documents WHERE id=?1", [last], |r| {
            r.get(0)
        })
        .unwrap();
    db.execute("UPDATE documents SET snapshot=x'01' WHERE id=?1", [last])
        .unwrap();
    assert!(store.search_journal("original").is_err());
    drop(store);
    let store = fixture.open();
    let db = &store.store.db;
    let progress: (i64, i64) = db
        .query_row(
            "SELECT (SELECT count(*) FROM journal_search_ids), ready
         FROM derived_versions WHERE name='journal-search'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(progress, (64, 0));
    db.execute(
        "UPDATE documents SET snapshot=?1 WHERE id=?2",
        params![snapshot, last],
    )
    .unwrap();
    assert_eq!(store.search_journal("original").unwrap().len(), 65);
    let ready: i64 = db
        .query_row(
            "SELECT ready FROM derived_versions WHERE name='journal-search'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(ready, 1);
}

#[test]
fn backlinks_qualify_sources_with_identical_ids_in_selected_journal_and_contacts() {
    use crate::{
        references::{Document, TargetState},
        stream_v1::{CONTACTS, JOURNAL},
    };
    let journal_home = Fixture::new();
    let contact_home = Fixture::new();
    let mut journal = journal_home.create();
    let mut contacts = SyncStore::for_stream(
        Store::create(&contact_home.path(), &K, O, D, M, budget()).unwrap(),
        [14; 16],
    )
    .unwrap();
    let target = Document::new(CONTACTS, [9; 16]).unwrap();
    let mut note = doc(&journal);
    note.update_markdown(&format!("[contact]({})", target.markdown()))
        .unwrap();
    journal.local_commit(&note, None, &A, 1).unwrap();
    let mut contact = doc(&contacts);
    contact.set_contact_link(target.id(), true).unwrap();
    contacts.local_commit(&contact, None, &A, 1).unwrap();
    let lookup = |j: &SyncStore, c: &SyncStore| {
        crate::native_store::backlinks_across([(JOURNAL, j), (CONTACTS, c)], target, false).unwrap()
    };
    let active = Some(TargetState::Active);
    let linked = (Document::new(CONTACTS, ID).unwrap(), active);
    assert_eq!(
        lookup(&journal, &contacts),
        [linked, (Document::new(JOURNAL, ID).unwrap(), active)]
    );
    note.update_markdown("removed").unwrap();
    journal.local_commit(&note, Some(1), &A, 1).unwrap();
    assert_eq!(lookup(&journal, &contacts), [linked]);
    contact.mark_deleted(20).unwrap();
    contacts.local_commit(&contact, Some(1), &A, 1).unwrap();
    assert!(lookup(&journal, &contacts).is_empty());
}

#[test]
fn legacy_contact_backlinks_respect_module_and_unlink_rank_on_read_only_handles() {
    use crate::{
        references::Document,
        stream_v1::{CONTACTS, JOURNAL},
    };
    let home = Fixture::new();
    let mut store = home.create();
    let target = Document::new(CONTACTS, [9; 16]).unwrap();
    let mut e = doc(&store);
    let legacy = format!("contact-{}", "09".repeat(16));
    e.set_tag(&legacy, true).unwrap();
    store.local_commit(&e, None, &A, 1).unwrap();
    let open = || SyncStore::open_read_only(&home.path(), &K, O, D, M, budget(), O).unwrap();
    assert!(
        open()
            .backlinks_in(JOURNAL, target, false)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        open().backlinks_in(CONTACTS, target, false).unwrap().len(),
        1
    );
    assert!(!has_table(&store.store.db, "main", "derived_versions").unwrap());
    assert_eq!(
        SyncStore::open_for_index(&home.path(), &K, O, D, M, budget(), O)
            .unwrap()
            .backlinks_in(CONTACTS, target, false)
            .unwrap()
            .len(),
        1
    );
    e.set_contact_link(target.id(), false).unwrap();
    store.local_commit(&e, Some(1), &A, 1).unwrap();
    assert!(
        open()
            .backlinks_in(CONTACTS, target, false)
            .unwrap()
            .is_empty()
    );
    e.set_tag(&legacy, true).unwrap();
    store.local_commit(&e, Some(2), &A, 1).unwrap();
    assert_eq!(
        store.backlinks_in(CONTACTS, target, false).unwrap().len(),
        1
    );
    assert_eq!(
        open().backlinks_in(CONTACTS, target, false).unwrap().len(),
        1
    );
}

#[test]
fn doctor_accepts_lazy_search_and_backlink_rows() {
    let f = Fixture::new();
    let mut store = f.create();
    store.keep_local().unwrap();
    let target = crate::references::Document::new("journal", ID).unwrap();
    let first = doc(&store);
    store.local_commit(&first, None, &A, 1).unwrap();
    assert_eq!(store.search_journal("SECRET").unwrap(), [ID]);
    assert!(store.backlinks(target, false).unwrap().is_empty());
    let mut next = Entry::create(
        [33; 16],
        1,
        store.replica(),
        budget(),
        1,
        "2024-01-03",
        "second",
    )
    .unwrap();
    store.local_commit(&next, None, &A, 1).unwrap();
    for _ in 0..2 {
        let report = store.deep_report("journal", &f.path(), Default::default(), |_, _| Ok(None));
        assert!(report.counts.is_empty(), "{:?}", report.counts);
        assert!(!store.rebuild_search.get());
        assert_eq!(store.search_journal("second").unwrap(), [[33; 16]]);
        store.backlinks(target, false).unwrap();
        let rev = store.load(next.id()).unwrap().unwrap().revision;
        next.splice(0, 0, "new ").unwrap();
        store.local_commit(&next, Some(rev), &A, 1).unwrap();
    }
}

#[test]
fn deep_doctor_checks_local_data_and_rebuilds_search_only_on_next_query() {
    use crate::documents::{AttachmentSpec, FileKey};
    let f = Fixture::new();
    let mut store = f.create();
    let mut e = doc(&store);
    let blob = [17; 16];
    e.add_attachment(&AttachmentSpec {
        id: [16; 16],
        blob_id: blob,
        mime: "text/plain".into(),
        size: 3,
        created_at: 1,
        caption: "attachment-canary".into(),
        file_key: FileKey::new(K),
    })
    .unwrap();
    let commit = store.local_commit(&e, None, &A, 1).unwrap();
    let orphan = [18; 16];
    let track = BTreeSet::from([(ID, orphan)]);
    let missing = store.deep_report("journal", &f.path(), track, |_, _| Ok(None));
    let hex = |id| format!("{:032x}", u128::from_be_bytes(id));
    assert_eq!(missing.ids["key_version_missing"], [hex(commit.item_id)]);
    assert_eq!(missing.ids["blob_missing"], [hex(blob)]);
    assert_eq!(missing.ids["blob_orphan"], [hex(orphan)]);
    store.add_key(1, &A).unwrap();
    // A received attachment can be read on demand after the record syncs.
    let peer = Fixture::new();
    let mut receiving = peer.create();
    receiving.add_key(1, &A).unwrap();
    peer.transport()
        .receive(&delivery(&e.snapshot().unwrap(), 1))
        .unwrap();
    receiving.apply_next(&A, 1).unwrap();
    let remote =
        receiving.deep_report("journal", &peer.path(), Default::default(), |_, _| Ok(None));
    assert_eq!(remote.blobs_not_cached, 1);
    assert!(!remote.counts.contains_key("blob_missing"));
    let bad = f.0.join("synthetic-content");
    fs::write(&bad, b"bad").unwrap();
    assert_eq!(store.search_journal("SECRET").unwrap(), [ID]);
    store
        .store
        .db
        .execute("UPDATE journal_fts SET body='different'", [])
        .unwrap();
    let report = store.deep_report("journal", &f.path(), Default::default(), |_, _| {
        Ok(Some(BackupBlobFile {
            file: fs::File::open(&bad).unwrap(),
            sha256: None,
        }))
    });
    assert_eq!(report.ids["blob_invalid"], [hex(blob)]);
    assert_eq!(report.counts["search_rebuild"], 1);
    assert!(!report.counts.contains_key("queue_invalid"));
    assert_eq!(
        store
            .store
            .db
            .query_row("SELECT body FROM journal_fts", [], |r| r
                .get::<_, String>(0))
            .unwrap(),
        "different"
    );
    assert_eq!(store.search_journal("SECRET").unwrap(), [ID]);
    store
        .store
        .db
        .execute("UPDATE journal_fts_content SET c0='shadow canary'", [])
        .unwrap();
    let pages = database_integrity(&f.path(), &K);
    assert_eq!(pages[0].integrity_check, IntegrityStatus::SearchRebuild);
    assert_eq!(
        store
            .deep_report("journal", &f.path(), Default::default(), |_, _| Ok(None))
            .counts["search_rebuild"],
        1
    );
    drop(store);
    let mut store = f.open();
    store.add_key(1, &A).unwrap();
    assert_eq!(store.search_journal("SECRET").unwrap(), [ID]);
    let invalid = store.deep_report("contacts", &f.path(), Default::default(), |_, _| Ok(None));
    assert_eq!(invalid.ids["descriptor_invalid"], [hex(ID)]);
    store
        .store
        .db
        .execute("UPDATE documents SET snapshot=x'ff'", [])
        .unwrap();
    let damaged = store.deep_report("journal", &f.path(), Default::default(), |_, _| Ok(None));
    assert_eq!(damaged.ids["document_invalid"], [hex(ID)]);
    for report in [missing, report, invalid, damaged] {
        let json = serde_json::to_string(&report).unwrap();
        for secret in ["SECRET", "attachment-canary", f.0.to_str().unwrap()] {
            assert!(!json.contains(secret));
        }
    }
}

#[test]
fn grant_scope_privacy_and_unicode_replacement() {
    use crate::documents::{PrivacyFlag, ai_access::replace_unique};
    use crate::stream_v1::{JOURNAL, MODULE_FIELDS};
    let f = Fixture::new();
    let mut store = f.create();
    store.migrate_journal(&K, &A).unwrap();
    let grant = AccessGrant {
        id: "test".into(),
        module: JOURNAL.into(),
        tag: Some([10; 16]),
        since: Some("2026-01-08".into()),
        until: Some("2026-02-01".into()),
        expires: 100,
        tools: AccessTool::Read.bit(),
        revoked: false,
    };
    store.create_grant(&grant).unwrap();
    let g = store.access_grant("test").unwrap().unwrap();
    assert!(g.permits(AccessTool::Read, 99));
    assert!(!g.permits(AccessTool::Read, 100));
    assert!(!g.permits(AccessTool::ProposeEdit, 99));
    let mut e = Entry::create(ID, 1, store.replica(), budget(), 10, "2026-01", "✨Ж aaab").unwrap();
    assert!(!g.scope().contains(JOURNAL, &e).unwrap());
    e.set_tag_id([10; 16], true).unwrap();
    assert!(g.scope().contains(JOURNAL, &e).unwrap());
    assert!(!g.scope().contains("contacts", &e).unwrap());
    e.set_entry_date("2026-03").unwrap();
    assert!(!g.scope().contains(JOURNAL, &e).unwrap());
    e.set_entry_date("2026-01").unwrap();
    for find in ["", "absent", "aa"] {
        assert!(replace_unique(&mut e, find, "oops").is_err());
        assert_eq!(e.markdown(), "✨Ж aaab");
    }
    replace_unique(&mut e, "Ж", "字").unwrap();
    assert_eq!(
        g.scope()
            .read(JOURNAL, &e, &MODULE_FIELDS, false)
            .unwrap()
            .as_deref(),
        Some("✨字 aaab")
    );
    for flag in [PrivacyFlag::HiddenFromAi, PrivacyFlag::EncryptedOnly] {
        e.set_privacy(flag, true).unwrap();
        assert!(
            g.scope()
                .read(JOURNAL, &e, &MODULE_FIELDS, false)
                .unwrap()
                .is_none()
        );
        e.set_privacy(flag, false).unwrap();
    }
    e.mark_deleted(10).unwrap();
    assert!(!g.scope().contains(JOURNAL, &e).unwrap());
    assert!(store.revoke_grant("test").unwrap());
    assert!(
        !store
            .access_grant("test")
            .unwrap()
            .unwrap()
            .permits(AccessTool::Read, 99)
    );
}

#[test]
fn audit_and_proposal_rows_name_the_document_as_hexadecimal_text() {
    let mut audit = AccessAudit {
        time: 10,
        grant: "test".into(),
        tool: "read".into(),
        doc: Some([0xab; 16]),
        reason: "fixture".into(),
        result: "ok".into(),
    };
    let row = serde_json::to_value(&audit).unwrap();
    assert_eq!(row["doc"], "ab".repeat(16));
    audit.doc = None;
    assert!(serde_json::to_value(&audit).unwrap()["doc"].is_null());
    let proposal = AccessProposal {
        n: 1,
        grant: "test".into(),
        tool: "propose_entry".into(),
        doc: [0x01; 16],
        revision: None,
        payload: "{}".into(),
        status: "pending".into(),
    };
    assert_eq!(
        serde_json::to_value(&proposal).unwrap()["doc"],
        "01".repeat(16)
    );
}

#[test]
fn grant_proposal_and_document_commit_together() {
    let f = Fixture::new();
    let mut s = f.create();
    s.migrate_journal(&K, &A).unwrap();
    let g = AccessGrant {
        id: "test".into(),
        module: "journal".into(),
        tag: None,
        since: None,
        until: None,
        expires: 1000,
        revoked: false,
        tools: 15,
    };
    s.create_grant(&g).unwrap();
    let e = Entry::create(ID, 1, s.replica(), budget(), 10, "", "original").unwrap();
    let mut audit = AccessAudit {
        time: 10,
        grant: "test".into(),
        tool: "propose_entry".into(),
        doc: Some(ID),
        reason: "fixture".into(),
        result: "ok".into(),
    };
    let n = s.propose(&audit, None, "original").unwrap();
    assert!(s.load(ID).unwrap().is_none());
    assert!(s.commit_proposal(n + 1, &e, None, &A, 1).is_err());
    assert!(s.load(ID).unwrap().is_none());
    let saved = s.commit_proposal(n, &e, None, &A, 1).unwrap();
    assert!(s.proposals(None).unwrap().is_empty());
    assert_eq!(s.proposals(Some(n)).unwrap()[0].status, "accepted");
    audit.tool = "propose_edit".into();
    let edit = s.propose(&audit, Some(saved.revision), "patch").unwrap();
    assert_eq!(s.access_log(Some("test")).unwrap().len(), 2);
    let mut e = e;
    e.splice(0, 0, "manual ").unwrap();
    s.local_commit(&e, Some(saved.revision), &A, 1).unwrap();
    assert!(
        s.commit_proposal(edit, &e, Some(saved.revision), &A, 1)
            .is_err()
    );
    assert_eq!(s.proposals(None).unwrap()[0].n, edit);
    assert!(s.reject_proposal(edit).unwrap());
    assert!(s.proposals(Some(edit)).unwrap()[0].payload.is_empty());
    assert_eq!(
        s.load(ID).unwrap().unwrap().entry.markdown(),
        "manual original"
    );
}

#[test]
fn scoped_search_applies_visibility_before_result_limit() {
    let f = Fixture::new();
    let mut store = f.create();
    for n in 1..=101 {
        let entry = Entry::create(
            [n; 16],
            1,
            store.replica(),
            budget(),
            10,
            "2026-01-02",
            "sample",
        )
        .unwrap();
        store.local_commit(&entry, None, &A, 1).unwrap();
    }
    let query = crate::documents::query::Query::parse("sample").unwrap();
    let rows = store
        .search_query_where(&query, None, |id| Ok(id[0] == 101))
        .unwrap();
    assert_eq!(rows, [[101; 16]]);
}

#[test]
fn access_log_keeps_no_proposed_or_stored_text_in_a_keyless_database() {
    const CANARY: &str = "privataleaccesslogcanary";
    let has_canary = |bytes: &[u8]| bytes.windows(CANARY.len()).any(|w| w == CANARY.as_bytes());
    let fixture = Fixture::new();
    let dir = fixture.path();
    // The real schema and production pragmas without SQLCipher, so the test
    // reads the stored bytes. Only this disposable synthetic fixture omits a key.
    let raw = Store::create_with(&dir, O, D, M, budget(), |dir| {
        let db = open_state(dir)?;
        configure_state(&db)?;
        Ok(db)
    })
    .unwrap();
    let mut store = SyncStore::new(raw).unwrap();
    assert!(store.keep_local().unwrap());
    // The verified pair copy of a migration needs a key; build layout 8 in place.
    store
        .store
        .db
        .execute_batch(include_str!("../grant-schema.sql"))
        .unwrap();
    store
        .create_grant(&AccessGrant {
            id: "test".into(),
            module: "journal".into(),
            tag: None,
            since: None,
            until: None,
            expires: 1000,
            tools: 15,
            revoked: false,
        })
        .unwrap();
    let entry = Entry::create(ID, 1, store.replica(), budget(), 10, "", "ordinary page").unwrap();
    let saved = store.local_commit(&entry, None, &A, 1).unwrap();
    let mut call = AccessAudit {
        time: 10,
        grant: "test".into(),
        tool: "read".into(),
        doc: Some(ID),
        reason: "synthetic reason".into(),
        result: "ok".into(),
    };
    store.audit_call(&call).unwrap();
    call.tool = "propose_edit".into();
    let edit = store
        .propose(
            &call,
            Some(saved.revision),
            &format!(r#"{{"find":"ordinary","replace":"{CANARY}"}}"#),
        )
        .unwrap();
    call.tool = "propose_entry".into();
    call.doc = Some([7; 16]);
    let new = store
        .propose(&call, None, &format!(r#"{{"markdown":"{CANARY}"}}"#))
        .unwrap();
    call.tool = "find".into();
    call.doc = None;
    call.result = "E_GRANT".into();
    store.audit_call(&call).unwrap();

    let state = dir.join("state.db");
    assert!(
        has_canary(&fs::read(&state).unwrap()),
        "positive control: the pending proposals hold the proposed text"
    );
    let log = store.access_log(None).unwrap();
    assert_eq!(
        log.iter().map(|row| row.tool.as_str()).collect::<Vec<_>>(),
        ["read", "propose_edit", "propose_entry", "find"]
    );
    for row in &log {
        assert_eq!(row.reason, "synthetic reason");
        assert!(!format!("{row:?}").contains(CANARY));
    }
    let stored: Vec<String> = store
        .store
        .db
        .prepare("SELECT quote(time)||quote(grant_id)||quote(tool)||quote(doc)||quote(reason)||quote(result) FROM mcp_audit")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(stored.len(), 4);
    assert!(stored.iter().all(|row| !row.contains(CANARY)));

    // Once both proposals are closed, no file of the store holds the proposed
    // text: the access log and the closed proposals kept no copy of it.
    assert!(store.reject_proposal(edit).unwrap());
    assert!(store.reject_proposal(new).unwrap());
    let scan = || {
        for item in fs::read_dir(&dir).unwrap() {
            let path = item.unwrap().path();
            if path.is_file() {
                assert!(
                    !has_canary(&fs::read(&path).unwrap()),
                    "canary survives in {}",
                    path.file_name().unwrap().to_string_lossy()
                );
            }
        }
    };
    scan();
    assert_eq!(store.access_log(Some("test")).unwrap().len(), 4);
    assert_eq!(
        store.load(ID).unwrap().unwrap().entry.markdown(),
        "ordinary page"
    );
    drop(store);
    scan();
}
