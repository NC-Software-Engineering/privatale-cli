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
//! The same observable transitions for a native profile and a small memory model.
#![cfg(all(feature = "native-store", target_os = "linux"))]
use privatale_core::{
    documents::{Budget, DocumentId, Entry, Packet, Replica},
    native_store::{LockedMailbox, MailboxTransport, Store as Database, SyncStore},
    operations::{Key, store::*},
    sync_item_v1::{self, Context, Kind},
};
use proptest::prelude::*;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    rc::Rc,
};
const OWNER: DocumentId = [1; 16];
const DEVICE: DocumentId = [2; 16];
const ID: DocumentId = [3; 16];
const AMK: [u8; 32] = [4; 32];
const KEY: Key = Key {
    amk: &AMK,
    version: 1,
};
const LIMIT: Budget = Budget {
    encoded_bytes: 1_000_000,
    text_bytes: 100_000,
};
const REMOTE: Replica = Replica {
    device_id: [8; 16],
    peer_id: 777,
};

fn entry(replica: Replica) -> Entry {
    Entry::create(ID, 1, replica, LIMIT, 1, "2026-11-12", "base").unwrap()
}
fn encrypted(c: Context, body: &[u8], key: Key) -> EncryptedItem {
    EncryptedItem {
        ciphertext: sync_item_v1::seal(key.amk, &c, body).unwrap(),
        context: c,
    }
}
fn delivery(packet: Packet, seq: u64, kind: Kind) -> Delivery {
    let c = Context {
        owner_id: OWNER,
        doc_id: packet.doc_id,
        item_id: [seq as u8; 16],
        device_id: REMOTE.device_id,
        key_version: 1,
        kind,
        epoch: packet.epoch,
        covers_up_to_seq: (kind == Kind::Snapshot).then_some(seq - 1),
    };
    Delivery {
        seq,
        item: encrypted(c, &packet.bytes, KEY),
    }
}

// Independent, single-threaded model for the operations exercised below.
#[derive(Default, Clone)]
struct Mail {
    pending: Rc<RefCell<BTreeMap<u64, Delivery>>>,
    sent: Rc<RefCell<Vec<EncryptedItem>>>,
}
impl Inbox for Mail {
    fn receive(&mut self, d: &Delivery) -> Result<bool, Error> {
        use std::collections::btree_map::Entry;
        if let Entry::Vacant(slot) = self.pending.borrow_mut().entry(d.seq) {
            slot.insert(d.clone());
            return Ok(true);
        }
        Ok(false)
    }
}
impl Outbox for Mail {
    fn queued(&self) -> Result<Vec<Queued>, Error> {
        Ok(self
            .sent
            .borrow()
            .iter()
            .cloned()
            .map(|item| Queued {
                item,
                sent: false,
                base_seq: None,
            })
            .collect())
    }
}
#[derive(Default)]
struct Memory {
    mail: Mail,
    rows: BTreeMap<DocumentId, (Packet, u64)>,
    retired: BTreeSet<DocumentId>,
    cursor: u64,
    quarantine: Vec<Delivery>,
    checkpoint: bool,
}
impl Memory {
    fn save(&mut self, p: Packet) {
        let rev = self.rows.get(&p.doc_id).map_or(1, |(_, n)| n + 1);
        self.rows.insert(p.doc_id, (p, rev));
    }
    fn enqueue(&self, p: &Packet, kind: Kind, key: Key) {
        let c = Context {
            owner_id: OWNER,
            doc_id: p.doc_id,
            item_id: [1 + self.mail.sent.borrow().len() as u8; 16],
            device_id: DEVICE,
            key_version: key.version,
            kind,
            epoch: p.epoch,
            covers_up_to_seq: None,
        };
        let body = if kind == Kind::Purge {
            &[][..]
        } else {
            &p.bytes
        };
        self.mail.sent.borrow_mut().push(encrypted(c, body, key));
    }
    fn open(d: &Delivery, key: &[u8; 32], v: u32) -> Result<Packet, Error> {
        let c = &d.item.context;
        if c.owner_id != OWNER {
            return Err(Error::WrongOwner);
        }
        if c.key_version != v {
            return Err(Error::MissingKey);
        }
        let bytes = sync_item_v1::open(key, c, &d.item.ciphertext).map_err(|_| Error::Crypto)?;
        Ok(Packet {
            doc_id: c.doc_id,
            epoch: c.epoch,
            bytes,
        })
    }
}
impl RecordStore for Memory {
    fn replica(&self) -> Replica {
        Replica {
            device_id: DEVICE,
            peer_id: 123,
        }
    }
    fn budget(&self) -> Budget {
        LIMIT
    }
    fn load(&self, id: DocumentId) -> Result<Option<StoredEntry>, Error> {
        self.rows
            .get(&id)
            .map(|(p, r)| {
                Ok(StoredEntry {
                    entry: Entry::from_snapshot(p, self.replica(), LIMIT)
                        .map_err(|_| Error::InvalidDocument)?,
                    revision: *r,
                })
            })
            .transpose()
    }
    fn is_retired(&self, id: DocumentId) -> Result<bool, Error> {
        Ok(self.retired.contains(&id))
    }
    fn local_commit(&mut self, e: &Entry, expected: Option<u64>, key: Key) -> Result<(), Error> {
        if self.is_retired(e.id())? {
            return Err(Error::WrongEpoch);
        }
        if self.rows.get(&e.id()).map(|r| r.1) != expected {
            return Err(Error::StaleRevision);
        }
        let p = e.snapshot().map_err(|_| Error::InvalidDocument)?;
        self.enqueue(&p, Kind::Change, key);
        self.save(p);
        Ok(())
    }
    fn purge_confirmed(
        &mut self,
        id: DocumentId,
        r: u64,
        key: Key,
        _now: u64,
        _discard: bool,
    ) -> Result<(), Error> {
        let row = self.load(id)?.ok_or(Error::StaleRevision)?;
        if row.revision != r {
            return Err(Error::StaleRevision);
        }
        if !row.entry.is_deleted().unwrap() {
            return Err(Error::InvalidDocument);
        }
        let (p, _) = self.rows.remove(&id).unwrap();
        self.mail
            .sent
            .borrow_mut()
            .retain(|i| i.context.doc_id != id);
        self.enqueue(&p, Kind::Purge, key);
        self.retired.insert(id);
        Ok(())
    }
}
impl ApplyStore for Memory {
    fn cursor(&self) -> Result<u64, Error> {
        Ok(self.cursor)
    }
    fn apply_next_at(&mut self, k: &[u8; 32], v: u32, _at: u64) -> Result<ApplyResult, Error> {
        let seq = self.cursor + 1;
        let Some(d) = self.mail.pending.borrow().get(&seq).cloned() else {
            return Ok(ApplyResult::Gap);
        };
        let result = match Self::open(&d, k, v) {
            Err(Error::Crypto) => {
                self.quarantine.push(d);
                ApplyResult::Quarantined(seq)
            }
            Err(e) => return Err(e),
            Ok(mut p) => {
                if let Some(mut row) = self.load(p.doc_id)? {
                    if row.entry.epoch() != p.epoch {
                        return Err(Error::WrongEpoch);
                    }
                    row.entry.apply(&p).map_err(|_| Error::InvalidDocument)?;
                    p = row.entry.snapshot().unwrap();
                } else {
                    Entry::from_snapshot(&p, self.replica(), LIMIT)
                        .map_err(|_| Error::InvalidDocument)?;
                }
                self.save(p);
                ApplyResult::Applied(seq)
            }
        };
        self.mail.pending.borrow_mut().remove(&seq);
        self.cursor = seq;
        Ok(result)
    }
    fn begin_checkpoint(&mut self) -> Result<(), Error> {
        self.checkpoint = true;
        Ok(())
    }
    fn checkpoint_document(
        &mut self,
        covers: u64,
        d: Option<&Delivery>,
        id: DocumentId,
        k: &[u8; 32],
        v: u32,
        _at: u64,
    ) -> Result<DocumentReset, Error> {
        let d = d.ok_or(Error::InvalidSequence)?;
        let c = &d.item.context;
        if !self.checkpoint
            || c.kind != Kind::Snapshot
            || c.doc_id != id
            || c.covers_up_to_seq != Some(covers)
            || d.seq <= covers
        {
            return Err(Error::InvalidSequence);
        }
        match Self::open(d, k, v) {
            Ok(p) => {
                Entry::from_snapshot(&p, self.replica(), LIMIT)
                    .map_err(|_| Error::InvalidDocument)?;
                self.save(p);
                Ok(DocumentReset::Installed)
            }
            Err(Error::Crypto) => Ok(DocumentReset::Unverified),
            Err(e) => Err(e),
        }
    }
    fn finish_checkpoint(&mut self, covers: u64) -> Result<(), Error> {
        if covers < self.cursor {
            return Err(Error::CursorRewind);
        }
        self.cursor = covers;
        self.checkpoint = false;
        Ok(())
    }
}
struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// Only fixture construction knows how either store is represented.
fn both(run: impl Fn(&mut dyn ReplicaStore, &mut dyn Inbox, &dyn Outbox)) {
    let mut memory = Memory::default();
    let mail = memory.mail.clone();
    run(&mut memory, &mut mail.clone(), &mail);
    let dir = Temp(std::env::temp_dir().join(format!(
        "privatale-conformance-{}",
        u128::from_be_bytes({
            let mut buf = [0; 16];
            getrandom::fill(&mut buf).unwrap();
            buf
        })
    )));
    fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
    let db = dir.0.join("db");
    let mut s =
        SyncStore::new(Database::create(&db, &[5; 32], OWNER, DEVICE, [6; 32], LIMIT).unwrap())
            .unwrap();
    run(
        &mut s,
        &mut MailboxTransport::open(&db, OWNER).unwrap(),
        &LockedMailbox::open(&db, OWNER).unwrap(),
    );
}
trait ReplicaStore: RecordStore + ApplyStore {}
impl<T: RecordStore + ApplyStore> ReplicaStore for T {}

#[test]
fn commit_queue_stale_write_trash_restore_and_purge() {
    both(|s, _, out| {
        let mut e = entry(s.replica());
        s.local_commit(&e, None, KEY).unwrap();
        let items = out.queued().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].item.context.kind, Kind::Change);
        e.splice(0, 0, "stale").unwrap();
        assert_eq!(s.local_commit(&e, None, KEY), Err(Error::StaleRevision));
        let items2 = out.queued().unwrap();
        assert_eq!(items2.len(), 1);
        assert_eq!(items2[0].item.ciphertext, items[0].item.ciphertext);
        for deleted in [true, false, true] {
            let mut row = s.load(ID).unwrap().unwrap();
            assert_eq!(row.entry.markdown(), "base");
            if deleted {
                row.entry.mark_deleted(100).unwrap()
            } else {
                row.entry.restore().unwrap()
            }
            s.local_commit(&row.entry, Some(row.revision), KEY).unwrap();
            assert_eq!(
                s.load(ID).unwrap().unwrap().entry.is_deleted().unwrap(),
                deleted
            );
        }
        let r = s.load(ID).unwrap().unwrap().revision;
        s.purge_confirmed(ID, r, KEY, 101, false).unwrap();
        assert!(s.load(ID).unwrap().is_none() && s.is_retired(ID).unwrap());
        let q = out.queued().unwrap();
        assert_eq!(q.len(), 1);
        assert_eq!(q[0].item.context.kind, Kind::Purge);
        assert_eq!(s.local_commit(&e, None, KEY), Err(Error::WrongEpoch));
    });
}
#[test]
fn quarantine_and_checkpoint_advance_only_authenticated_epoch() {
    both(|s, inbox, _| {
        let mut e = entry(REMOTE);
        let mut bad = delivery(e.snapshot().unwrap(), 1, Kind::Change);
        bad.item.ciphertext[40] ^= 1;
        inbox.receive(&bad).unwrap();
        assert_eq!(
            s.apply_next_at(&AMK, 1, 10).unwrap(),
            ApplyResult::Quarantined(1)
        );
        assert!(s.load(ID).unwrap().is_none());
        inbox
            .receive(&delivery(e.snapshot().unwrap(), 2, Kind::Change))
            .unwrap();
        assert_eq!(
            s.apply_next_at(&AMK, 1, 10).unwrap(),
            ApplyResult::Applied(2)
        );
        e.update_markdown("replacement").unwrap();
        let snap = delivery(e.forget_history().unwrap(), 6, Kind::Snapshot);
        s.begin_checkpoint().unwrap();
        let mut corrupt = snap.clone();
        corrupt.item.ciphertext[40] ^= 1;
        assert_eq!(
            s.checkpoint_document(5, Some(&corrupt), ID, &AMK, 1, 10)
                .unwrap(),
            DocumentReset::Unverified
        );
        assert_eq!(s.load(ID).unwrap().unwrap().entry.epoch(), 1);
        s.begin_checkpoint().unwrap();
        assert_eq!(
            s.checkpoint_document(5, Some(&snap), ID, &AMK, 1, 10)
                .unwrap(),
            DocumentReset::Installed
        );
        assert_eq!(s.cursor().unwrap(), 2);
        s.finish_checkpoint(5).unwrap();
        assert_eq!(s.cursor().unwrap(), 5);
        let row = s.load(ID).unwrap().unwrap();
        assert_eq!(row.entry.epoch(), 2);
        assert_eq!(row.entry.markdown(), "replacement");
    });
}

// Independent edits can be assigned different server sequence numbers.
// The transport may also deliver those numbers out of order or more than once.
fn replay(order: Vec<usize>, permutation: [u32; 4]) {
    let base = entry(REMOTE);
    let original = base.snapshot().unwrap();

    // Derive every replica from the same causal history.
    let mut expected = Entry::from_snapshot(
        &original,
        Replica {
            device_id: [10; 16],
            peer_id: 888,
        },
        LIMIT,
    )
    .unwrap();
    let changes: Vec<_> = ["a", "b", "c"]
        .into_iter()
        .enumerate()
        .map(|(i, c)| {
            let replica = Replica {
                device_id: [21 + i as u8; 16],
                peer_id: 900 + i as u64,
            };
            let mut copy = Entry::from_snapshot(&original, replica, LIMIT).unwrap();
            let v = copy.version();
            copy.splice(0, 0, c).unwrap();
            let delta = copy.changes_since(&v).unwrap();
            expected.apply(&delta).unwrap();
            (replica, delta)
        })
        .collect();
    let mut all = [0, 1, 2, 3];
    all.sort_by_key(|i| permutation[*i]);
    let mut items = vec![delivery(original, 1, Kind::Change)];
    for i in all.into_iter().filter(|i| *i != 0) {
        let (replica, delta) = &changes[i - 1];
        let mut context = items[0].item.context.clone();
        context.item_id = [i as u8 + 1; 16];
        context.device_id = replica.device_id;
        items.push(Delivery {
            seq: items.len() as u64 + 1,
            item: encrypted(context, &delta.bytes, KEY),
        });
    }
    both(|s, inbox, _| {
        let mut seen = BTreeSet::new();
        for i in order.iter().copied().chain(all).chain(all) {
            assert_eq!(inbox.receive(&items[i]).unwrap(), seen.insert(i));
        }
        for seq in 1..=4 {
            assert_eq!(
                s.apply_next_at(&AMK, 1, 10).unwrap(),
                ApplyResult::Applied(seq)
            );
        }
        assert_eq!(s.apply_next_at(&AMK, 1, 10).unwrap(), ApplyResult::Gap);
        assert_eq!(s.cursor().unwrap(), 4);
        let got = s.load(ID).unwrap().unwrap().entry;
        assert_eq!(got.markdown(), expected.markdown());
        assert_eq!(got.version(), expected.version());
    });
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 12, failure_persistence: None, ..Default::default() })]
    #[test]
    fn sync06_reordered_and_repeated_deliveries(
        order in prop::collection::vec(0usize..4,0..24),
        permutation in prop::array::uniform4(any::<u32>())
    ) {
        replay(order,permutation);
    }
}
