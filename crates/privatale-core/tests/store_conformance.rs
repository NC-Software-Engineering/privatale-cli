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
#[path = "../examples/support/store_cases.rs"]
mod cases;
use cases::{AMK, DEVICE, LIMIT, OWNER, ReplicaStore, encrypted, replay};
use privatale_core::os_fill as fill;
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
fn backends(run: impl Fn(&mut dyn ReplicaStore, &mut dyn Inbox, &dyn Outbox)) {
    let mut web = privatale_core::web_store::WebStore::open(
        Rc::new(privatale_core::web_store::MemoryStorage::default()),
        OWNER,
        DEVICE,
        &AMK,
        LIMIT,
        Box::new(privatale_core::ports::OsEntropy),
    )
    .unwrap();
    let mut inbox = web.mailbox();
    let outbox = web.mailbox();
    run(&mut web, &mut inbox, &outbox);
    let mut memory = Memory::default();
    let mail = memory.mail.clone();
    run(&mut memory, &mut mail.clone(), &mail);
    native(|s, i, o| run(s, i, o));
}
fn native(run: impl FnOnce(&mut SyncStore, &mut dyn Inbox, &dyn Outbox)) {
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

#[test]
fn journal_search_vectors() {
    fn check(s: &mut impl Store) {
        use privatale_core::documents::{PrivacyFlag, query::Query};
        for (i, date, text) in [
            (1, "2026-02-11", "Café au lait хвърчило"),
            (2, "2026-02-12", "CAFE\u{301} OR"),
            (3, "2027-01-02", "A.b Хвърчило"),
            (4, "", "undated"),
            (5, "2026-01-01", "canary"),
            (6, "2026-01-01", "canary"),
        ] {
            let mut e = Entry::create([i; 16], 1, s.replica(), LIMIT, 1, date, text).unwrap();
            if i == 5 {
                e.set_privacy(PrivacyFlag::EncryptedOnly, true).unwrap();
            }
            if i == 6 {
                e.mark_deleted(10).unwrap();
            }
            s.local_commit(&e, None, cases::KEY).unwrap();
        }
        let vectors: Vec<(String, Vec<u8>)> = serde_json::from_str(include_str!(
            "../../../test-vectors/search-query-v1/journal.json"
        ))
        .unwrap();
        for (q, ids) in vectors {
            let got = s.search_query(&Query::parse(&q).unwrap(), None).unwrap();
            assert_eq!(
                got,
                ids.into_iter().map(|n| [n; 16]).collect::<Vec<_>>(),
                "{q}"
            );
        }
        for (i, text) in [
            (7, "東京大学 12345 emoji🍀split"),
            (8, "Straße İstanbul O'Neill"),
            (9, "Добро-утро café"),
            (10, "नमस्ते 中文测试"),
        ] {
            let entry =
                Entry::create([i; 16], 1, s.replica(), LIMIT, 1, "2027-01-03", text).unwrap();
            s.local_commit(&entry, None, cases::KEY).unwrap();
        }
        for (q, id) in [
            ("東京*", 7),
            ("12345", 7),
            ("split", 7),
            ("straße", 8),
            ("istanbul", 8),
            ("neill", 8),
            ("утро", 9),
            ("中文*", 10),
            ("नमस्ते", 10),
        ] {
            assert_eq!(
                s.search_query(&Query::parse(q).unwrap(), None).unwrap(),
                [[id; 16]],
                "{q}"
            );
        }
    }
    native(|s, _, _| check(s));
    let mut web = privatale_core::web_store::WebStore::open(
        Rc::new(privatale_core::web_store::MemoryStorage::default()),
        OWNER,
        DEVICE,
        &AMK,
        LIMIT,
        Box::new(privatale_core::ports::OsEntropy),
    )
    .unwrap();
    check(&mut web);
}
