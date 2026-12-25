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
//! Identical storage cases for the host and the WASM fixture.
use super::{backends, fill};
use privatale_core::{
    documents::{Budget, DocumentId, Entry, Packet, Replica},
    operations::{Key, store::*},
    sync_item_v1::{self, Context, Kind},
};
use std::collections::BTreeSet;
pub const OWNER: DocumentId = [1; 16];
pub const DEVICE: DocumentId = [2; 16];
pub const ID: DocumentId = [3; 16];
pub const AMK: [u8; 32] = [4; 32];
pub const KEY: Key = Key {
    amk: &AMK,
    version: 1,
};
pub const LIMIT: Budget = Budget {
    encoded_bytes: 1_000_000,
    text_bytes: 100_000,
};
pub const REMOTE: Replica = Replica {
    device_id: [8; 16],
    peer_id: 777,
};

fn entry(replica: Replica) -> Entry {
    Entry::create(ID, 1, replica, LIMIT, 1, "2026-11-12", "base").unwrap()
}
pub fn encrypted(c: Context, body: &[u8], key: Key) -> EncryptedItem {
    EncryptedItem {
        ciphertext: sync_item_v1::seal_with_entropy(key.amk, &c, body, &mut fill).unwrap(),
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

pub trait ReplicaStore: RecordStore + ApplyStore {}
impl<T: RecordStore + ApplyStore> ReplicaStore for T {}

#[cfg_attr(test, test)]
pub fn commit_queue_stale_write_trash_restore_and_purge() {
    backends(|s, _, out| {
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
#[cfg_attr(test, test)]
pub fn quarantine_and_checkpoint_advance_only_authenticated_epoch() {
    backends(|s, inbox, _| {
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
pub fn replay(order: Vec<usize>, permutation: [u32; 4]) {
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
    backends(|s, inbox, _| {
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
