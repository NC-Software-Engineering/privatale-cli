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
#![cfg(feature = "documents")]
use loro::{ExportMode, LoroDoc};
use privatale_core::documents::{
    Budget, CopyIdentity, Entry, EpochRecovery, Error, Packet, RecoveryReason, Replica,
};

const SECRET: &str = "HISTORY_SECRET_83d7c8fb";
fn budget() -> Budget {
    Budget {
        encoded_bytes: 1_000_000,
        text_bytes: 100_000,
    }
}
fn actor(n: u8) -> Replica {
    Replica {
        device_id: [n; 16],
        peer_id: n as u64,
    }
}
fn copy_id(n: u8) -> CopyIdentity {
    CopyIdentity {
        id: [n; 16],
        source_revision: 7,
        created_at: 456,
    }
}
fn seed() -> Entry {
    Entry::create(
        [1; 16],
        7,
        actor(1),
        budget(),
        123,
        "2026-11-12",
        &format!("{SECRET}\nbody α🦀Z"),
    )
    .unwrap()
}
fn fork(a: &Entry, n: u8) -> Entry {
    Entry::from_snapshot(&a.snapshot().unwrap(), actor(n), budget()).unwrap()
}
fn raw(packet: &Packet) -> LoroDoc {
    let doc = LoroDoc::new();
    doc.import(&packet.bytes).unwrap();
    doc
}
fn contains_secret(bytes: &[u8]) -> bool {
    bytes
        .windows(SECRET.len())
        .any(|window| window == SECRET.as_bytes())
}
fn remove_secret(a: &mut Entry) {
    a.splice(0, SECRET.chars().count() + 1, "").unwrap();
}
fn purged(a: &Entry, forgotten: &loro::Frontiers) {
    let packet = a.snapshot().unwrap();
    assert!(!contains_secret(&packet.bytes));
    assert!(!a.markdown().contains(SECRET));
    let doc = raw(&packet);
    assert!(doc.is_shallow());
    assert!(
        doc.checkout(forgotten).is_err(),
        "old history must not be addressable"
    );
    let root = doc.frontiers_to_vv(&doc.shallow_since_frontiers()).unwrap();
    let history = doc.export_json_updates(&root, &doc.oplog_vv()).unwrap();
    assert!(!format!("{history:?}").contains(SECRET));
}

#[test]
fn epoch_tip_shallow_replacement_preserves_visible_unknown_state() {
    let mut a = seed();
    let forgotten = raw(&a.snapshot().unwrap()).oplog_frontiers();
    remove_secret(&mut a);
    a.set_tag("removed", false).unwrap();
    a.set_tag("retained", true).unwrap();
    a.set_entry_date("2026-11-13").unwrap();
    let before = a.snapshot().unwrap();
    assert!(
        contains_secret(&before.bytes),
        "precondition: full old history actually holds secret"
    );
    let doc = raw(&before);
    doc.set_peer_id(99).unwrap();
    doc.get_map("identity")
        .insert("futureHeader", "keep")
        .unwrap();
    doc.get_map("futureRoot")
        .insert("flag", "keep too")
        .unwrap();
    doc.commit();
    let packet = Packet {
        bytes: doc.export(ExportMode::Snapshot).unwrap(),
        ..before
    };
    a = Entry::from_snapshot(&packet, actor(1), budget()).unwrap();
    let reset = a.forget_history().unwrap();
    assert_eq!(a.epoch(), 8);
    assert_eq!(a.id(), [1; 16]);
    assert_eq!(a.created_at(), "123");
    assert_eq!(a.created_by(), "01010101010101010101010101010101");
    assert_eq!(a.entry_date().unwrap(), "2026-11-13");
    assert_eq!(a.tags().unwrap().get("removed"), Some(&false));
    assert_eq!(a.tags().unwrap().get("retained"), Some(&true));
    let restored = raw(&reset);
    assert_eq!(
        restored
            .get_map("identity")
            .get("futureHeader")
            .unwrap()
            .get_deep_value(),
        "keep".into()
    );
    assert_eq!(
        restored
            .get_map("futureRoot")
            .get("flag")
            .unwrap()
            .get_deep_value(),
        "keep too".into()
    );
    purged(&a, &forgotten);
    // Negative control: merging a shallow snapshot into the OLD instance does
    // not forget its old operations. Production must replace, not merge.
    let merged = raw(&packet);
    merged.import(&reset.bytes).unwrap();
    assert!(!merged.is_shallow());
    assert!(contains_secret(
        &merged.export(ExportMode::Snapshot).unwrap()
    ));
}

#[test]
fn recovery_rebase_two_and_three_replicas_no_old_loro_import() {
    let mut a = seed();
    let forgotten = raw(&a.snapshot().unwrap()).oplog_frontiers();
    remove_secret(&mut a);
    let mut b = fork(&a, 2);
    let mut c = fork(&a, 3);
    let bv = b.version();
    let bb = b.recovery_base();
    let cb = c.recovery_base();
    b.splice(0, 0, "💡").unwrap();
    b.splice(5, 1, "e\u{301}").unwrap();
    c.splice(c.markdown().chars().count(), 0, " offline-C")
        .unwrap();
    let btext = b.markdown();
    let ctext = c.markdown();
    let stale_delta = b.changes_since(&bv).unwrap();
    let reset = a.forget_history().unwrap();
    let before = a.snapshot().unwrap();
    assert_eq!(a.apply(&stale_delta), Err(Error::WrongEpoch));
    assert_eq!(a.snapshot().unwrap().bytes, before.bytes);
    assert!(matches!(
        b.recover_epoch(&reset, Some(&bb), copy_id(41)).unwrap(),
        EpochRecovery::Rebased
    ));
    assert_eq!(b.markdown(), btext);
    purged(&a, &forgotten);
    purged(&b, &forgotten);
    assert!(matches!(
        c.recover_epoch(&reset, Some(&cb), copy_id(42)).unwrap(),
        EpochRecovery::Rebased
    ));
    assert_eq!(c.markdown(), ctext);
    let bp = b.snapshot().unwrap();
    let cp = c.snapshot().unwrap();
    a.apply(&cp).unwrap();
    a.apply(&bp).unwrap();
    a.apply(&cp).unwrap();
    b.apply(&a.snapshot().unwrap()).unwrap();
    c.apply(&b.snapshot().unwrap()).unwrap();
    for replica in [&a, &b, &c] {
        assert_eq!(replica.markdown(), a.markdown());
        assert!(replica.markdown().contains('💡'));
        assert!(replica.markdown().contains("offline-C"));
        purged(replica, &forgotten);
    }
    let before = b.snapshot().unwrap();
    assert_eq!(
        b.recover_epoch(&reset, Some(&bb), copy_id(43)).err(),
        Some(Error::WrongEpoch)
    );
    assert_eq!(b.snapshot().unwrap().bytes, before.bytes);
}

#[test]
fn recovery_strict_conflict_copy_keeps_only_real_local_insertions_not_old_visible_text() {
    let mut a = seed();
    let forgotten = raw(&a.snapshot().unwrap()).oplog_frontiers();
    // Both offline replicas still SEE the secret. A removes it while they edit.
    let mut offline = [fork(&a, 2), fork(&a, 3)];
    let bases = [offline[0].recovery_base(), offline[1].recovery_base()];
    for b in &mut offline {
        b.splice(0, 0, "💡").unwrap();
        b.splice(b.markdown().chars().count(), 0, "++").unwrap();
    }
    remove_secret(&mut a);
    let reset = a.forget_history().unwrap();
    for (i, b) in offline.iter_mut().enumerate() {
        let result = b
            .recover_epoch(&reset, Some(&bases[i]), copy_id(41 + i as u8))
            .unwrap();
        let EpochRecovery::ConflictCopy { copy, notice } = result else {
            panic!("expected explicit conflict copy")
        };
        assert_eq!(notice.reason, RecoveryReason::ConflictingText);
        assert_eq!(notice.old_epoch, 7);
        assert_eq!(notice.new_epoch, 8);
        assert_eq!(notice.source_id, [1; 16]);
        assert_eq!(copy.id(), [41 + i as u8; 16]);
        assert_eq!(copy.markdown(), "💡++");
        assert!(!copy.markdown().contains("body"));
        assert!(!contains_secret(&copy.snapshot().unwrap().bytes));
        assert!(!format!("{notice:?}").contains(SECRET));
        assert_eq!(
            notice
                .edits
                .iter()
                .map(|e| e.insert.as_str())
                .collect::<String>(),
            "💡++"
        );
        assert_eq!(b.markdown(), a.markdown());
        purged(b, &forgotten);
    }
    purged(&a, &forgotten);
}

#[test]
fn recovery_delete_only_conflict_keeps_intent_without_deleted_characters() {
    let mut a = seed();
    let mut packet = a.snapshot().unwrap();
    let fixture = raw(&packet);
    let registers = fixture.get_map("registers");
    for (field, clock, value) in [
        ("meta/x", 1, "obsolete"),
        ("meta/x", 2, "current"),
        ("app/demo/name", 3, "opaque"),
    ] {
        registers
            .insert(&format!("{field}/{clock:016x}/{}", "ab".repeat(16)), value)
            .unwrap();
    }
    packet.bytes = fixture.export(ExportMode::Snapshot).unwrap();
    a = Entry::from_snapshot(&packet, actor(1), budget()).unwrap();
    let mut b = fork(&a, 2);
    let base = b.recovery_base();
    b.splice(SECRET.chars().count() + 1, 4, "").unwrap();
    remove_secret(&mut a);
    let reset = a.forget_history().unwrap();
    let EpochRecovery::ConflictCopy { copy, notice } =
        b.recover_epoch(&reset, Some(&base), copy_id(41)).unwrap()
    else {
        panic!("copy required")
    };
    let mut copy = *copy;
    assert_eq!(copy.copy_origin().unwrap(), Some((a.id(), 7)));
    let mut peer = fork(&copy, 8);
    let base = peer.recovery_base();
    let next = copy.forget_history().unwrap();
    assert!(matches!(
        peer.recover_epoch(&next, Some(&base), copy_id(44)).unwrap(),
        EpochRecovery::Installed
    ));
    assert_eq!(peer.copy_origin().unwrap(), Some((a.id(), 7)));
    let registers = raw(&peer.snapshot().unwrap()).get_map("registers");
    for (field, expected) in [("meta/x/", "current"), ("app/demo/name/", "opaque")] {
        let keys: Vec<_> = registers
            .keys()
            .filter(|key| key.starts_with(field))
            .collect();
        assert_eq!(keys.len(), 1);
        assert_eq!(
            registers.get(keys[0].as_str()).unwrap().get_deep_value(),
            expected.into()
        );
    }
    assert!(copy.markdown().is_empty());
    assert_eq!(notice.edits.iter().map(|e| e.delete).sum::<usize>(), 4);
    assert!(notice.edits.iter().all(|e| e.insert.is_empty()));
    assert!(!format!("{notice:?}").contains(SECRET));
}

#[test]
fn own_epoch_replays_opaque_registers_written_after_the_checkpoint() {
    let source = seed();
    let base = source.recovery_base();
    let mut target = fork(&source, 2);
    target.forget_history().unwrap();
    let mut packet = source.snapshot().unwrap();
    let fixture = raw(&packet);
    let key = format!("meta/color/0000000000000008/{}", "ab".repeat(16));
    fixture.get_map("registers").insert(&key, "blue").unwrap();
    packet.bytes = fixture.export(ExportMode::Snapshot).unwrap();
    let source = Entry::from_snapshot(&packet, actor(1), budget()).unwrap();
    source.carry_onto(&base, &mut target).unwrap();
    let registers = raw(&target.snapshot().unwrap()).get_map("registers");
    let values: Vec<_> = registers
        .keys()
        .filter(|key| key.starts_with("meta/color/"))
        .map(|key| registers.get(key.as_str()).unwrap().get_deep_value())
        .collect();
    assert_eq!(values, vec![loro::LoroValue::from("blue")]);
}

#[test]
fn recovery_missing_base_or_metadata_change_waits_without_reset_or_loss() {
    let mut a = seed();
    let mut b = fork(&a, 2);
    let base = b.recovery_base();
    b.splice(b.markdown().chars().count(), 0, " locally edited")
        .unwrap();
    remove_secret(&mut a);
    let reset = a.forget_history().unwrap();
    let before = b.snapshot().unwrap();
    let EpochRecovery::NeedsReview(notice) = b.recover_epoch(&reset, None, copy_id(41)).unwrap()
    else {
        panic!("must wait")
    };
    assert_eq!(notice.reason, RecoveryReason::MissingBase);
    assert_eq!(b.snapshot().unwrap().bytes, before.bytes);
    assert_eq!(b.epoch(), 7);
    assert!(b.markdown().contains("locally edited"));
    b.set_tag("offline-metadata", true).unwrap();
    let before = b.snapshot().unwrap();
    let EpochRecovery::NeedsReview(notice) =
        b.recover_epoch(&reset, Some(&base), copy_id(41)).unwrap()
    else {
        panic!("must wait")
    };
    assert_eq!(notice.reason, RecoveryReason::MetadataNeedsReview);
    assert_eq!(b.snapshot().unwrap().bytes, before.bytes);
    assert!(b.tags().unwrap()["offline-metadata"]);
}

#[test]
fn recovery_unavailable_checkpoint_waits_and_skipped_newer_epoch_is_allowed() {
    let mut a = seed();
    let mut b = fork(&a, 2);
    let old = b.recovery_base();
    let full = b.snapshot().unwrap();
    let doc = raw(&full);
    doc.set_peer_id(2).unwrap();
    doc.get_map("clocks")
        .insert("02020202020202020202020202020202", "0000000000000002")
        .unwrap();
    doc.commit();
    let shallow = Packet {
        bytes: doc
            .export(ExportMode::ShallowSnapshot(std::borrow::Cow::Borrowed(
                &doc.oplog_frontiers(),
            )))
            .unwrap(),
        ..full
    };
    b = Entry::from_snapshot(&shallow, actor(2), budget()).unwrap();
    remove_secret(&mut a);
    a.forget_history().unwrap();
    let reset = a.forget_history().unwrap();
    let before = b.snapshot().unwrap();
    let EpochRecovery::NeedsReview(notice) =
        b.recover_epoch(&reset, Some(&old), copy_id(41)).unwrap()
    else {
        panic!("old base trimmed")
    };
    assert_eq!(notice.reason, RecoveryReason::UnavailableBase);
    assert_eq!(b.snapshot().unwrap().bytes, before.bytes);
    // A fresh matching checkpoint can recover across more than one epoch.
    let fresh = b.recovery_base();
    b.splice(b.markdown().chars().count(), 0, " saved").unwrap();
    match b.recover_epoch(&reset, Some(&fresh), copy_id(41)).unwrap() {
        EpochRecovery::ConflictCopy { copy, notice } => {
            assert_eq!(copy.markdown(), " saved");
            assert!(!contains_secret(&copy.snapshot().unwrap().bytes));
            assert!(!format!("{notice:?}").contains(SECRET));
        }
        EpochRecovery::NeedsReview(notice) => panic!("unexpected pending: {notice:?}"),
        _ => panic!("expected copy"),
    }
    assert_eq!(b.epoch(), 9);
}

#[test]
fn epoch_invalid_inputs_and_overflow_do_not_mutate_original() {
    let mut a = seed();
    let mut b = fork(&a, 2);
    let base = b.recovery_base();
    let mut wrong = a.snapshot().unwrap();
    wrong.epoch = 8;
    let before = b.snapshot().unwrap();
    assert!(b.recover_epoch(&wrong, Some(&base), copy_id(41)).is_err());
    assert_eq!(b.snapshot().unwrap().bytes, before.bytes);
    let full_new = Entry::create([1; 16], 8, actor(1), budget(), 123, "2026-11-12", "current")
        .unwrap()
        .snapshot()
        .unwrap();
    assert_eq!(
        b.recover_epoch(&full_new, Some(&base), copy_id(41)).err(),
        Some(Error::NotShallow)
    );
    assert_eq!(b.snapshot().unwrap().bytes, before.bytes);
    remove_secret(&mut a);
    let mut reset = a.forget_history().unwrap();
    reset.doc_id = [9; 16];
    assert_eq!(
        b.recover_epoch(&reset, Some(&base), copy_id(41)).err(),
        Some(Error::WrongDocument)
    );
    assert_eq!(b.snapshot().unwrap().bytes, before.bytes);
    let mut exhausted = Entry::create(
        [1; 16],
        u64::MAX,
        actor(1),
        budget(),
        123,
        "2026-11-12",
        "safe",
    )
    .unwrap();
    let before = exhausted.snapshot().unwrap();
    assert_eq!(
        exhausted.forget_history().err(),
        Some(Error::ClockExhausted)
    );
    assert_eq!(exhausted.snapshot().unwrap().bytes, before.bytes);
}

#[test]
fn recovery_bad_copy_identity_and_creation_anchor_preserve_original() {
    let mut a = seed();
    let mut b = fork(&a, 2);
    let base = b.recovery_base();
    b.splice(0, 0, "unsent").unwrap();
    remove_secret(&mut a);
    let reset = a.forget_history().unwrap();
    let before = b.snapshot().unwrap();
    for id in [[0; 16], [1; 16]] {
        assert_eq!(
            b.recover_epoch(
                &reset,
                Some(&base),
                CopyIdentity {
                    id,
                    source_revision: 7,
                    created_at: 456
                }
            )
            .err(),
            Some(Error::InvalidIdentity)
        );
        assert_eq!(b.snapshot().unwrap().bytes, before.bytes);
    }
    let doc = raw(&reset);
    doc.set_peer_id(99).unwrap();
    doc.get_map("identity").insert("createdAt", "456").unwrap();
    doc.get_map("clocks")
        .insert("63636363636363636363636363636363", "0000000000000003")
        .unwrap();
    doc.commit();
    let forged = Packet {
        bytes: doc
            .export(ExportMode::ShallowSnapshot(std::borrow::Cow::Borrowed(
                &doc.oplog_frontiers(),
            )))
            .unwrap(),
        ..reset
    };
    assert_eq!(
        b.recover_epoch(&forged, Some(&base), copy_id(41)).err(),
        Some(Error::InvalidIdentity)
    );
    assert_eq!(b.snapshot().unwrap().bytes, before.bytes);
}

#[test]
fn recovery_budget_and_clock_failures_are_atomic() {
    let mut a = seed();
    let original = a.snapshot().unwrap();
    let small = Budget {
        text_bytes: 128,
        ..budget()
    };
    let mut b = Entry::from_snapshot(&original, actor(2), small).unwrap();
    let base = b.recovery_base();
    b.splice(0, 0, "unsent").unwrap();
    remove_secret(&mut a);
    a.splice(a.markdown().chars().count(), 0, &"x".repeat(200))
        .unwrap();
    let reset = a.forget_history().unwrap();
    let before = b.snapshot().unwrap();
    assert_eq!(
        b.recover_epoch(&reset, Some(&base), copy_id(41)).err(),
        Some(Error::TooLarge)
    );
    assert_eq!(b.snapshot().unwrap().bytes, before.bytes);
    let oversized = Packet {
        bytes: vec![0; budget().encoded_bytes + 1],
        ..reset
    };
    assert_eq!(
        b.recover_epoch(&oversized, Some(&base), copy_id(41)).err(),
        Some(Error::TooLarge)
    );
    assert_eq!(b.snapshot().unwrap().bytes, before.bytes);
    let doc = raw(&original);
    doc.set_peer_id(99).unwrap();
    doc.get_map("clocks")
        .insert("63636363636363636363636363636363", "ffffffffffffffff")
        .unwrap();
    doc.commit();
    let packet = Packet {
        bytes: doc.export(ExportMode::Snapshot).unwrap(),
        ..original
    };
    let mut exhausted = Entry::from_snapshot(&packet, actor(1), budget()).unwrap();
    let before = exhausted.snapshot().unwrap();
    assert_eq!(
        exhausted.forget_history().err(),
        Some(Error::ClockExhausted)
    );
    assert_eq!(exhausted.snapshot().unwrap().bytes, before.bytes);
}

#[test]
fn recovery_resource_limit_fallback_keeps_copy_and_discards_partial_candidate() {
    let mut a = seed();
    remove_secret(&mut a);
    a.splice(0, a.markdown().chars().count(), &"a".repeat(100))
        .unwrap();
    let mut b = Entry::from_snapshot(
        &a.snapshot().unwrap(),
        actor(2),
        Budget {
            text_bytes: 128,
            ..budget()
        },
    )
    .unwrap();
    let base = b.recovery_base();
    // Original edit ordering fits 128, but reverse-coordinate rebase would
    // first insert 90 into the 100-character base. It must not publish that
    // intermediate candidate or drop the earlier delete intent.
    b.splice(0, 90, "").unwrap();
    b.splice(10, 0, &"b".repeat(90)).unwrap();
    let reset = a.forget_history().unwrap();
    let EpochRecovery::ConflictCopy { copy, notice } =
        b.recover_epoch(&reset, Some(&base), copy_id(41)).unwrap()
    else {
        panic!("resource fallback required")
    };
    assert_eq!(notice.reason, RecoveryReason::ResourceLimit);
    assert_eq!(copy.markdown(), "b".repeat(90));
    assert_eq!(notice.edits.iter().map(|e| e.delete).sum::<usize>(), 90);
    assert_eq!(b.markdown(), a.markdown());
    assert!(!contains_secret(&b.snapshot().unwrap().bytes));
    assert!(!contains_secret(&copy.snapshot().unwrap().bytes));
    // A maximum observed application clock is another successful copy fallback,
    // not an Err/discard of the old-epoch user's new insertion.
    let mut c = fork(&a, 3);
    let base = c.recovery_base();
    c.splice(100, 0, "💡").unwrap();
    let reset = a.forget_history().unwrap();
    let doc = raw(&reset);
    doc.set_peer_id(99).unwrap();
    doc.get_map("clocks")
        .insert("63636363636363636363636363636363", "ffffffffffffffff")
        .unwrap();
    doc.commit();
    let reset = Packet {
        bytes: doc
            .export(ExportMode::ShallowSnapshot(std::borrow::Cow::Borrowed(
                &doc.oplog_frontiers(),
            )))
            .unwrap(),
        ..reset
    };
    let EpochRecovery::ConflictCopy { copy, notice } =
        c.recover_epoch(&reset, Some(&base), copy_id(42)).unwrap()
    else {
        panic!("clock fallback required")
    };
    assert_eq!(notice.reason, RecoveryReason::ResourceLimit);
    assert_eq!(copy.markdown(), "💡");
    assert_eq!(c.markdown(), a.markdown());
    assert!(!contains_secret(&copy.snapshot().unwrap().bytes));
}

#[test]
fn journal_bodies_keep_the_legacy_loro_prefix() {
    let mut entry = seed();
    let version = entry.version();
    entry.splice(0, 0, "updated ").unwrap();

    let change = entry.changes_since(&version).unwrap();
    let snapshot = entry.snapshot().unwrap();
    let epoch = entry.forget_history().unwrap();
    for (kind, packet) in [("change", change), ("snapshot", snapshot), ("epoch", epoch)] {
        assert!(packet.bytes.starts_with(b"loro"), "{kind} prefix changed");
    }
}
