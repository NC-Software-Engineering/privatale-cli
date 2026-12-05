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
use loro::{Container, ExportMode, LoroDoc, ValueOrContainer};
use privatale_core::documents::{
    AttachmentSpec, Budget, CopyIdentity, Entry, Error, FileKey, Packet, PrivacyFlag,
    PurgeEligibility, PurgeIntent, PurgeRecovery, RecoveryReason, Replica, ReviewChoice,
    TRASH_RETENTION_SECONDS,
};

const ID: [u8; 16] = [1; 16];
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
fn entry() -> Entry {
    Entry::create(ID, 7, actor(1), budget(), 123, "2026-11-12", "base α🦀").unwrap()
}
fn fork(a: &Entry, n: u8) -> Entry {
    Entry::from_snapshot(&a.snapshot().unwrap(), actor(n), budget()).unwrap()
}
fn copy_id() -> CopyIdentity {
    CopyIdentity {
        id: [42; 16],
        source_revision: 7,
        created_at: 456,
    }
}
fn spec(n: u8) -> AttachmentSpec {
    AttachmentSpec {
        id: [n; 16],
        blob_id: [n; 16],
        mime: "image/png".to_owned(),
        size: 123,
        created_at: 100,
        caption: "original caption".to_owned(),
        file_key: FileKey::new([9; 32]),
    }
}
fn raw(p: &Packet) -> LoroDoc {
    let d = LoroDoc::new();
    d.import(&p.bytes).unwrap();
    d.set_peer_id(99).unwrap();
    d
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
fn node(d: &LoroDoc, id: [u8; 16]) -> loro::LoroMap {
    let Some(ValueOrContainer::Container(Container::Map(map))) =
        d.get_map("attachments").get(&hex(&id))
    else {
        panic!("map required")
    };
    map
}
fn packet(d: &LoroDoc, p: &Packet) -> Packet {
    d.commit();
    Packet {
        bytes: d.export(ExportMode::Snapshot).unwrap(),
        ..p.clone()
    }
}

#[test]
fn delete_offline_edit_review_converges_and_explicit_choices_keep_data() {
    for choice in [ReviewChoice::KeepDeleted, ReviewChoice::Restore] {
        let mut a = entry();
        let mut b = fork(&a, 2);
        a.mark_deleted(100).unwrap();
        b.splice(0, 0, "offline-B ").unwrap();
        let ap = a.snapshot().unwrap();
        let bp = b.snapshot().unwrap();
        a.apply(&bp).unwrap();
        a.apply(&bp).unwrap();
        b.apply(&ap).unwrap();
        assert!(a.is_deleted().unwrap() && b.is_deleted().unwrap());
        assert_eq!(a.markdown(), b.markdown());
        assert!(a.markdown().contains("offline-B"));
        assert_eq!(
            a.review().unwrap().unwrap().conflicts,
            b.review().unwrap().unwrap().conflicts
        );
        assert_eq!(a.restore(), Err(Error::ReviewRequired));
        let notice = a.review().unwrap().unwrap();
        a.resolve_review(&notice.token, choice).unwrap();
        assert!(a.review().unwrap().is_none());
        assert_eq!(a.is_deleted().unwrap(), choice == ReviewChoice::KeepDeleted);
        assert!(a.markdown().contains("offline-B"));
        b.apply(&a.snapshot().unwrap()).unwrap();
        assert_eq!(b.is_deleted().unwrap(), a.is_deleted().unwrap());
        assert!(b.review().unwrap().is_none());
        assert_eq!(b.markdown(), a.markdown());
    }
}

#[test]
fn delete_causal_before_after_and_redelete_do_not_false_positive() {
    let mut a = entry();
    a.splice(0, 0, "seen ").unwrap();
    a.set_tag("known", true).unwrap();
    a.mark_deleted(100).unwrap();
    assert!(a.review().unwrap().is_none());
    let mut b = fork(&a, 2);
    b.splice(0, 0, "causally after ").unwrap();
    a.apply(&b.snapshot().unwrap()).unwrap();
    assert!(a.is_deleted().unwrap());
    assert!(a.review().unwrap().is_none());
    a.restore().unwrap();
    assert!(!a.is_deleted().unwrap());
    a.mark_deleted(200).unwrap();
    assert!(a.review().unwrap().is_none());
}

#[test]
fn delete_review_token_is_stale_on_arrival_and_new_unseen_edit_reopens_review() {
    let mut a = entry();
    let mut b = fork(&a, 2);
    let mut c = fork(&a, 3);
    let mut d = fork(&a, 4);
    a.mark_deleted(100).unwrap();
    b.splice(0, 0, "B ").unwrap();
    c.splice(0, 0, "C ").unwrap();
    d.splice(0, 0, "D ").unwrap();
    a.apply(&b.snapshot().unwrap()).unwrap();
    let old = a.review().unwrap().unwrap();
    a.apply(&c.snapshot().unwrap()).unwrap();
    let before = a.snapshot().unwrap();
    assert_eq!(
        a.resolve_review(&old.token, ReviewChoice::KeepDeleted),
        Err(Error::StaleReview)
    );
    assert_eq!(a.snapshot().unwrap().bytes, before.bytes);
    let current = a.review().unwrap().unwrap();
    assert_eq!(current.conflicts.len(), 2);
    a.resolve_review(&current.token, ReviewChoice::KeepDeleted)
        .unwrap();
    assert!(a.review().unwrap().is_none());
    a.apply(&d.snapshot().unwrap()).unwrap();
    assert_eq!(a.review().unwrap().unwrap().conflicts.len(), 1);
    assert!(a.markdown().contains('D'));
    assert!(a.markdown().contains('B'));
    assert!(a.markdown().contains('C'));
}

#[test]
fn delete_metadata_and_new_attachment_edits_also_require_review() {
    let mut a = entry();
    let mut b = fork(&a, 2);
    a.mark_deleted(100).unwrap();
    b.set_tag("unsent", true).unwrap();
    b.add_attachment(&spec(11)).unwrap();
    a.apply(&b.snapshot().unwrap()).unwrap();
    assert!(a.tags().unwrap()["unsent"]);
    assert!(a.attachment([11; 16]).unwrap().is_some());
    assert_eq!(a.review().unwrap().unwrap().conflicts.len(), 2);
}

#[test]
fn purge_retention_exact_boundary_repeat_and_explicit_empty_trash() {
    let mut a = entry();
    assert!(matches!(
        a.purge_eligibility(0, true).unwrap(),
        PurgeEligibility::NotDeleted
    ));
    a.mark_deleted(100).unwrap();
    a.mark_deleted(200).unwrap();
    assert!(
        matches!(a.purge_eligibility(100 + TRASH_RETENTION_SECONDS - 1, false).unwrap(), PurgeEligibility::Waiting { eligible_at_unix_seconds } if eligible_at_unix_seconds == 100 + TRASH_RETENTION_SECONDS)
    );
    assert!(matches!(
        a.purge_eligibility(100 + TRASH_RETENTION_SECONDS, false)
            .unwrap(),
        PurgeEligibility::Ready(PurgeIntent { doc_id: ID })
    ));
    assert!(matches!(
        a.purge_eligibility(0, true).unwrap(),
        PurgeEligibility::Ready(_)
    ));
    assert_eq!(
        std::mem::size_of::<PurgeIntent>(),
        16,
        "routing-only docId intent"
    );
    assert!(a.is_deleted().unwrap());
    assert!(!a.markdown().is_empty(), "intent is not physical deletion");
}

#[test]
fn purge_concurrent_delete_dates_are_conservative_and_overflow_never_purges() {
    let mut a = entry();
    let mut b = fork(&a, 2);
    a.mark_deleted(100).unwrap();
    b.mark_deleted(200).unwrap();
    a.apply(&b.snapshot().unwrap()).unwrap();
    assert!(
        matches!(a.purge_eligibility(100 + TRASH_RETENTION_SECONDS, false).unwrap(), PurgeEligibility::Waiting { eligible_at_unix_seconds } if eligible_at_unix_seconds == 200 + TRASH_RETENTION_SECONDS)
    );
    let mut a = entry();
    a.mark_deleted(u64::MAX).unwrap();
    assert_eq!(
        a.purge_eligibility(u64::MAX, false).err(),
        Some(Error::ClockExhausted)
    );
    assert!(matches!(
        a.purge_eligibility(0, true).unwrap(),
        PurgeEligibility::Ready(_)
    ));
}

#[test]
fn purge_unresolved_review_blocks_even_explicit_intent_until_confirmation() {
    let mut a = entry();
    let mut b = fork(&a, 2);
    a.mark_deleted(100).unwrap();
    b.splice(0, 0, "pending ").unwrap();
    a.apply(&b.snapshot().unwrap()).unwrap();
    assert!(matches!(
        a.purge_eligibility(u64::MAX, true).unwrap(),
        PurgeEligibility::NeedsReview(_)
    ));
    let notice = a.review().unwrap().unwrap();
    a.resolve_review(&notice.token, ReviewChoice::KeepDeleted)
        .unwrap();
    assert!(matches!(
        a.purge_eligibility(0, true).unwrap(),
        PurgeEligibility::Ready(_)
    ));
    assert!(a.markdown().contains("pending"));
}

#[test]
fn purge_signal_preserves_only_local_changes_and_retires_old_id_idempotently() {
    let mut b = Entry::create(
        ID,
        7,
        actor(2),
        budget(),
        123,
        "2026-11-12",
        "FORGOTTEN_SECRET base",
    )
    .unwrap();
    let base = b.recovery_base();
    let old = b.snapshot().unwrap();
    let vv = b.version();
    b.splice(0, 0, "💡").unwrap();
    b.splice(b.markdown().chars().count(), 0, "++").unwrap();
    let PurgeRecovery::ConflictCopy { copy, notice } =
        b.recover_purged(ID, Some(&base), copy_id()).unwrap()
    else {
        panic!("copy required")
    };
    assert_eq!(copy.id(), [42; 16]);
    assert_eq!(copy.copy_origin().unwrap(), Some((ID, 7)));
    assert_eq!(copy.markdown(), "💡++");
    assert_eq!(
        notice
            .edits
            .iter()
            .map(|e| e.insert.as_str())
            .collect::<String>(),
        "💡++"
    );
    assert!(!format!("{notice:?}").contains("FORGOTTEN_SECRET"));
    assert!(b.is_purged());
    assert!(b.markdown().is_empty());
    assert_eq!(b.snapshot().err(), Some(Error::DocumentPurged));
    assert_eq!(b.changes_since(&vv).err(), Some(Error::DocumentPurged));
    assert_eq!(b.splice(0, 0, "resurrect"), Err(Error::DocumentPurged));
    assert_eq!(b.apply(&old), Err(Error::DocumentPurged));
    assert_eq!(b.forget_history().err(), Some(Error::DocumentPurged));
    assert_eq!(
        b.recover_epoch(&old, None, copy_id()).err(),
        Some(Error::DocumentPurged)
    );
    assert!(matches!(
        b.recover_purged(ID, None, copy_id()).unwrap(),
        PurgeRecovery::AlreadyPurged
    ));
    assert!(!copy.is_purged());
}

#[test]
fn purge_delete_only_and_no_unsent_changes_do_not_silently_disappear() {
    let mut b = entry();
    let base = b.recovery_base();
    b.splice(0, 4, "").unwrap();
    let PurgeRecovery::ConflictCopy { copy, notice } =
        b.recover_purged(ID, Some(&base), copy_id()).unwrap()
    else {
        panic!("intent copy")
    };
    assert!(copy.markdown().is_empty());
    assert_eq!(notice.edits.iter().map(|e| e.delete).sum::<usize>(), 4);
    let mut b = entry();
    let base = b.recovery_base();
    assert!(matches!(
        b.recover_purged(ID, Some(&base), copy_id()).unwrap(),
        PurgeRecovery::Retired { .. }
    ));
    assert!(b.is_purged());
}

#[test]
fn purge_missing_base_metadata_foreign_signal_and_bad_copy_are_atomic() {
    let mut b = entry();
    let base = b.recovery_base();
    b.splice(0, 0, "unsent ").unwrap();
    let before = b.snapshot().unwrap();
    let PurgeRecovery::NeedsReview(notice) = b.recover_purged(ID, None, copy_id()).unwrap() else {
        panic!("wait")
    };
    assert_eq!(notice.reason, Some(RecoveryReason::MissingBase));
    assert_eq!(b.snapshot().unwrap().bytes, before.bytes);
    assert_eq!(
        b.recover_purged([9; 16], Some(&base), copy_id()).err(),
        Some(Error::WrongDocument)
    );
    assert_eq!(b.snapshot().unwrap().bytes, before.bytes);
    assert_eq!(
        b.recover_purged(
            ID,
            Some(&base),
            CopyIdentity {
                id: ID,
                source_revision: 7,
                created_at: 456
            }
        )
        .err(),
        Some(Error::InvalidIdentity)
    );
    assert_eq!(b.snapshot().unwrap().bytes, before.bytes);
    b.set_tag("unsent metadata", true).unwrap();
    let before = b.snapshot().unwrap();
    let PurgeRecovery::NeedsReview(notice) = b.recover_purged(ID, Some(&base), copy_id()).unwrap()
    else {
        panic!("metadata wait")
    };
    assert_eq!(notice.reason, Some(RecoveryReason::MetadataNeedsReview));
    assert_eq!(b.snapshot().unwrap().bytes, before.bytes);
    assert!(!b.is_purged());
}

#[test]
fn attachment_independent_adds_merge_and_file_key_debug_is_redacted() {
    let mut a = entry();
    let mut b = fork(&a, 2);
    a.add_attachment(&spec(11)).unwrap();
    b.add_attachment(&spec(12)).unwrap();
    let ap = a.snapshot().unwrap();
    let bp = b.snapshot().unwrap();
    a.apply(&bp).unwrap();
    b.apply(&ap).unwrap();
    for d in [&a, &b] {
        assert_eq!(d.attachments().unwrap().len(), 2);
        let m = d.attachment([11; 16]).unwrap().unwrap();
        assert_eq!(m.blob_id, [11; 16]);
        assert_eq!(m.size, 123);
        assert_eq!(m.file_key.as_bytes(), &[9; 32]);
        assert!(!m.deleted);
        assert!(!format!("{m:?}").contains(&m.caption));
        assert!(!format!("{:?}", m.file_key).contains(&hex(&[9; 32])));
        assert!(!format!("{:?}", m.file_key).contains("9, 9"));
    }
}

#[test]
fn attachment_remove_caption_review_both_choices_retain_valid_reference() {
    for choice in [ReviewChoice::KeepDeleted, ReviewChoice::Restore] {
        let mut a = entry();
        a.add_attachment(&spec(11)).unwrap();
        let mut b = fork(&a, 2);
        a.remove_attachment([11; 16], 100).unwrap();
        b.set_attachment_caption([11; 16], "offline caption 🦀")
            .unwrap();
        let ap = a.snapshot().unwrap();
        let bp = b.snapshot().unwrap();
        a.apply(&bp).unwrap();
        b.apply(&ap).unwrap();
        for d in [&a, &b] {
            let m = d.attachment([11; 16]).unwrap().unwrap();
            assert!(m.deleted);
            assert_eq!(m.caption, "offline caption 🦀");
            assert_eq!(m.blob_id, [11; 16]);
            assert_eq!(m.file_key.as_bytes(), &[9; 32]);
            assert!(d.attachment_review([11; 16]).unwrap().is_some());
        }
        assert_eq!(a.restore_attachment([11; 16]), Err(Error::ReviewRequired));
        let notice = a.attachment_review([11; 16]).unwrap().unwrap();
        a.resolve_review(&notice.token, choice).unwrap();
        b.apply(&a.snapshot().unwrap()).unwrap();
        for d in [&a, &b] {
            let m = d.attachment([11; 16]).unwrap().unwrap();
            assert_eq!(m.deleted, choice == ReviewChoice::KeepDeleted);
            assert_eq!(m.caption, "offline caption 🦀");
            assert_eq!(m.file_key.as_bytes(), &[9; 32]);
            assert!(d.attachment_review([11; 16]).unwrap().is_none());
        }
        if choice == ReviewChoice::KeepDeleted {
            a.restore_attachment([11; 16]).unwrap();
            assert!(!a.attachment([11; 16]).unwrap().unwrap().deleted);
        }
    }
}

#[test]
fn attachment_caption_full_device_tiebreak_and_three_replicas_converge() {
    let mut a = entry();
    a.add_attachment(&spec(11)).unwrap();
    let p = a.snapshot().unwrap();
    let mut b = Entry::from_snapshot(
        &p,
        Replica {
            device_id: [2; 16],
            peer_id: 9000,
        },
        budget(),
    )
    .unwrap();
    let mut c = Entry::from_snapshot(
        &p,
        Replica {
            device_id: [3; 16],
            peer_id: 2,
        },
        budget(),
    )
    .unwrap();
    a.remove_attachment([11; 16], 100).unwrap();
    b.set_attachment_caption([11; 16], "low device high peer")
        .unwrap();
    c.set_attachment_caption([11; 16], "high device low peer")
        .unwrap();
    a.apply(&b.snapshot().unwrap()).unwrap();
    a.apply(&c.snapshot().unwrap()).unwrap();
    b.apply(&c.snapshot().unwrap()).unwrap();
    b.apply(&a.snapshot().unwrap()).unwrap();
    c.apply(&b.snapshot().unwrap()).unwrap();
    for d in [&a, &b, &c] {
        assert_eq!(
            d.attachment([11; 16]).unwrap().unwrap().caption,
            "high device low peer"
        );
        assert_eq!(
            d.attachment_review([11; 16])
                .unwrap()
                .unwrap()
                .conflicts
                .len(),
            2
        );
    }
}

#[test]
fn attachment_causal_caption_controls_and_plaintext_privacy_flags() {
    let mut a = entry();
    a.add_attachment(&spec(11)).unwrap();
    a.set_attachment_caption([11; 16], "seen").unwrap();
    a.remove_attachment([11; 16], 100).unwrap();
    assert!(a.attachment_review([11; 16]).unwrap().is_none());
    let mut b = fork(&a, 2);
    b.set_attachment_caption([11; 16], "causally after removal")
        .unwrap();
    a.apply(&b.snapshot().unwrap()).unwrap();
    assert!(a.attachment_review([11; 16]).unwrap().is_none());
    assert!(!a.privacy().unwrap().encrypted_only);
    assert_eq!(a.plaintext_export().unwrap(), a.markdown());
    a.set_privacy(PrivacyFlag::EncryptedOnly, true).unwrap();
    a.set_privacy(PrivacyFlag::HiddenFromAi, true).unwrap();
    assert_eq!(a.plaintext_export(), Err(Error::ExportForbidden));
    assert!(a.privacy().unwrap().hidden_from_ai);
    let mut b = fork(&a, 3);
    b.set_privacy(PrivacyFlag::EncryptedOnly, false).unwrap();
    a.apply(&b.snapshot().unwrap()).unwrap();
    assert!(!a.privacy().unwrap().encrypted_only);
    assert_eq!(a.plaintext_export().unwrap(), a.markdown());
}

#[test]
fn attachment_malformed_metadata_or_immutable_mutation_is_atomic() {
    let mut a = entry();
    a.add_attachment(&spec(11)).unwrap();
    let before = a.snapshot().unwrap();
    for (field, value) in [
        ("blobId", hex(&[12; 16])),
        ("fileKey", "bad".to_owned()),
        ("size", "000123".to_owned()),
    ] {
        let d = raw(&before);
        node(&d, [11; 16]).insert(field, value).unwrap();
        assert!(a.apply(&packet(&d, &before)).is_err());
        assert_eq!(a.snapshot().unwrap().bytes, before.bytes);
    }
    let d = raw(&before);
    d.get_map("attachments").delete(&hex(&[11; 16])).unwrap();
    assert!(a.apply(&packet(&d, &before)).is_err());
    assert_eq!(a.snapshot().unwrap().bytes, before.bytes);
    let d = raw(&before);
    d.get_map("activity")
        .insert(
            "0000000000009999/63636363636363636363636363636363",
            "e:doc|0000000000000000|0000000000000063|7fffffff|",
        )
        .unwrap();
    assert!(a.apply(&packet(&d, &before)).is_err());
    assert_eq!(a.snapshot().unwrap().bytes, before.bytes);
    assert_eq!(a.add_attachment(&spec(11)), Err(Error::InvalidAttachment));
    assert_eq!(a.snapshot().unwrap().bytes, before.bytes);
}

#[test]
fn attachment_unknown_fields_survive_edit_review_and_epoch_reset() {
    let mut a = entry();
    a.add_attachment(&spec(11)).unwrap();
    let p = a.snapshot().unwrap();
    let d = raw(&p);
    node(&d, [11; 16]).insert("futureField", "keep").unwrap();
    d.get_map("futureRoot").insert("keep", "also").unwrap();
    a = Entry::from_snapshot(&packet(&d, &p), actor(1), budget()).unwrap();
    let mut b = fork(&a, 2);
    a.remove_attachment([11; 16], 100).unwrap();
    b.set_attachment_caption([11; 16], "new").unwrap();
    a.apply(&b.snapshot().unwrap()).unwrap();
    let notice = a.attachment_review([11; 16]).unwrap().unwrap();
    a.resolve_review(&notice.token, ReviewChoice::Restore)
        .unwrap();
    let reset = a.forget_history().unwrap();
    let d = raw(&reset);
    assert_eq!(
        node(&d, [11; 16])
            .get("futureField")
            .unwrap()
            .get_deep_value(),
        "keep".into()
    );
    assert_eq!(
        d.get_map("futureRoot")
            .get("keep")
            .unwrap()
            .get_deep_value(),
        "also".into()
    );
    assert_eq!(a.attachment([11; 16]).unwrap().unwrap().caption, "new");
}

#[test]
fn delete_epoch_recovery_into_tombstone_is_copy_not_causal_rebase() {
    let mut a = entry();
    a.add_attachment(&spec(11)).unwrap();
    let mut b = fork(&a, 2);
    let base = b.recovery_base();
    b.splice(0, 0, "unsent ").unwrap();
    a.mark_deleted(100).unwrap();
    let reset = a.forget_history().unwrap();
    let privatale_core::documents::EpochRecovery::ConflictCopy { copy, notice } =
        b.recover_epoch(&reset, Some(&base), copy_id()).unwrap()
    else {
        panic!("delete conflict must not become causal-after-delete edit")
    };
    assert_eq!(notice.reason, RecoveryReason::DeletedTarget);
    assert_eq!(copy.markdown(), "unsent ");
    assert!(copy.attachments().unwrap().is_empty());
    assert!(b.is_deleted().unwrap());
    assert_eq!(b.markdown(), a.markdown());
}

#[test]
fn attachment_epoch_replacement_cannot_change_immutable_reference() {
    let mut a = entry();
    a.add_attachment(&spec(11)).unwrap();
    let mut b = fork(&a, 2);
    let base = b.recovery_base();
    let reset = a.forget_history().unwrap();
    let d = raw(&reset);
    node(&d, [11; 16]).insert("blobId", hex(&[12; 16])).unwrap();
    let forged = packet(&d, &reset);
    let before = b.snapshot().unwrap();
    assert_eq!(
        b.recover_epoch(&forged, Some(&base), copy_id()).err(),
        Some(Error::InvalidAttachment)
    );
    assert_eq!(b.snapshot().unwrap().bytes, before.bytes);
}

#[test]
fn attachment_caption_budget_and_privacy_validation_fail_atomically() {
    let original = entry().snapshot().unwrap();
    let mut a = Entry::from_snapshot(
        &original,
        actor(1),
        Budget {
            text_bytes: 32,
            ..budget()
        },
    )
    .unwrap();
    a.add_attachment(&spec(11)).unwrap();
    let before = a.snapshot().unwrap();
    assert_eq!(
        a.set_attachment_caption([11; 16], &"x".repeat(33)),
        Err(Error::TooLarge)
    );
    assert_eq!(a.snapshot().unwrap().bytes, before.bytes);
    let mut invalid = spec(12);
    invalid.mime = "bad\nheader".to_owned();
    assert_eq!(a.add_attachment(&invalid), Err(Error::InvalidAttachment));
    assert_eq!(a.snapshot().unwrap().bytes, before.bytes);
    let d = raw(&before);
    d.get_map("registers")
        .insert(
            "privacy/encryptedOnly/0000000000009999/63636363636363636363636363636363",
            "maybe",
        )
        .unwrap();
    assert!(a.apply(&packet(&d, &before)).is_err());
    assert_eq!(a.snapshot().unwrap().bytes, before.bytes);
}

#[test]
fn purge_three_replicas_only_offline_writer_gets_fresh_record() {
    let mut a = entry();
    let mut b = fork(&a, 2);
    let mut c = fork(&a, 3);
    let bb = b.recovery_base();
    let cb = c.recovery_base();
    b.splice(0, 0, "offline-B ").unwrap();
    a.mark_deleted(100).unwrap();
    let ab = a.recovery_base();
    assert!(matches!(
        a.purge_eligibility(100 + TRASH_RETENTION_SECONDS, false)
            .unwrap(),
        PurgeEligibility::Ready(_)
    ));
    assert!(matches!(
        a.recover_purged(ID, Some(&ab), copy_id()).unwrap(),
        PurgeRecovery::Retired { .. }
    ));
    assert!(matches!(
        c.recover_purged(ID, Some(&cb), copy_id()).unwrap(),
        PurgeRecovery::Retired { .. }
    ));
    let PurgeRecovery::ConflictCopy { copy, notice } =
        b.recover_purged(ID, Some(&bb), copy_id()).unwrap()
    else {
        panic!("offline copy")
    };
    assert_eq!(copy.markdown(), "offline-B ");
    assert_eq!(notice.source_id, ID);
    for old in [&a, &b, &c] {
        assert!(old.is_purged());
        assert!(old.markdown().is_empty());
    }
    let restored = Entry::from_snapshot(&copy.snapshot().unwrap(), actor(3), budget()).unwrap();
    assert_eq!(restored.id(), copy_id().id);
    assert_eq!(restored.markdown(), copy.markdown());
}

#[test]
fn delete_older_raw_text_writer_is_reviewed_but_causal_controls_are_not() {
    let mut a = entry();
    let base = a.snapshot().unwrap();
    let d = raw(&base);
    d.set_peer_id(2).unwrap();
    d.get_text("text").insert(0, "legacy ").unwrap();
    let legacy = packet(&d, &base);
    a.mark_deleted(100).unwrap();
    a.apply(&legacy).unwrap();
    a.apply(&legacy).unwrap();
    let notice = a.review().unwrap().unwrap();
    assert_eq!(notice.conflicts.len(), 1);
    assert!(notice.conflicts[0].1.starts_with("legacy/"));
    assert!(a.markdown().contains("legacy"));
    let mut before = entry();
    before.apply(&legacy).unwrap();
    before.mark_deleted(100).unwrap();
    assert!(before.review().unwrap().is_none());
    let mut after = entry();
    after.mark_deleted(100).unwrap();
    let p = after.snapshot().unwrap();
    let d = raw(&p);
    d.set_peer_id(2).unwrap();
    d.get_text("text").insert(0, "legacy after ").unwrap();
    after.apply(&packet(&d, &p)).unwrap();
    assert!(after.review().unwrap().is_none());
}

#[test]
fn delete_unwitnessed_same_peer_tail_after_acknowledged_activity_is_not_hidden() {
    let mut a = entry();
    let mut b = fork(&a, 2);
    b.splice(0, 0, "acknowledged ").unwrap();
    a.apply(&b.snapshot().unwrap()).unwrap();
    let p = b.snapshot().unwrap();
    let d = raw(&p);
    d.set_peer_id(2).unwrap();
    d.set_change_merge_interval(1_000_000);
    d.get_text("text").insert(0, "untracked tail ").unwrap();
    a.mark_deleted(100).unwrap();
    a.apply(&packet(&d, &p)).unwrap();
    let notice = a.review().unwrap().unwrap();
    assert_eq!(notice.conflicts.len(), 1);
    assert!(notice.conflicts[0].1.starts_with("legacy/"));
    assert!(a.markdown().contains("untracked tail"));
}

#[test]
fn delete_legacy_review_and_ack_survive_shallow_gc_without_old_oplog() {
    let mut a = entry();
    let p = a.snapshot().unwrap();
    let d = raw(&p);
    d.set_peer_id(2).unwrap();
    d.get_text("text").insert(0, "legacy ").unwrap();
    a.mark_deleted(100).unwrap();
    a.apply(&packet(&d, &p)).unwrap();
    let pairs = a.review().unwrap().unwrap().conflicts;
    a.forget_history().unwrap();
    assert_eq!(a.review().unwrap().unwrap().conflicts, pairs);
    let notice = a.review().unwrap().unwrap();
    a.resolve_review(&notice.token, ReviewChoice::KeepDeleted)
        .unwrap();
    a.forget_history().unwrap();
    let restored = fork(&a, 3);
    assert!(restored.review().unwrap().is_none());
    assert!(restored.is_deleted().unwrap());
    assert!(restored.markdown().contains("legacy"));
}

#[test]
fn delete_unknown_future_data_edit_is_not_silently_hidden_by_tombstone() {
    let mut a = entry();
    let p = a.snapshot().unwrap();
    let d = raw(&p);
    d.set_peer_id(2).unwrap();
    d.get_map("futureRoot")
        .insert("futureField", "preserve")
        .unwrap();
    a.mark_deleted(100).unwrap();
    a.apply(&packet(&d, &p)).unwrap();
    assert!(a.review().unwrap().is_some());
    assert_eq!(
        raw(&a.snapshot().unwrap())
            .get_map("futureRoot")
            .get("futureField")
            .unwrap()
            .get_deep_value(),
        "preserve".into()
    );
}

#[test]
fn delete_spoofed_legacy_witness_rank_is_rejected_atomically() {
    let mut a = entry();
    let p = a.snapshot().unwrap();
    let d = raw(&p);
    d.get_map("activity")
        .insert(
            "legacy/0000000000000063/00000001",
            "e:doc|0000000000000000|0000000000000063|00000000|",
        )
        .unwrap();
    assert!(a.apply(&packet(&d, &p)).is_err());
    assert_eq!(a.snapshot().unwrap().bytes, p.bytes);
}

#[test]
fn delete_three_replica_review_and_resolution_converge_in_both_directions() {
    for choice in [ReviewChoice::KeepDeleted, ReviewChoice::Restore] {
        let mut a = entry();
        let mut b = fork(&a, 2);
        let mut c = fork(&a, 3);
        a.mark_deleted(100).unwrap();
        b.splice(0, 0, "B ").unwrap();
        c.set_tag("C", true).unwrap();
        a.apply(&b.snapshot().unwrap()).unwrap();
        a.apply(&c.snapshot().unwrap()).unwrap();
        b.apply(&c.snapshot().unwrap()).unwrap();
        b.apply(&a.snapshot().unwrap()).unwrap();
        c.apply(&b.snapshot().unwrap()).unwrap();
        let expected = a.review().unwrap().unwrap().conflicts;
        for d in [&a, &b, &c] {
            assert!(d.is_deleted().unwrap());
            assert_eq!(d.review().unwrap().unwrap().conflicts, expected);
            assert_eq!(d.markdown(), a.markdown());
            assert!(d.tags().unwrap()["C"]);
        }
        let notice = a.review().unwrap().unwrap();
        a.resolve_review(&notice.token, choice).unwrap();
        b.apply(&a.snapshot().unwrap()).unwrap();
        c.apply(&b.snapshot().unwrap()).unwrap();
        for d in [&a, &b, &c] {
            assert_eq!(d.is_deleted().unwrap(), choice == ReviewChoice::KeepDeleted);
            assert!(d.review().unwrap().is_none());
            assert!(d.markdown().contains('B'));
            assert!(d.tags().unwrap()["C"]);
        }
    }
}

#[test]
fn purge_attachment_review_blocks_timer_and_force_until_explicit_resolution() {
    let mut a = entry();
    a.add_attachment(&spec(11)).unwrap();
    let mut b = fork(&a, 2);
    a.remove_attachment([11; 16], 100).unwrap();
    b.set_attachment_caption([11; 16], "pending caption")
        .unwrap();
    a.apply(&b.snapshot().unwrap()).unwrap();
    a.mark_deleted(200).unwrap();
    assert!(a.review().unwrap().is_none());
    for force in [false, true] {
        let PurgeEligibility::NeedsReview(notice) = a.purge_eligibility(u64::MAX, force).unwrap()
        else {
            panic!("attachment conflict must not be purged")
        };
        assert_eq!(
            notice.target,
            privatale_core::documents::ReviewTarget::Attachment([11; 16])
        );
    }
    let notice = a.attachment_review([11; 16]).unwrap().unwrap();
    a.resolve_review(&notice.token, ReviewChoice::KeepDeleted)
        .unwrap();
    assert!(matches!(
        a.purge_eligibility(200 + TRASH_RETENTION_SECONDS, false)
            .unwrap(),
        PurgeEligibility::Ready(_)
    ));
    assert_eq!(
        a.attachment([11; 16]).unwrap().unwrap().caption,
        "pending caption"
    );
}

#[test]
fn delete_well_formed_but_lying_witness_context_cannot_hide_concurrency() {
    let mut a = entry();
    let mut b = fork(&a, 2);
    a.mark_deleted(100).unwrap();
    b.splice(0, 0, "offline ").unwrap();
    let bp = b.snapshot().unwrap();
    let d = raw(&bp);
    d.import(&a.snapshot().unwrap().bytes).unwrap();
    let map = d.get_map("activity");
    let keys: Vec<_> = map.keys().collect();
    let mut changed = false;
    for key in keys {
        let loro::LoroValue::String(value) = map.get(key.as_str()).unwrap().get_deep_value() else {
            panic!("string")
        };
        let mut fields: Vec<String> = value.as_str().split('|').map(str::to_owned).collect();
        if fields[0] == "e:doc" && fields[2] == "0000000000000002" {
            // Every claimed counter is <= the final VV, but B's actual change
            // dependencies prove that it did NOT observe this deletion.
            fields[4] = format!(
                "0000000000000001:{:08x}",
                a.version().get(&1).copied().unwrap()
            );
            map.insert(key.as_str(), fields.join("|")).unwrap();
            changed = true;
        }
    }
    assert!(changed);
    let forged = packet(&d, &bp);
    let before = a.snapshot().unwrap();
    assert_eq!(a.apply(&forged), Err(Error::InvalidSchema));
    assert_eq!(a.snapshot().unwrap().bytes, before.bytes);
}

/// sync-v1 §5.7 (Н12): edits made after this device built its own forget epoch
/// — text, the trash, a new attachment and its caption — are carried onto the
/// epoch as local edits, with no review: the epoch was made from exactly the
/// state they follow.
#[test]
fn own_epoch_carries_later_text_metadata_and_attachment_edits() {
    let mut d = entry();
    let base = d.recovery_base();
    let mut epoch = fork(&d, 1);
    epoch.forget_history().unwrap();
    let end = d.markdown().chars().count();
    d.splice(end, 0, " later").unwrap();
    d.mark_deleted(200).unwrap();
    d.add_attachment(&spec(11)).unwrap();
    d.set_attachment_caption([11; 16], "new caption").unwrap();
    d.set_tag_id([5; 16], true).unwrap();
    d.set_tag_id([4; 16], false).unwrap();
    let mut installed = fork(&epoch, 2);
    d.carry_onto(&base, &mut epoch).unwrap();
    assert_eq!(epoch.epoch(), d.epoch() + 1);
    assert_eq!(epoch.markdown(), d.markdown());
    assert!(epoch.is_deleted().unwrap());
    let a = epoch.attachment([11; 16]).unwrap().unwrap();
    assert_eq!(
        (a.caption.as_str(), a.blob_id, a.deleted),
        ("new caption", [11; 16], false)
    );
    // A device that installed the epoch as stored takes the carried change.
    installed.apply(&epoch.snapshot().unwrap()).unwrap();
    assert_eq!(
        installed.tag_references().unwrap(),
        d.tag_references().unwrap()
    );
    assert_eq!(installed.markdown(), d.markdown());
    assert!(installed.is_deleted().unwrap());
    assert!(installed.attachment([11; 16]).unwrap().is_some());
    // Only onto this device's own later epoch of the same record.
    let mut same = fork(&d, 1);
    assert_eq!(d.carry_onto(&base, &mut same), Err(Error::WrongEpoch));
}

#[test]
fn mixed_tag_registers_respect_late_removals_and_aliases() {
    use privatale_core::documents::tags::{Catalog, Filter, Tag};
    let id = [1; 16];
    let catalog = Catalog::new(
        [
            (
                id,
                Tag {
                    name: "Trip".into(),
                    parent: None,
                    alias_of: None,
                },
            ),
            (
                [2; 16],
                Tag {
                    name: "Travel".into(),
                    parent: None,
                    alias_of: Some(id),
                },
            ),
        ]
        .into(),
    )
    .unwrap();
    let filter = Filter::new("Trip", Some(&catalog));
    let mut d = entry();
    d.set_tag_id(id, true).unwrap();
    d.set_tag(" Travel ", false).unwrap();
    assert!(!filter.matches(&d).unwrap());
    d.set_tag("Travel", true).unwrap();
    assert!(filter.matches(&d).unwrap());
    d.set_tag_id(id, false).unwrap();
    assert!(!filter.matches(&d).unwrap());
}

#[test]
fn own_epoch_replays_moves_between_parents_and_to_root() {
    for parent in [Some([6; 16]), None] {
        let mut d = entry();
        d.set_journal_parent(Some([5; 16])).unwrap();
        let base = d.recovery_base();
        let mut epoch = fork(&d, 1);
        epoch.forget_history().unwrap();
        let mut peer = fork(&epoch, 2);
        d.set_journal_parent(parent).unwrap();
        d.carry_onto(&base, &mut epoch).unwrap();
        peer.apply(&epoch.snapshot().unwrap()).unwrap();
        assert_eq!(peer.journal_parent().unwrap(), parent);
    }
}

/// Н18: carried edits near the text budget never pass it on the way: a
/// delete at the start and an insert at the end of a full record (applied
/// end-first, the insert would come first and overflow).
#[test]
fn own_epoch_carries_edits_near_the_text_budget() {
    let full = "a".repeat(budget().text_bytes - 10);
    let mut d = Entry::create(ID, 7, actor(1), budget(), 123, "2026-11-12", &full).unwrap();
    let base = d.recovery_base();
    let mut epoch = fork(&d, 1);
    epoch.forget_history().unwrap();
    d.splice(0, 2000, "").unwrap();
    let end = d.markdown().chars().count();
    d.splice(end, 0, &"b".repeat(2000)).unwrap();
    d.splice(10, 5, "REPLACED").unwrap();
    d.carry_onto(&base, &mut epoch).unwrap();
    assert_eq!(epoch.markdown(), d.markdown());
}

/// Н21: a record (or attachment) in the trash when the own epoch was built,
/// then restored and deleted again, keeps the time of the last deletion: its
/// 30 days are not cut short. A deletion restored since is no obstacle.
#[test]
fn own_epoch_carries_a_repeated_deletion_with_its_time() {
    use privatale_core::documents::PurgeEligibility;
    const DAY: u64 = 86_400;
    let mut d = entry();
    d.add_attachment(&spec(11)).unwrap();
    d.remove_attachment([11; 16], 100).unwrap();
    d.mark_deleted(100).unwrap();
    let base = d.recovery_base();
    let mut epoch = fork(&d, 1);
    epoch.forget_history().unwrap();
    d.restore().unwrap();
    d.restore_attachment([11; 16]).unwrap();
    d.remove_attachment([11; 16], 100 + 20 * DAY).unwrap();
    d.mark_deleted(100 + 20 * DAY).unwrap();
    let mut installed = fork(&epoch, 2);
    d.carry_onto(&base, &mut epoch).unwrap();
    installed.apply(&epoch.snapshot().unwrap()).unwrap();
    for e in [&d, &epoch, &installed] {
        assert!(e.is_deleted().unwrap());
        assert!(e.attachment([11; 16]).unwrap().unwrap().deleted);
        assert!(matches!(
            e.purge_eligibility(100 + 31 * DAY, false).unwrap(),
            PurgeEligibility::Waiting { eligible_at_unix_seconds } if eligible_at_unix_seconds == 100 + 50 * DAY
        ));
    }
    // Deleted and restored again since the epoch: nothing to keep.
    let mut d = entry();
    let base = d.recovery_base();
    let mut epoch = fork(&d, 1);
    epoch.forget_history().unwrap();
    d.mark_deleted(300).unwrap();
    d.restore().unwrap();
    d.carry_onto(&base, &mut epoch).unwrap();
    assert!(!epoch.is_deleted().unwrap());
}

/// Н18/Н19: a review decided after the own epoch was built is carried as the
/// decision itself, for either choice.
#[test]
fn own_epoch_carries_a_review_decision() {
    use privatale_core::documents::ReviewChoice;
    for choice in [ReviewChoice::Restore, ReviewChoice::KeepDeleted] {
        let mut a = entry();
        a.add_attachment(&spec(11)).unwrap();
        let mut b = fork(&a, 2);
        a.remove_attachment([11; 16], 200).unwrap();
        b.set_attachment_caption([11; 16], "caption from B")
            .unwrap();
        a.apply(&b.snapshot().unwrap()).unwrap();
        let review = a.attachment_review([11; 16]).unwrap().expect("a review");
        let base = a.recovery_base();
        let mut epoch = fork(&a, 1);
        epoch.forget_history().unwrap();
        assert!(epoch.attachment_review([11; 16]).unwrap().is_some());
        a.resolve_review(&review.token, choice).unwrap();
        a.carry_onto(&base, &mut epoch).unwrap();
        assert!(
            epoch.attachment_review([11; 16]).unwrap().is_none(),
            "{choice:?}"
        );
        assert_eq!(
            epoch.attachment([11; 16]).unwrap().unwrap().deleted,
            choice == ReviewChoice::KeepDeleted
        );
    }
}
