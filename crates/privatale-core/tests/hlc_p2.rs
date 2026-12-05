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
use privatale_core::documents::*;
fn entry(peer: u8) -> Entry {
    Entry::create(
        [1; 16],
        1,
        Replica {
            device_id: [peer; 16],
            peer_id: peer as u64,
        },
        Budget {
            encoded_bytes: 1_000_000,
            text_bytes: 100_000,
        },
        123,
        "2026-11-12",
        "base🦀",
    )
    .unwrap()
}
#[test]
fn hlc_years_skew_does_not_choose_text_or_register_winners() {
    let mut a = entry(1);
    let mut b = Entry::from_snapshot(
        &a.snapshot().unwrap(),
        Replica {
            device_id: [2; 16],
            peer_id: 2,
        },
        Budget {
            encoded_bytes: 1_000_000,
            text_bytes: 100_000,
        },
    )
    .unwrap();
    a.edit_at(9_000_000_000_000, |e| {
        e.splice(0, 0, "A")?;
        e.set_tag("tag", true)
    })
    .unwrap();
    b.edit_at(1, |e| {
        e.splice(0, 0, "B")?;
        e.set_tag("tag", false)
    })
    .unwrap();
    a.apply(&b.snapshot().unwrap()).unwrap();
    b.apply(&a.snapshot().unwrap()).unwrap();
    assert_eq!(a.markdown(), b.markdown());
    assert!(a.markdown().contains('A') && a.markdown().contains('B'));
    assert!(!a.tags().unwrap()["tag"]);
    assert_eq!(a.modified_at().unwrap(), b.modified_at().unwrap());
    let old = b.modified_at().unwrap().unwrap();
    let next = b.edit_at(0, |e| e.splice(0, 0, "C")).unwrap();
    assert!(next > old);
    let p = b.snapshot().unwrap();
    let restored = Entry::from_snapshot(
        &p,
        b.replica(),
        Budget {
            encoded_bytes: 1_000_000,
            text_bytes: 100_000,
        },
    )
    .unwrap();
    assert_eq!(restored.modified_at().unwrap(), Some(next));
}
#[test]
fn hlc_overflow_and_failed_edits_are_atomic() {
    let max = HlcStamp {
        physical_ms: u64::MAX,
        logical: u64::MAX,
    };
    assert_eq!(max.tick(0), Err(Error::ClockExhausted));
    assert_eq!(
        HlcStamp {
            physical_ms: 10,
            logical: u64::MAX
        }
        .tick(0)
        .unwrap(),
        HlcStamp {
            physical_ms: 11,
            logical: 0
        }
    );
    let mut e = entry(1);
    let before = e.snapshot().unwrap();
    assert!(e.edit_at(42, |e| e.splice(9999, 1, "bad")).is_err());
    assert_eq!(e.snapshot().unwrap().bytes, before.bytes);
    let a = HlcStamp::default()
        .observe(
            HlcStamp {
                physical_ms: 999,
                logical: 3,
            },
            0,
        )
        .unwrap();
    assert_eq!(
        a,
        HlcStamp {
            physical_ms: 999,
            logical: 4
        }
    );
}
#[test]
fn hlc_does_not_create_review_or_block_strict_text_rebase() {
    let mut a = entry(1);
    let mut b = Entry::from_snapshot(
        &a.snapshot().unwrap(),
        Replica {
            device_id: [2; 16],
            peer_id: 2,
        },
        Budget {
            encoded_bytes: 1_000_000,
            text_bytes: 100_000,
        },
    )
    .unwrap();
    let base = b.recovery_base();
    a.edit_at(100, |_| Ok(())).unwrap();
    let new = a.forget_history().unwrap();
    b.edit_at(1, |e| e.splice(0, 0, "local")).unwrap();
    let result = b
        .recover_epoch(
            &new,
            Some(&base),
            CopyIdentity {
                id: [9; 16],
                source_revision: 7,
                created_at: 20,
            },
        )
        .unwrap();
    assert!(matches!(result, EpochRecovery::Rebased));
    assert!(b.markdown().contains("local"));
    assert!(b.review().unwrap().is_none());
}
#[test]
fn recovery_copies_never_downgrade_privacy_or_reintroduce_old_visible_text() {
    let mut a = entry(1);
    a.set_privacy(PrivacyFlag::EncryptedOnly, true).unwrap();
    a.set_privacy(PrivacyFlag::HiddenFromAi, true).unwrap();
    for purged in [false, true] {
        let mut b = Entry::from_snapshot(
            &a.snapshot().unwrap(),
            Replica {
                device_id: [2; 16],
                peer_id: 2,
            },
            Budget {
                encoded_bytes: 1_000_000,
                text_bytes: 100_000,
            },
        )
        .unwrap();
        let base = b.recovery_base();
        b.splice(0, 0, "local").unwrap();
        let copy = if purged {
            match b
                .recover_purged(
                    [1; 16],
                    Some(&base),
                    CopyIdentity {
                        id: [9; 16],
                        source_revision: 7,
                        created_at: 9,
                    },
                )
                .unwrap()
            {
                PurgeRecovery::ConflictCopy { copy, .. } => copy,
                _ => panic!("copy"),
            }
        } else {
            let mut remote = Entry::from_snapshot(
                &a.snapshot().unwrap(),
                Replica {
                    device_id: [3; 16],
                    peer_id: 3,
                },
                Budget {
                    encoded_bytes: 1_000_000,
                    text_bytes: 100_000,
                },
            )
            .unwrap();
            remote.splice(0, 0, "remote").unwrap();
            remote
                .set_privacy(PrivacyFlag::EncryptedOnly, false)
                .unwrap();
            let packet = remote.forget_history().unwrap();
            match b
                .recover_epoch(
                    &packet,
                    Some(&base),
                    CopyIdentity {
                        id: [9; 16],
                        source_revision: 7,
                        created_at: 9,
                    },
                )
                .unwrap()
            {
                EpochRecovery::ConflictCopy { copy, .. } => copy,
                _ => panic!("copy"),
            }
        };
        assert_eq!(copy.markdown(), "local");
        assert!(copy.privacy().unwrap().encrypted_only && copy.privacy().unwrap().hidden_from_ai);
        assert_eq!(copy.plaintext_export(), Err(Error::ExportForbidden));
    }
}
#[test]
fn malformed_hlc_import_and_terminal_clock_are_atomic_refusals() {
    let mut e = entry(1);
    let packet = e.snapshot().unwrap();
    let raw = loro::LoroDoc::new();
    raw.import(&packet.bytes).unwrap();
    raw.set_peer_id(99).unwrap();
    let key = "01".repeat(16);
    raw.get_map("modifiedHlc")
        .insert(&key, "z".repeat(32))
        .unwrap();
    let mut bad = packet.clone();
    bad.bytes = raw.export(loro::ExportMode::Snapshot).unwrap();
    assert_eq!(e.apply(&bad), Err(Error::InvalidSchema));
    assert_eq!(e.snapshot().unwrap().bytes, packet.bytes);
    raw.get_map("modifiedHlc")
        .insert(&key, "f".repeat(32))
        .unwrap();
    bad.bytes = raw.export(loro::ExportMode::Snapshot).unwrap();
    let mut e = Entry::from_snapshot(
        &bad,
        e.replica(),
        Budget {
            encoded_bytes: 1_000_000,
            text_bytes: 100_000,
        },
    )
    .unwrap();
    let before = e.snapshot().unwrap();
    assert_eq!(
        e.edit_at(0, |e| e.splice(0, 0, "unpublished")),
        Err(Error::ClockExhausted)
    );
    assert_eq!(e.snapshot().unwrap().bytes, before.bytes);
}
