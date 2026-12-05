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
use privatale_core::documents::{Budget, CopyIdentity, Entry, EpochRecovery, Error, Replica};
fn replica(n: u8) -> Replica {
    Replica {
        device_id: [n; 16],
        peer_id: n as u64,
    }
}
fn entry() -> Entry {
    Entry::create(
        [1; 16],
        1,
        replica(1),
        Budget {
            encoded_bytes: 100000,
            text_bytes: 1000,
        },
        1,
        "2026-11-12",
        "secret-middle",
    )
    .unwrap()
}
#[test]
fn external_view_diff_does_not_reinsert_unchanged_forgotten_text() {
    let mut local = entry();
    let base = local.recovery_base();
    let mut remote = Entry::from_snapshot(
        &local.snapshot().unwrap(),
        replica(2),
        Budget {
            encoded_bytes: 100000,
            text_bytes: 1000,
        },
    )
    .unwrap();
    local.update_markdown("Asecret-middleB").unwrap();
    remote.update_markdown("redacted").unwrap();
    let epoch = remote.forget_history().unwrap();
    let result = local
        .recover_epoch(
            &epoch,
            Some(&base),
            CopyIdentity {
                id: [4; 16],
                source_revision: 7,
                created_at: 2,
            },
        )
        .unwrap();
    let EpochRecovery::ConflictCopy { copy, notice } = result else {
        panic!("not a conflict copy")
    };
    assert_eq!(copy.markdown(), "AB");
    assert_eq!(
        notice
            .edits
            .iter()
            .map(|e| e.insert.as_str())
            .collect::<String>(),
        "AB"
    );
    assert!(!copy.markdown().contains("secret"));
}
#[test]
fn editor_update_is_unicode_atomic_budgeted_and_noop_stable() {
    let mut e = entry();
    e.update_markdown("б😀🦀 end").unwrap();
    assert_eq!(e.markdown(), "б😀🦀 end");
    let version = e.version();
    e.update_markdown("б😀🦀 end").unwrap();
    assert_eq!(e.version(), version);
    assert!(matches!(
        e.update_markdown(&"x".repeat(1001)),
        Err(Error::TooLarge)
    ));
    assert_eq!(e.version(), version);
    assert_eq!(e.markdown(), "б😀🦀 end");
}
