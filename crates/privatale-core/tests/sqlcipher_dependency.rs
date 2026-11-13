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
#![cfg(all(feature = "native-store", target_os = "linux"))]

use rusqlite::Connection;
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

struct SyntheticProfile(PathBuf);
impl SyntheticProfile {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "privatale-sqlcipher-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("synthetic profile creation failed: {e}"),
            }
        }
    }
}
impl Drop for SyntheticProfile {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
fn keyed(profile: &SyntheticProfile, key: &str) -> Connection {
    let db = Connection::open(profile.0.join("journal.db")).unwrap();
    if !key.is_empty() {
        db.pragma_update(None, "key", key).unwrap();
    }
    db
}

#[test]
fn cipher_required_and_transaction_is_atomic_across_reopen() {
    let profile = SyntheticProfile::new();
    let mut db = keyed(&profile, "synthetic-only-not-a-product-key");
    let version: String = db
        .query_row("PRAGMA cipher_version", [], |r| r.get(0))
        .unwrap();
    // Bind the linked bundle, not just Cargo.lock, to the RUSTSEC-2026-0502 fix.
    assert_eq!(version.split_whitespace().next(), Some("4.20.0"));
    let sqlite_version: String = db
        .query_row("SELECT sqlite_version()", [], |r| r.get(0))
        .unwrap();
    assert_eq!(sqlite_version, "3.54.1");
    db.execute_batch("CREATE TABLE state (id INTEGER PRIMARY KEY, body TEXT NOT NULL, cursor INTEGER NOT NULL); INSERT INTO state VALUES (1, 'before', 0);").unwrap();
    {
        let tx = db.transaction().unwrap();
        tx.execute("UPDATE state SET body = 'uncommitted', cursor = 9", [])
            .unwrap();
        // Drop before commit is a rollback, not a claim of real process-crash coverage.
    }
    let state: (String, i64) = db
        .query_row("SELECT body,cursor FROM state", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(state, ("before".to_owned(), 0));
    {
        let tx = db.transaction().unwrap();
        tx.execute(
            "UPDATE state SET body = 'synthetic secret body', cursor = 10",
            [],
        )
        .unwrap();
        tx.commit().unwrap();
    }
    drop(db);
    let bytes = std::fs::read(profile.0.join("journal.db")).unwrap();
    assert!(!bytes.starts_with(b"SQLite format 3"));
    assert!(
        !bytes
            .windows(b"synthetic secret body".len())
            .any(|w| w == b"synthetic secret body")
    );
    for key in ["", "wrong-synthetic-key"] {
        let db = keyed(&profile, key);
        assert!(
            db.query_row("SELECT count(*) FROM state", [], |r| r.get::<_, i64>(0))
                .is_err()
        );
    }
    let db = keyed(&profile, "synthetic-only-not-a-product-key");
    let state: (String, i64) = db
        .query_row("SELECT body,cursor FROM state", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(state, ("synthetic secret body".to_owned(), 10));
}
