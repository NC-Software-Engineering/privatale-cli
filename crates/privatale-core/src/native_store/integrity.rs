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
//! Read-only page checks for the encrypted state and its separate ciphertext mailbox.
use super::{Connection, OpenFlags, Path, set_key};
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityStatus {
    Ok,
    Failed,
    SearchRebuild,
    Unchecked,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DatabaseIntegrity {
    pub database: &'static str,
    pub integrity_check: IntegrityStatus,
    pub cipher_integrity_check: IntegrityStatus,
}

fn check(db: &Connection, cipher: bool) -> IntegrityStatus {
    let sql = if cipher {
        "PRAGMA cipher_integrity_check"
    } else {
        "PRAGMA integrity_check"
    };
    let Ok(mut statement) = db.prepare(sql) else {
        return IntegrityStatus::Failed;
    };
    // SQLite silently accepts unknown pragmas. SQLCipher supplies a result
    // column even when a successful HMAC scan returns zero rows.
    if statement.column_count() == 0 {
        return IntegrityStatus::Unchecked;
    }
    let Ok(mut rows) = statement.query([]) else {
        return IntegrityStatus::Failed;
    };
    if cipher {
        return if matches!(rows.next(), Ok(None)) {
            IntegrityStatus::Ok
        } else {
            IntegrityStatus::Failed
        };
    }
    let mut result = IntegrityStatus::Unchecked;
    loop {
        match rows.next() {
            Ok(None) => return result,
            Ok(Some(row)) => match row.get::<_, String>(0).as_deref() {
                Ok("malformed inverted index for FTS5 table main.journal_fts") => {
                    result = IntegrityStatus::SearchRebuild
                }
                Ok("ok") if result == IntegrityStatus::Unchecked => result = IntegrityStatus::Ok,
                Ok(message)
                    if message.starts_with("fts5:")
                        && message.ends_with("for table \"journal_fts\"") =>
                {
                    result = IntegrityStatus::SearchRebuild
                }
                _ => return IntegrityStatus::Failed,
            },
            Err(_) => return IntegrityStatus::Failed,
        }
    }
}

pub fn database_integrity(dir: &Path, key: &[u8; 32]) -> [DatabaseIntegrity; 2] {
    ["state.db", "mailbox.db"].map(|database| {
        let mut result = DatabaseIntegrity {
            database,
            integrity_check: IntegrityStatus::Failed,
            cipher_integrity_check: IntegrityStatus::Unchecked,
        };
        let path = dir.join(database);
        if !path.symlink_metadata().is_ok_and(|m| m.is_file()) {
            return result;
        }
        let Ok(db) = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        ) else {
            return result;
        };
        if database == "state.db" && set_key(&db, key).is_err() {
            return result;
        }
        result.cipher_integrity_check = check(&db, true);
        result.integrity_check = check(&db, false);
        result
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, SeekFrom, Write};

    #[test]
    fn encrypted_page_corruption_is_reported_without_sqlite_messages() {
        let root =
            std::env::temp_dir().join(format!("privatale-doctor-pages-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        let key = [42; 32];
        for name in ["state.db", "mailbox.db"] {
            let db = Connection::open(root.join(name)).unwrap();
            if name == "state.db" {
                set_key(&db, &key).unwrap();
            }
            db.execute_batch(
                "CREATE TABLE canary(value); INSERT INTO canary VALUES(zeroblob(32768));",
            )
            .unwrap();
        }
        let [state, mailbox] = database_integrity(&root, &key);
        assert_eq!(state.integrity_check, IntegrityStatus::Ok);
        assert_eq!(state.cipher_integrity_check, IntegrityStatus::Ok);
        assert_eq!(mailbox.integrity_check, IntegrityStatus::Ok);
        assert_eq!(mailbox.cipher_integrity_check, IntegrityStatus::Unchecked);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(root.join("state.db"))
            .unwrap();
        file.seek(SeekFrom::End(-128)).unwrap();
        file.write_all(&[0; 64]).unwrap();
        drop(file);
        let report = database_integrity(&root, &key);
        assert_eq!(report[0].database, "state.db");
        assert_eq!(report[0].cipher_integrity_check, IntegrityStatus::Failed);
        assert_eq!(report[1].database, "mailbox.db");
        assert_eq!(report[1].integrity_check, IntegrityStatus::Ok);
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("canary") && !json.contains(root.to_str().unwrap()));
    }

    /// Damage in the clear mailbox is reported under its own name and leaves
    /// the result for the encrypted state unchanged.
    #[test]
    fn mailbox_page_corruption_names_the_mailbox_database() {
        let root = std::env::temp_dir().join(format!(
            "privatale-doctor-mailbox-pages-{}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        let key = [42; 32];
        for name in ["state.db", "mailbox.db"] {
            let db = Connection::open(root.join(name)).unwrap();
            if name == "state.db" {
                set_key(&db, &key).unwrap();
            }
            db.execute_batch(
                "CREATE TABLE canary(value); INSERT INTO canary VALUES(zeroblob(32768));",
            )
            .unwrap();
        }
        let page_size: u32 = Connection::open(root.join("mailbox.db"))
            .unwrap()
            .query_row("PRAGMA page_size", [], |r| r.get(0))
            .unwrap();
        // Overwrite the header of the table's root page; page 1 keeps the schema.
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(root.join("mailbox.db"))
            .unwrap();
        file.seek(SeekFrom::Start(page_size.into())).unwrap();
        file.write_all(&[0xff; 64]).unwrap();
        drop(file);
        let report = database_integrity(&root, &key);
        assert_eq!(
            (report[0].database, report[1].database),
            ("state.db", "mailbox.db")
        );
        assert_eq!(report[0].integrity_check, IntegrityStatus::Ok);
        assert_eq!(report[0].cipher_integrity_check, IntegrityStatus::Ok);
        assert_eq!(report[1].integrity_check, IntegrityStatus::Failed);
        assert_eq!(report[1].cipher_integrity_check, IntegrityStatus::Unchecked);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(
            json[1],
            serde_json::json!({"database":"mailbox.db","integrityCheck":"failed","cipherIntegrityCheck":"unchecked"})
        );
        let text = json.to_string();
        assert!(!text.contains("canary") && !text.contains(root.to_str().unwrap()));
        assert!(!text.contains("malformed") && !text.contains("corrupt"));
    }
}
