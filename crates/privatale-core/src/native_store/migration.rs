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
//! Paired-store snapshots taken before numbered data migrations.
use super::{
    Connection, Error, Identity, TransactionBehavior, attach, check_mailbox, check_pair,
    check_paths, check_versions, identity, keyed, known_schema, schema_version,
};
use std::{
    ffi::CStr,
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
    ptr::NonNull,
};

const RETAINED: &str = ".pre-migration";
const PENDING: &str = ".pre-migration.pending";
const DISCARDING: &str = ".pre-migration.discarding";
const DATABASES: [&str; 2] = ["state.db", "mailbox.db"];
const VERSION: &str = "version";

struct Step<'a> {
    from: u32,
    to: u32,
    apply: &'a dyn Fn(&Connection) -> Result<(), Error>,
}

// Register numbered data changes here, and keep known_schema in step with
// supported input and output layouts. Existing format changes that predate
// this registry (e.g. the mailbox waiting fence) keep their own contracts.
const STEPS: &[Step<'static>] = &[];

pub(super) struct Expiry {
    identity: Identity,
    current: u32,
    from: u32,
    file: (u64, u64),
}

pub(super) fn finish_open(db: &mut Connection, expiry: &Expiry) -> Result<(), Error> {
    let dir = store_dir(db)?.to_owned();
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Exclusive)
        .map_err(|_| Error::MigrationBackup)?;
    check_versions(&tx)?;
    let current = schema_version(&tx, "main")? as u32;
    if identity(&tx)? != expiry.identity {
        return Err(Error::RestoreRequired);
    }
    check_pair(&tx, expiry.identity.pair_id)?;
    if current == expiry.current
        && let Some(file) = metadata(&dir.join(RETAINED))?
        && (file.dev(), file.ino()) == expiry.file
        && migration_backup_version(&dir)? == Some(expiry.from)
    {
        retire_copy(&dir)?;
    }
    tx.commit().map_err(|_| Error::Database)
}

pub(super) fn on_open(
    db: &mut Connection,
    dir: &Path,
    key: &[u8; 32],
    expected: &Identity,
) -> Result<Option<Expiry>, Error> {
    open_with_steps(db, dir, key, expected, STEPS, copy_database)
}

/// Version of the last verified copy. Unpublished partial copies are invisible.
/// Layouts 1 and 2 differ only in their historical waiting-queue fence.
pub(super) fn journal_layout(
    db: &mut Connection,
    key: &[u8; 32],
    grants: bool,
    apply: impl Fn(&Connection) -> Result<(), Error>,
    dates: impl Fn(&Connection) -> Result<(), Error>,
    parents: impl Fn(&Connection) -> Result<(), Error>,
    tags: impl Fn(&Connection) -> Result<(), Error>,
) -> Result<(), Error> {
    if schema_version(db, "main")? == if grants { 8 } else { 6 } {
        return Ok(());
    }
    let dir = store_dir(db)?.to_owned();
    let expected = identity(db)?;
    let steps = [1, 2].map(|from| Step {
        from,
        to: 3,
        apply: &apply,
    });
    let [one, two] = steps;
    let mut steps = vec![
        one,
        two,
        Step {
            from: 3,
            to: 4,
            apply: &dates,
        },
        Step {
            from: 4,
            to: 5,
            apply: &parents,
        },
        Step {
            from: 5,
            to: 6,
            apply: &tags,
        },
    ];
    if grants {
        steps.push(Step {
            from: 6,
            to: 8,
            apply: &create_grant_tables,
        });
    }
    open_with_steps(db, &dir, key, &expected, &steps, copy_database)?;
    Ok(())
}

fn create_grant_tables(db: &Connection) -> Result<(), Error> {
    db.execute_batch(include_str!("grant-schema.sql"))
        .map_err(|_| Error::Database)
}

pub(super) const CONTACTS_LAYOUT: u32 = 7;

/// Contacts previously used only the base store or the waiting-queue layout.
pub(super) fn contacts_layout(
    db: &mut Connection,
    key: &[u8; 32],
    build: impl Fn(&Connection) -> Result<(), Error>,
) -> Result<(), Error> {
    match schema_version(db, "main")? {
        n if n == i64::from(CONTACTS_LAYOUT) => return Ok(()),
        1 | 2 => (),
        _ => return Err(Error::InvalidSchema),
    }
    let dir = store_dir(db)?.to_owned();
    let expected = identity(db)?;
    let steps = [1, 2].map(|from| Step {
        from,
        to: CONTACTS_LAYOUT,
        apply: &build,
    });
    open_with_steps(db, &dir, key, &expected, &steps, copy_database)?;
    Ok(())
}

/// No database key is needed to read the owner-only bounded version marker.
pub fn migration_backup_version(dir: &Path) -> Result<Option<u32>, Error> {
    let path = dir.join(RETAINED);
    let Some(uid) = copy_owner(dir, &path)? else {
        return Ok(None);
    };
    for name in DATABASES {
        private_file(&path.join(name), uid)?;
    }
    let marker = path.join(VERSION);
    private_file(&marker, uid)?;
    let mut bytes = Vec::new();
    backup(File::open(marker))?
        .take(12)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::MigrationBackup)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::MigrationBackup)?;
    let version = text
        .strip_suffix('\n')
        .and_then(|line| line.parse::<u32>().ok())
        .filter(|n| *n > 0 && text == format!("{n}\n"))
        .ok_or(Error::MigrationBackup)?;
    Ok(Some(version))
}

/// Drop copies before publishing an irreversible privacy transition.
/// The caller serializes access with the writer lease or a write transaction.
pub fn discard_migration_backup(dir: &Path) -> Result<(), Error> {
    remove_copy(dir, &dir.join(PENDING))?;
    retire_copy(dir)
}

pub(crate) fn discard_for_db(db: &Connection) -> Result<(), Error> {
    discard_migration_backup(store_dir(db)?)
}

fn store_dir(db: &Connection) -> Result<&Path, Error> {
    db.path()
        .and_then(|path| Path::new(path).parent())
        .ok_or(Error::MigrationBackup)
}

fn retire_copy(dir: &Path) -> Result<(), Error> {
    let retained = dir.join(RETAINED);
    let discarding = dir.join(DISCARDING);
    remove_copy(dir, &discarding)?;
    if let Some(uid) = copy_owner(dir, &retained)? {
        check_copy_entries(&retained, uid)?;
        // A crash during deletion leaves only an unpublished partial copy.
        backup(fs::rename(&retained, &discarding))?;
        sync_dir(dir)?;
        remove_copy(dir, &discarding)?;
    }
    Ok(())
}

fn open_with_steps(
    db: &mut Connection,
    dir: &Path,
    key: &[u8; 32],
    expected: &Identity,
    steps: &[Step<'_>],
    mut copy: impl FnMut(&Connection, &CStr, &mut File) -> Result<(), Error>,
) -> Result<Option<Expiry>, Error> {
    let current = schema_version(db, "main")? as u32;
    if !steps.iter().any(|step| step.from == current)
        && metadata(&dir.join(RETAINED))?.is_none()
        && metadata(&dir.join(PENDING))?.is_none()
        && metadata(&dir.join(DISCARDING))?.is_none()
    {
        return Ok(None);
    }

    let tx = db
        .transaction_with_behavior(TransactionBehavior::Exclusive)
        .map_err(|_| Error::MigrationBackup)?;
    check_versions(&tx)?;
    if identity(&tx)? != *expected {
        return Err(Error::RestoreRequired);
    }
    check_pair(&tx, expected.pair_id)?;
    let current = schema_version(&tx, "main")? as u32;
    let retained = migration_backup_version(dir)?;
    remove_copy(dir, &dir.join(PENDING))?;
    remove_copy(dir, &dir.join(DISCARDING))?;
    if retained.is_some_and(|version| version > current) {
        return Err(Error::MigrationBackup);
    }

    let expiry = if steps.iter().any(|step| step.from == current) {
        // A failed migration can leave a verified copy of this version.
        // Retake it under the same exclusive transaction in case the old
        // live store has accepted additional writes since that attempt.
        publish_copy(&tx, dir, key, expected, current, &mut copy)?;
        let mut version = current;
        while let Some(step) = steps.iter().find(|step| step.from == version) {
            let next = step.to;
            if next <= version || !known_schema(i64::from(next)) {
                return Err(Error::InvalidSchema);
            }
            (step.apply)(&tx)?;
            for schema in ["main", "mailbox"] {
                tx.pragma_update(Some(schema), "user_version", next)
                    .map_err(|_| Error::Database)?;
            }
            version = next;
        }
        check_versions(&tx)?;
        check_pair(&tx, expected.pair_id)?;
        if identity(&tx)? != *expected {
            return Err(Error::InvalidIdentity);
        }
        None
    } else if let Some(from) = retained.filter(|version| *version < current) {
        let file = backup(fs::symlink_metadata(dir.join(RETAINED)))?;
        Some(Expiry {
            identity: expected.clone(),
            current,
            from,
            file: (file.dev(), file.ino()),
        })
    } else {
        None
    };
    tx.commit().map_err(|_| Error::Database)?;
    Ok(expiry)
}

fn publish_copy(
    db: &Connection,
    dir: &Path,
    key: &[u8; 32],
    expected: &Identity,
    version: u32,
    copy: &mut impl FnMut(&Connection, &CStr, &mut File) -> Result<(), Error>,
) -> Result<(), Error> {
    let pending = dir.join(PENDING);
    backup(fs::DirBuilder::new().mode(0o700).create(&pending))?;
    let result = (|| {
        check_paths(dir).map_err(|_| Error::MigrationBackup)?;
        for (name, schema) in DATABASES.into_iter().zip([c"main", c"mailbox"]) {
            let mut output = create_file(&pending.join(name))?;
            copy(db, schema, &mut output)?;
            backup(output.sync_all())?;
        }

        verify_copy(&pending, key, expected, version).map_err(|_| Error::MigrationBackup)?;
        let mut marker = create_file(&pending.join(VERSION))?;
        backup(writeln!(marker, "{version}"))?;
        backup(marker.sync_all())?;
        sync_dir(&pending)?;

        retire_copy(dir)?;
        backup(fs::rename(&pending, dir.join(RETAINED)))?;
        sync_dir(dir)
    })();
    if result.is_err() {
        // If a second filesystem error prevents removal, the next locked
        // open discards the unfinished copy before retrying.
        let _ = remove_copy(dir, &pending);
    }
    result
}

fn copy_database(db: &Connection, schema: &CStr, output: &mut File) -> Result<(), Error> {
    use rusqlite::ffi;
    let mut file: *mut ffi::sqlite3_file = std::ptr::null_mut();
    // Use SQLite's own borrowed file handle. Opening and closing another
    // descriptor for this inode could release the exclusive POSIX lock. VFS
    // xRead sees on-disk ciphertext, below SQLCipher's pager codec.
    // SAFETY: the live exclusive transaction owns the connection, and this
    // non-escaping pointer is used synchronously with no other SQLite call.
    let result = unsafe {
        ffi::sqlite3_file_control(
            db.handle(),
            schema.as_ptr(),
            ffi::SQLITE_FCNTL_FILE_POINTER,
            (&raw mut file).cast(),
        )
    };
    if result != ffi::SQLITE_OK {
        return Err(Error::MigrationBackup);
    }
    let file = NonNull::new(file).ok_or(Error::MigrationBackup)?;
    // SAFETY: SQLite returned a live file for the named attached database.
    // Its VFS table survives the transaction. We never own or close the file.
    let methods = unsafe { file.as_ref().pMethods.as_ref() }.ok_or(Error::MigrationBackup)?;
    let size = methods.xFileSize.ok_or(Error::MigrationBackup)?;
    let read = methods.xRead.ok_or(Error::MigrationBackup)?;
    let mut length = 0i64;
    if unsafe { size(file.as_ptr(), &raw mut length) } != ffi::SQLITE_OK || length <= 0 {
        return Err(Error::MigrationBackup);
    }
    let mut buffer = vec![0u8; 64 * 1024];
    let mut offset = 0;
    while offset < length {
        let count = (length - offset).min(buffer.len() as i64) as usize;
        // SAFETY: the buffer covers count bytes and the offset is inside the
        // physical database file. Any incomplete read aborts this copy.
        if unsafe {
            read(
                file.as_ptr(),
                buffer.as_mut_ptr().cast(),
                count as i32,
                offset,
            )
        } != ffi::SQLITE_OK
        {
            return Err(Error::MigrationBackup);
        }
        backup(output.write_all(&buffer[..count]))?;
        offset += count as i64;
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn retain_test_copy(
    db: &mut Connection,
    key: &[u8; 32],
    dir: &Path,
) -> Result<(), Error> {
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Exclusive)
        .map_err(|_| Error::MigrationBackup)?;
    let expected = identity(&tx)?;
    let version = schema_version(&tx, "main")? as u32;
    publish_copy(&tx, dir, key, &expected, version, &mut copy_database)?;
    tx.commit().map_err(|_| Error::Database)
}

fn verify_copy(
    path: &Path,
    key: &[u8; 32],
    expected: &Identity,
    version: u32,
) -> Result<(), Error> {
    let db = keyed(path, key)?;
    attach(&db, path)?;
    check_versions(&db)?;
    check_mailbox(&db, "mailbox", expected.owner)?;
    check_pair(&db, expected.pair_id)?;
    if identity(&db)? != *expected || schema_version(&db, "main")? != i64::from(version) {
        return Err(Error::MigrationBackup);
    }
    Ok(())
}

fn backup<T>(result: io::Result<T>) -> Result<T, Error> {
    result.map_err(|_| Error::MigrationBackup)
}

fn metadata(path: &Path) -> Result<Option<Metadata>, Error> {
    match fs::symlink_metadata(path) {
        Ok(info) => Ok(Some(info)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Error::MigrationBackup),
    }
}

fn copy_owner(dir: &Path, path: &Path) -> Result<Option<u32>, Error> {
    let Some(info) = metadata(path)? else {
        return Ok(None);
    };
    let parent = backup(fs::symlink_metadata(dir))?;
    if !parent.is_dir()
        || parent.mode() & 0o077 != 0
        || !info.is_dir()
        || info.mode() & 0o777 != 0o700
        || info.uid() != parent.uid()
    {
        return Err(Error::MigrationBackup);
    }
    Ok(Some(info.uid()))
}

fn private_file(path: &Path, uid: u32) -> Result<Metadata, Error> {
    let info = backup(fs::symlink_metadata(path))?;
    if !info.is_file() || info.uid() != uid || info.mode() & 0o777 != 0o600 || info.nlink() != 1 {
        return Err(Error::MigrationBackup);
    }
    Ok(info)
}

fn create_file(path: &Path) -> Result<File, Error> {
    backup(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path),
    )
}

fn sync_dir(path: &Path) -> Result<(), Error> {
    backup(File::open(path).and_then(|file| file.sync_all()))
}

fn check_copy_entries(path: &Path, uid: u32) -> Result<(), Error> {
    for entry in backup(fs::read_dir(path))? {
        let entry = backup(entry)?;
        if !matches!(
            entry.file_name().to_str(),
            Some("state.db" | "mailbox.db" | VERSION)
        ) {
            return Err(Error::MigrationBackup);
        }
        private_file(&entry.path(), uid)?;
    }
    Ok(())
}

fn remove_copy(dir: &Path, path: &Path) -> Result<(), Error> {
    let Some(uid) = copy_owner(dir, path)? else {
        return Ok(());
    };
    check_copy_entries(path, uid)?;
    for name in DATABASES.into_iter().chain([VERSION]) {
        let file = path.join(name);
        if metadata(&file)?.is_some() {
            backup(fs::remove_file(file))?;
        }
    }
    sync_dir(path)?;
    backup(fs::remove_dir(path))?;
    sync_dir(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{documents::Budget, native_store::Store};
    use std::{path::PathBuf, process::Command, thread, time::Duration};

    const KEY: [u8; 32] = [121; 32];
    const OWNER: [u8; 16] = [7; 16];
    const DEVICE: [u8; 16] = [8; 16];
    const MARKER: [u8; 32] = [9; 32];

    const BUDGET: Budget = Budget {
        text_bytes: 4096,
        encoded_bytes: 65536,
    };

    const MIGRATION: Step<'static> = Step {
        from: 1,
        to: 2,
        apply: &change,
    };

    fn change(db: &Connection) -> Result<(), Error> {
        db.execute_batch(
            "UPDATE main.synthetic_history SET value='new';
             UPDATE mailbox.synthetic_routing SET value='new';",
        )
        .map_err(|_| Error::Database)
    }

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let mut suffix = [0; 8];
            getrandom::fill(&mut suffix).unwrap();
            let root = std::env::temp_dir().join(format!(
                "privatale-pre-migration-{:016x}",
                u64::from_be_bytes(suffix)
            ));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            let fixture = Self(root);
            let store =
                Store::create(&fixture.live(), &KEY, OWNER, DEVICE, MARKER, BUDGET).unwrap();
            store
                .db
                .execute_batch(
                    "BEGIN IMMEDIATE;
                     CREATE TABLE main.synthetic_history(value TEXT);
                     INSERT INTO main.synthetic_history VALUES('old');
                     CREATE TABLE mailbox.synthetic_routing(value TEXT);
                     INSERT INTO mailbox.synthetic_routing VALUES('old');
                     COMMIT;",
                )
                .unwrap();
            fixture
        }

        fn live(&self) -> PathBuf {
            self.0.join("store")
        }

        fn bytes(&self) -> [Vec<u8>; 2] {
            DATABASES.map(|name| fs::read(self.live().join(name)).unwrap())
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn migrate(dir: &Path) -> Result<(), Error> {
        let mut db = keyed(dir, &KEY)?;
        attach(&db, dir)?;
        let expected = identity(&db)?;
        let expiry = open_with_steps(&mut db, dir, &KEY, &expected, &[MIGRATION], copy_database)?;
        assert!(expiry.is_none());
        Ok(())
    }

    fn assert_history(dir: &Path, versions: i64, data: &str) {
        let db = keyed(dir, &KEY).unwrap();
        attach(&db, dir).unwrap();
        for (schema, table) in [
            ("main", "synthetic_history"),
            ("mailbox", "synthetic_routing"),
        ] {
            assert_eq!(schema_version(&db, schema).unwrap(), versions);
            let value: String = db
                .query_row(&format!("SELECT value FROM {schema}.{table}"), [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(value, data);
        }
    }

    #[test]
    fn backup_preserves_old_encrypted_pair_until_next_open_and_allows_manual_rollback() {
        let fixture = Fixture::new();
        let original = fixture.bytes();
        let live = fixture.live();
        migrate(&live).unwrap();

        let copy = live.join(RETAINED);
        assert_eq!(migration_backup_version(&live).unwrap(), Some(1));
        assert_history(&live, 2, "new");
        assert_history(&copy, 1, "old");
        assert!(keyed(&copy, &[123; 32]).is_err());
        assert_eq!(fs::metadata(&copy).unwrap().mode() & 0o777, 0o700);
        assert_eq!(copy.read_dir().unwrap().count(), 3);
        assert!(!original[0].starts_with(b"SQLite format 3"));
        for (name, expected) in DATABASES.into_iter().zip(original) {
            let path = copy.join(name);
            assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
            assert_eq!(fs::read(path).unwrap(), expected);
            // Preserve a separate old pair before the next successful open.
            fs::write(fixture.0.join(name), expected).unwrap();
        }

        assert!(Store::open(&live, &[123; 32], OWNER, DEVICE, MARKER, BUDGET).is_err());
        assert_eq!(migration_backup_version(&live).unwrap(), Some(1));
        // An embedding failure after the pair is validated leaves the copy.
        drop(Store::open_for_profile(&live, &KEY, OWNER, DEVICE, MARKER, BUDGET).unwrap());
        assert_eq!(migration_backup_version(&live).unwrap(), Some(1));
        let mut opened =
            Store::open_for_profile(&live, &KEY, OWNER, DEVICE, MARKER, BUDGET).unwrap();
        assert_eq!(migration_backup_version(&live).unwrap(), Some(1));
        opened.finish_profile_open().unwrap();
        drop(opened);
        assert!(!copy.exists());

        // Restore the two files together while the store is closed.
        for name in DATABASES {
            fs::write(live.join(name), fs::read(fixture.0.join(name)).unwrap()).unwrap();
        }
        assert_history(&live, 1, "old");
    }

    #[test]
    fn storage_full_keeps_live_files_and_does_not_run_migration() {
        let fixture = Fixture::new();
        let original = fixture.bytes();
        let live = fixture.live();
        let mut db = keyed(&live, &KEY).unwrap();
        attach(&db, &live).unwrap();
        let expected = identity(&db).unwrap();
        let failed = open_with_steps(
            &mut db,
            &live,
            &KEY,
            &expected,
            &[MIGRATION],
            |_, _, output| {
                backup(output.write_all(&[0; 32]))?;
                backup::<()>(Err(io::Error::from(io::ErrorKind::StorageFull)))
            },
        );
        assert!(matches!(failed, Err(Error::MigrationBackup)));
        assert_eq!(fixture.bytes(), original);
        assert_eq!(migration_backup_version(&live).unwrap(), None);
        drop(db);
        migrate(&live).unwrap();
        assert_history(&live, 2, "new");
    }

    #[test]
    fn process_death_and_exclusive_lock() {
        for phase in ["copy", "migration"] {
            let fixture = Fixture::new();
            let live = fixture.live();
            let original = fixture.bytes();
            let signal = fixture.0.join("signal");
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "native_store::migration::tests::migration_child"])
                .env("PRIVATALE_TEST_MIGRATION_STORE", &live)
                .env("PRIVATALE_TEST_MIGRATION_PHASE", phase)
                .spawn()
                .unwrap();
            for _ in 0..800 {
                if signal.exists() || child.try_wait().unwrap().is_some() {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            // A different process must stay locked out even after both raw
            // files have been read. Do not retain our handle while retrying.
            let lock = Connection::open(live.join("mailbox.db")).unwrap();
            lock.busy_timeout(Duration::ZERO).unwrap();
            let denied = lock.execute_batch("BEGIN IMMEDIATE");
            drop(lock);
            let killed = child.kill();
            let _ = child.wait().unwrap();
            assert!(signal.exists(), "child did not reach {phase}");
            killed.unwrap();
            assert_eq!(
                denied.unwrap_err().sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy),
            );
            assert_history(&live, 1, "old");
            assert_eq!(fixture.bytes(), original);
            if phase == "copy" {
                assert!(live.join(PENDING).is_dir());
                assert_eq!(migration_backup_version(&live).unwrap(), None);
            } else {
                assert_eq!(migration_backup_version(&live).unwrap(), Some(1));
            }
            migrate(&live).unwrap();
            assert!(!live.join(PENDING).exists());
            assert_history(&live, 2, "new");
        }
    }

    #[test]
    fn migration_child() {
        let Some(path) = std::env::var_os("PRIVATALE_TEST_MIGRATION_STORE") else {
            return;
        };
        let dir = PathBuf::from(path);
        fn pause() -> Result<(), Error> {
            let path = PathBuf::from(std::env::var_os("PRIVATALE_TEST_MIGRATION_STORE").unwrap());
            fs::write(path.parent().unwrap().join("signal"), []).unwrap();
            thread::sleep(Duration::from_secs(30));
            Err(Error::Database)
        }
        fn pause_migration(db: &Connection) -> Result<(), Error> {
            change(db)?;
            pause()
        }
        let during_copy = std::env::var("PRIVATALE_TEST_MIGRATION_PHASE").unwrap() == "copy";
        let step = Step {
            apply: &pause_migration,
            ..MIGRATION
        };
        let mut db = keyed(&dir, &KEY).unwrap();
        attach(&db, &dir).unwrap();
        let expected = identity(&db).unwrap();
        open_with_steps(
            &mut db,
            &dir,
            &KEY,
            &expected,
            &[step],
            |db, schema, output| {
                if during_copy {
                    backup(output.write_all(&[0; 32]))?;
                    pause()
                } else {
                    copy_database(db, schema, output)
                }
            },
        )
        .unwrap();
    }
}
