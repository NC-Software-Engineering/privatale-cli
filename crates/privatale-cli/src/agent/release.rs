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
//! Receipt and physical cleanup under the unlocked profile's single-writer lease.
use super::*;
use privatale_core::native_store::{
    VerifiedRelease, discard_migration_backup, migration_backup_version,
};

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    Unmarked,
    Cancelled,
    Released,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stage {
    BeforeReceipt,
    Receipt,
    Detached,
    Media,
    State,
    Mailbox,
    Removed,
}

pub(super) struct Module<'a> {
    pub dir: &'a std::path::Path,
    pub key: &'a [u8; 32],
    pub owner: [u8; 16],
    pub device: [u8; 16],
    pub marker: [u8; 32],
    pub stream: [u8; 16],
}

fn sync_dir(dir: &std::path::Path) -> Result<()> {
    fs::File::open(dir)
        .and_then(|f| f.sync_all())
        .safe("E_RELEASE_RECOVERY")
}

impl Module<'_> {
    /// Modules open lazily after unlock. Only consider existing migration
    /// copies here, so ordinary unlock never opens a new module.
    pub fn finish_profile_open(&self) -> Result<()> {
        if !self.dir.try_exists().safe("E_PATH")? {
            return Ok(());
        }
        let dir = privatale_sync::secure::existing_directory(self.dir)?;
        if migration_backup_version(&dir)
            .safe("E_MIGRATION_BACKUP")?
            .is_none()
        {
            return Ok(());
        }
        let store =
            Store::open_for_profile(&dir, self.key, self.owner, self.device, self.marker, BUDGET)
                .map_err(|error| profile::store_error(error, "E_STORE"))?;
        store.protect_memory().safe("E_MEMORY")?;
        SyncStore::for_stream(store, self.stream)
            .safe("E_STORE")?
            .finish_profile_open()
            .map_err(|error| profile::store_error(error, "E_STORE"))
    }

    fn verify(&self) -> Result<ReleaseRecovery> {
        privatale_sync::secure::directory(self.dir)?;
        recover_module_release(
            self.dir,
            self.key,
            self.owner,
            self.device,
            self.marker,
            self.stream,
            || {
                crate::media::Media::open(self.dir)
                    .map_err(|_| privatale_core::native_store::Error::Io)?
                    .release_inventory()
            },
        )
        .safe("E_RELEASE_RECOVERY")
    }

    pub fn finish(&self, main: &mut SyncStore, stage: impl Fn(Stage)) -> Result<Outcome> {
        let receipt = main.release_receipt(self.stream).safe("E_STORE")?;
        let (proof, manifest) = match receipt {
            Some(r) if r.remaining_manifest.is_none() => return Ok(Outcome::Released),
            Some(r) => (r.proof, r.remaining_manifest.ok_or("E_RELEASE_RECOVERY")?),
            None => {
                if !self.dir.try_exists().safe("E_PATH")? {
                    return Ok(Outcome::Unmarked);
                }
                match self.verify()? {
                    ReleaseRecovery::Unmarked => return Ok(Outcome::Unmarked),
                    ReleaseRecovery::Cancelled => return Ok(Outcome::Cancelled),
                    ReleaseRecovery::Confirmed(proof) => {
                        validate_root(self.dir)?;
                        let manifest = crate::media::Media::open(self.dir)?
                            .release_manifest()?
                            .ok_or("E_RELEASE_PENDING")?;
                        stage(Stage::BeforeReceipt);
                        main.record_release(&proof, now_ms()?, &manifest)
                            .safe("E_STORE")?;
                        stage(Stage::Receipt);
                        (proof, manifest)
                    }
                }
            }
        };
        let parent = self.dir.parent().ok_or("E_PATH")?;
        let detached = parent.join(format!(".release-{}", crate::hex(proof.marker_mac())));
        if !detached.try_exists().safe("E_PATH")? && self.dir.try_exists().safe("E_PATH")? {
            // A backup restored to the live path must independently prove its fence.
            if self.verify()? != ReleaseRecovery::Confirmed(proof.clone()) {
                return Err("E_RELEASE_RECOVERY");
            }
            validate_root(self.dir)?;
            fs::rename(self.dir, &detached).safe("E_RELEASE_RECOVERY")?;
        }
        sync_dir(parent)?;
        if detached.try_exists().safe("E_PATH")? {
            stage(Stage::Detached);
            self.clean(&detached, &proof, &manifest, &stage)?;
            fs::remove_dir(&detached).safe("E_RELEASE_RECOVERY")?;
            sync_dir(parent)?;
        }
        stage(Stage::Removed);
        main.finish_release_cleanup(&proof).safe("E_STORE")?;
        Ok(Outcome::Released)
    }

    fn clean(
        &self,
        dir: &std::path::Path,
        proof: &VerifiedRelease,
        manifest: &[u8],
        stage: &impl Fn(Stage),
    ) -> Result<()> {
        privatale_sync::secure::directory(dir)?;
        validate_root(dir)?;
        proof
            .verify_cleanup_files(dir, self.key)
            .safe("E_RELEASE_RECOVERY")?;
        let media = dir.join("media");
        let media_present = media.try_exists().safe("E_PATH")?;
        if media_present {
            let present = crate::media::Media::open(dir)?
                .release_manifest()?
                .ok_or("E_RELEASE_RECOVERY")?;
            // A crash within recursive removal can leave any subset. Extra files
            // have never been confirmed and must keep this directory intact.
            let (allowed, remainder) = manifest.as_chunks::<32>();
            if !remainder.is_empty() {
                return Err("E_RELEASE_RECOVERY");
            }
            let mut allowed = allowed.iter();
            for blob in present.as_chunks::<32>().0 {
                if !allowed.any(|item| item == blob) {
                    return Err("E_RELEASE_RECOVERY");
                }
            }
        }
        discard_migration_backup(dir)
            .map_err(|error| profile::store_error(error, "E_RELEASE_RECOVERY"))?;
        if media_present {
            fs::remove_dir_all(&media).safe("E_RELEASE_RECOVERY")?;
        }
        sync_dir(dir)?;
        stage(Stage::Media);
        for (name, point) in [("state.db", Stage::State), ("mailbox.db", Stage::Mailbox)] {
            let file = dir.join(name);
            if file.try_exists().safe("E_PATH")? {
                fs::remove_file(file).safe("E_RELEASE_RECOVERY")?;
            }
            sync_dir(dir)?;
            stage(point);
        }
        Ok(())
    }
}

fn validate_root(dir: &std::path::Path) -> Result<()> {
    for child in fs::read_dir(dir).safe("E_RELEASE_RECOVERY")? {
        let child = child.safe("E_RELEASE_RECOVERY")?;
        let ty = child.file_type().safe("E_RELEASE_RECOVERY")?;
        match child.file_name().to_str() {
            Some("state.db" | "mailbox.db") if ty.is_file() => (),
            Some(
                "media" | ".pre-migration" | ".pre-migration.pending" | ".pre-migration.discarding",
            ) if ty.is_dir() => (),
            _ => return Err("E_RELEASE_RECOVERY"),
        }
    }
    Ok(())
}

/// Only installed module implementations are eligible. A directory name by
/// itself does not authorize opening or releasing it.
pub(super) fn group(
    p: &Paths,
    c: &Config,
    a: &mut Active,
    mode: &str,
    body: &str,
) -> Result<Reply> {
    use privatale_core::stream_v1::modules;
    let selected: Vec<String> = serde_json::from_str(body).safe("E_PROTOCOL")?;
    if !matches!(mode, "list" | "sizes" | "all" | "selected" | "sync-one")
        || matches!(mode, "selected" | "sync-one") == selected.is_empty()
        || (mode == "sync-one" && selected.len() != 1)
    {
        return Err("E_PROTOCOL");
    }
    if selected
        .iter()
        .any(|name| !modules().any(|label| label == name))
    {
        return Err("E_NOT_FOUND");
    }
    let mut results = serde_json::Map::new();
    for label in modules() {
        if !selected.is_empty() && !selected.iter().any(|name| name == label) {
            continue;
        }
        let listing = matches!(mode, "list" | "sizes");
        if label == privatale_core::stream_v1::TAGS && tags::required(p, c, a)? {
            if !selected.is_empty() {
                results.insert(
                    label.into(),
                    serde_json::json!({"status":"skipped","reason":"E_MODULE_REQUIRED"}),
                );
            }
            continue;
        }
        let mut result = match group_member(p, c, a, label, !listing, mode == "sync-one") {
            Ok(Some(status)) => serde_json::json!({"status":status}),
            Ok(None) if selected.is_empty() => continue,
            Ok(None) => serde_json::json!({"status":"skipped","reason":"not_disabled_here"}),
            Err(reason) if a.format_block.is_some() => return Err(reason),
            Err(reason)
                if listing
                    && !matches!(
                        reason,
                        "unsent_changes"
                            | "E_RELEASE_MEDIA_PENDING"
                            | "E_RELEASE_PENDING"
                            | "E_RELEASE_IN_PROGRESS"
                    ) =>
            {
                return Err(reason);
            }
            Err(reason) => serde_json::json!({"status":"skipped","reason":reason}),
        };
        if mode == "sizes" {
            result["localBytes"] = local_bytes(&p.root().join("modules").join(label), 0)?.into();
        }
        results.insert(label.into(), result);
    }
    Ok(Reply::success(
        serde_json::Value::Object(results).to_string(),
    ))
}

fn local_bytes(dir: &std::path::Path, depth: u8) -> Result<u64> {
    if depth > 8 {
        return Err("E_PATH");
    }
    privatale_sync::secure::existing_directory(dir)?;
    let mut total = 0u64;
    for entry in fs::read_dir(dir).safe("E_PATH")? {
        let path = entry.safe("E_PATH")?.path();
        let metadata = fs::symlink_metadata(&path).safe("E_PATH")?;
        let length = if metadata.is_dir() {
            local_bytes(&path, depth + 1)?
        } else {
            privatale_sync::secure::inspect_file(&path)?;
            metadata.len()
        };
        total = total.checked_add(length).ok_or("E_LIMIT")?;
    }
    Ok(total)
}
fn group_member(
    p: &Paths,
    c: &Config,
    a: &mut Active,
    label: &str,
    execute: bool,
    sync_pending: bool,
) -> Result<Option<&'static str>> {
    let mut store = match module_store(p, c, a, label, false) {
        Err("E_NOT_FOUND" | "E_MODULE_RELEASED") => return Ok(None),
        Err("E_RELEASE_IN_PROGRESS") if execute => {
            refresh_format(p, c, a)?;
            return match finish_module(label, p, c, &a.keys, &mut a.store)? {
                Outcome::Released => Ok(Some("released")),
                _ => Err("E_RELEASE_PENDING"),
            };
        }
        other => other?,
    };
    if store.sync_selected().safe("E_STORE")? {
        return Ok(None);
    }
    if !sync_pending && store.has_outgoing().safe("E_STORE")? {
        return Err("unsent_changes");
    }
    let dir = p.root().join("modules").join(label);
    let media = crate::media::Media::open(&dir)?;
    if !sync_pending && media.release_inventory().safe("E_STORE")?.is_none() {
        return Err("E_RELEASE_MEDIA_PENDING");
    }
    if !sync_pending
        && store
            .release_position(|| Ok(true))
            .safe("E_STORE")?
            .is_none()
    {
        return Err("E_RELEASE_PENDING");
    }
    if !execute {
        return Ok(Some("ready"));
    }
    refresh_format(p, c, a)?;
    let mut account = crate::account::load(p, c, &a.keys)?.ok_or("E_NO_ACCOUNT")?;
    if account.pending_recovery.is_some() {
        return Err("E_NOT_CONFIRMED");
    }
    let mut client = crate::account::client(
        &account.server,
        &account.ca_pem,
        &account.token,
        c.device,
        c.owner,
    )?;
    crate::account::ensure_device_key(p, c, &a.keys, &mut account, &mut client)?;
    a.ring.device_secret = account.device_secret.map(zeroize::Zeroizing::new);
    client.select_stream(Some(store.stream_id()));
    if client
        .stream_progress()
        .map_err(crate::account::sync_error)?
        .is_none()
    {
        return Err("E_MODULES_UNSUPPORTED");
    }
    let round = crate::sync_engine::Engine {
        dir: &dir,
        owner: c.owner,
        store: &mut store,
        amk: a.keys.amk(),
        ring: &mut a.ring,
        client: &mut client,
        now: now_ms()? / 1000,
        purge_trash: false,
        media: Some(&media),
    }
    .round();
    if a.ring.changed {
        account.keys = a.ring.export();
        crate::account::save(p, c, &a.keys, &account)?;
        a.ring.changed = false;
    }
    round.map_err(|e| match e {
        crate::sync_engine::Failure::Sync(e) => crate::account::sync_error(e),
        crate::sync_engine::Failure::RestoreRequired => "E_RESTORE_REQUIRED",
        crate::sync_engine::Failure::MigrationBackup => "E_MIGRATION_BACKUP",
        _ => "E_MODULE_SYNC",
    })?;
    crate::sync_engine::begin_release(
        &mut store,
        &media,
        &mut client,
        &c.module_dbkey(&a.keys, label),
    )?;
    drop(store);
    if finish_module(label, p, c, &a.keys, &mut a.store)? != Outcome::Released {
        return Err("E_RELEASE_PENDING");
    }
    Ok(Some("released"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{path::Path, process::Command};

    const OWNER: [u8; 16] = [1; 16];
    const DEVICE: [u8; 16] = [2; 16];
    const MARKER: [u8; 32] = [3; 32];
    const STREAM: [u8; 16] = [4; 16];
    const KEY: [u8; 32] = [5; 32];
    const JOURNAL_KEY: [u8; 32] = [6; 32];

    fn module(dir: &Path) -> Module<'_> {
        Module {
            dir,
            key: &KEY,
            owner: OWNER,
            device: DEVICE,
            marker: MARKER,
            stream: STREAM,
        }
    }

    fn journal(root: &Path) -> SyncStore {
        SyncStore::new(
            Store::open(
                &root.join("journal"),
                &JOURNAL_KEY,
                OWNER,
                DEVICE,
                MARKER,
                BUDGET,
            )
            .unwrap(),
        )
        .unwrap()
    }

    fn setup(root: &Path) {
        SyncStore::new(
            Store::create(
                &root.join("journal"),
                &JOURNAL_KEY,
                OWNER,
                DEVICE,
                MARKER,
                BUDGET,
            )
            .unwrap(),
        )
        .unwrap();
        let dir = root.join(TEST_RECORD);
        let mut store = SyncStore::for_stream(
            Store::create(&dir, &KEY, OWNER, DEVICE, MARKER, BUDGET).unwrap(),
            STREAM,
        )
        .unwrap();
        use privatale_core::native_store::{Delivery, LockedMailbox, MailboxTransport};
        let amk = [7; 32];
        let doc = Entry::create(
            [0xaa; 16],
            1,
            store.replica(),
            BUDGET,
            1000,
            "2026-11-24",
            "preserve this record",
        )
        .unwrap();
        let commit = store.local_commit(&doc, None, &amk, 1).unwrap();
        let item = LockedMailbox::open(&dir, OWNER)
            .unwrap()
            .outbox()
            .unwrap()
            .remove(0);
        store.acknowledge(commit.item_id, 1).unwrap();
        MailboxTransport::open(&dir, OWNER)
            .unwrap()
            .receive(&Delivery { seq: 1, item })
            .unwrap();
        store.apply_next(&amk, 1).unwrap();
        let media = crate::media::Media::open(&dir).unwrap();
        let doc =
            privatale_sync::secure::directory(&dir.join("media").join("aa".repeat(16))).unwrap();
        fs::write(doc.join("bb".repeat(16)), b"confirmed fixture bytes").unwrap();
        store.set_sync_selected(false).unwrap();
        // Keep a consistent pre-marker copy of the paired databases.
        let backup = privatale_sync::secure::directory(&root.join("backup")).unwrap();
        for name in ["state.db", "mailbox.db"] {
            fs::copy(dir.join(name), backup.join(name)).unwrap();
        }
        let retained = dir.join(".pre-migration");
        privatale_sync::secure::directory(&retained).unwrap();
        for name in ["state.db", "mailbox.db"] {
            fs::copy(backup.join(name), retained.join(name)).unwrap();
        }
        privatale_sync::secure::replace(&retained.join("version"), b"1\n").unwrap();
        let digest = media.release_inventory().unwrap().unwrap();
        assert!(
            store
                .mark_releasing(&KEY, (1, 1), digest, || Ok(true))
                .unwrap()
        );
    }

    #[test]
    fn failed_receipt_commit_keeps_every_module_file() {
        let root = privatale_sync::secure::directory(
            &std::env::temp_dir().join(crate::hex(&crate::uuid().unwrap())),
        )
        .unwrap();
        setup(&root);
        let live = root.join(TEST_RECORD);
        let mut main = journal(&root);
        // A reader on the encrypted journal permits the receipt INSERT but
        // prevents SQLite from acquiring its exclusive lock to commit.
        let reader = rusqlite::Connection::open(root.join("journal/state.db")).unwrap();
        reader
            .pragma_update(None, "key", format!("x'{}'", crate::hex(&JOURNAL_KEY)))
            .unwrap();
        reader
            .execute_batch("BEGIN; SELECT owner FROM identity")
            .unwrap();
        assert_eq!(module(&live).finish(&mut main, |_| {}), Err("E_STORE"));
        reader.execute_batch("ROLLBACK").unwrap();
        assert!(main.release_receipt(STREAM).unwrap().is_none());
        assert!(live.join(".pre-migration/state.db").is_file());
        assert!(matches!(
            module(&live).verify(),
            Ok(ReleaseRecovery::Confirmed(_))
        ));
        assert_eq!(
            fs::read(
                live.join("media")
                    .join("aa".repeat(16))
                    .join("bb".repeat(16))
            )
            .unwrap(),
            b"confirmed fixture bytes"
        );
        assert_eq!(
            module(&live).finish(&mut main, |_| {}).unwrap(),
            Outcome::Released
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn receipt_crash_child() {
        let Some(root) = std::env::var_os("PRIVATALE_RECEIPT_TEST_ROOT") else {
            return;
        };
        let root = Path::new(&root);
        let stop = std::env::var("PRIVATALE_RECEIPT_TEST_STAGE").unwrap();
        module(&root.join(TEST_RECORD))
            .finish(&mut journal(root), |step| {
                if format!("{step:?}") == stop {
                    std::process::exit(86);
                }
            })
            .unwrap();
        panic!("interruption point was not reached");
    }

    #[test]
    fn receipt_crash_boundaries_preserve_then_resume_in_order() {
        for stop in [
            Stage::BeforeReceipt,
            Stage::Receipt,
            Stage::Detached,
            Stage::Media,
            Stage::State,
            Stage::Mailbox,
            Stage::Removed,
        ] {
            let root = privatale_sync::secure::directory(
                &std::env::temp_dir().join(crate::hex(&crate::uuid().unwrap())),
            )
            .unwrap();
            setup(&root);
            let live = root.join(TEST_RECORD);
            let media = Path::new("media")
                .join("aa".repeat(16))
                .join("bb".repeat(16));
            let status = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "agent::release::tests::receipt_crash_child"])
                .env("PRIVATALE_RECEIPT_TEST_ROOT", &root)
                .env("PRIVATALE_RECEIPT_TEST_STAGE", format!("{stop:?}"))
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(86));
            let mut main = journal(&root);
            let receipt = main.release_receipt(STREAM).unwrap();
            assert_eq!(receipt.is_none(), stop == Stage::BeforeReceipt);
            let staged = receipt
                .as_ref()
                .map(|r| root.join(format!(".release-{}", crate::hex(r.proof.marker_mac()))));
            if matches!(stop, Stage::BeforeReceipt | Stage::Receipt) {
                assert!(live.join("state.db").is_file() && live.join("mailbox.db").is_file());
                assert_eq!(
                    fs::read(live.join(&media)).unwrap(),
                    b"confirmed fixture bytes"
                );
                assert!(matches!(
                    module(&live).verify(),
                    Ok(ReleaseRecovery::Confirmed(_))
                ));
            } else {
                assert!(!live.exists());
                let dir = staged.as_ref().unwrap();
                assert_eq!(dir.join(&media).is_file(), stop == Stage::Detached);
                assert_eq!(
                    dir.join("state.db").is_file(),
                    matches!(stop, Stage::Detached | Stage::Media)
                );
                assert_eq!(
                    dir.join("mailbox.db").is_file(),
                    matches!(stop, Stage::Detached | Stage::Media | Stage::State)
                );
            }
            if stop == Stage::Receipt {
                let original = root.join("original");
                fs::rename(&live, &original).unwrap();
                let restored = root.join("backup");
                fs::rename(&restored, &live).unwrap();
                assert_eq!(
                    module(&live).finish(&mut main, |_| {}),
                    Err("E_RELEASE_RECOVERY")
                );
                assert_eq!(module(&live).verify().unwrap(), ReleaseRecovery::Unmarked);
                fs::rename(&live, restored).unwrap();
                fs::rename(original, &live).unwrap();
            }
            if stop == Stage::Detached {
                let extra = staged
                    .as_ref()
                    .unwrap()
                    .join(&media)
                    .with_file_name("cc".repeat(16));
                fs::write(&extra, b"unconfirmed").unwrap();
                assert_eq!(
                    module(&live).finish(&mut main, |_| {}),
                    Err("E_RELEASE_RECOVERY")
                );
                assert_eq!(fs::read(&extra).unwrap(), b"unconfirmed");
                fs::remove_file(extra).unwrap();
            }
            let stamp = receipt.as_ref().map(|r| r.recorded_ms);
            assert_eq!(
                module(&live).finish(&mut main, |_| {}).unwrap(),
                Outcome::Released
            );
            assert_eq!(
                module(&live).finish(&mut main, |_| {}).unwrap(),
                Outcome::Released
            );
            assert!(!live.exists() && staged.is_none_or(|p| !p.exists()));
            let done = journal(&root).release_receipt(STREAM).unwrap().unwrap();
            assert_eq!(done.proof.progress(), (1, 1));
            assert!(done.remaining_manifest.is_none() && done.recorded_ms > 0);
            assert!(stamp.is_none_or(|old| old == done.recorded_ms));
            fs::remove_dir_all(root).unwrap();
        }
    }
}
