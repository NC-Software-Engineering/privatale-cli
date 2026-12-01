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
//! Publish a fully verified backup restore from private staging directories.
use super::{
    BUDGET, Config, Keys, Paths, Vault, binding, password_policy, recovery_frame, recovery_state,
    seal_state,
};
use crate::{Result, Safe, secure};
use privatale_core::{
    amk_v1::PreparedPasswordWrap,
    native_store::{Store, SyncStore},
};
use std::{
    ffi::CString,
    fs::{self, File},
    io,
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    path::Path,
};

pub(crate) struct Credentials(Option<(PreparedPasswordWrap, PreparedPasswordWrap)>);

impl Credentials {
    /// Run Argon2 before entering the archive's locked-memory processing.
    pub(crate) fn prepare(password: Option<&str>) -> Result<Self> {
        let wraps = password
            .map(|password| -> Result<_> {
                password_policy(password)?;
                Ok((
                    PreparedPasswordWrap::new(password.as_bytes()).safe("E_KEY_WRAP")?,
                    PreparedPasswordWrap::new(password.as_bytes()).safe("E_KEY_WRAP")?,
                ))
            })
            .transpose()?;
        Ok(Self(wraps))
    }
}

pub(crate) struct Stage {
    transaction: Transaction,
    config: Config,
    keys: Keys,
}

impl Stage {
    pub(crate) fn new(
        target: &Paths,
        owner: [u8; 16],
        code: &[u8; 32],
        credentials: Credentials,
    ) -> Result<Self> {
        crate::agent::allocation::install()?;
        let transaction = Transaction::begin(target)?;
        let paths = &transaction.draft;
        secure::directory(&paths.root())?;
        let mut keys = Keys::new()?;
        getrandom::fill(keys.bytes()).safe("E_ENTROPY")?;
        let mut config = Config {
            version: 1,
            owner,
            device: crate::uuid()?,
            store_id: crate::uuid()?,
            credential: crate::uuid()?,
            headless: credentials.0.is_some(),
            envelope: Vec::new(),
        };
        let mut marker_envelope = Vec::new();
        if let Some((amk_wrap, marker_wrap)) = credentials.0 {
            config.envelope = amk_wrap
                .seal(&config.context(config.store_id), keys.amk())
                .safe("E_KEY_WRAP")?;
            marker_envelope = marker_wrap
                .seal(&config.context(config.credential), keys.marker())
                .safe("E_KEY_WRAP")?;
        }
        let store = Store::create(
            &paths.store(),
            &config.dbkey(&keys),
            owner,
            config.device,
            *keys.marker(),
            BUDGET,
        )
        .safe("E_STORE")?;
        store.protect_memory().safe("E_MEMORY")?;
        drop(SyncStore::new(store).safe("E_STORE")?);

        let (frame, id) = recovery_frame(&config, &keys, code, None)?;
        let recovery = seal_state(&config, &keys, &recovery_state(code, id, true)?)?;
        let (_, dev, inode) = binding(paths)?;
        let vault = Vault {
            version: 2,
            credential: config.credential,
            // The state.db inode stays the same when the staging root is
            // renamed. Record its future canonical path before publication.
            path: transaction.target.root(),
            dev,
            inode,
            marker_envelope,
            recovery: Some(recovery),
            pending_recovery: None,
            last_backup: None,
            account_format: None,
        };
        secure::create(&paths.root().join("recovery.pte"), &frame)?;
        secure::create(
            &paths.vault_file(),
            &serde_json::to_vec(&vault).safe("E_PROFILE")?,
        )?;
        secure::create(
            &paths.config(),
            &serde_json::to_vec(&config).safe("E_PROFILE")?,
        )?;
        Ok(Self {
            transaction,
            config,
            keys,
        })
    }

    pub(crate) fn paths(&self) -> &Paths {
        &self.transaction.draft
    }

    pub(crate) fn config(&self) -> &Config {
        &self.config
    }

    pub(crate) fn keys(&self) -> &Keys {
        &self.keys
    }

    pub(crate) fn publish(mut self) -> Result<()> {
        let draft = &self.transaction.draft;
        let target = &self.transaction.target;
        // The importer has closed all databases. Sync the sealed snapshot
        // tree (including directory entries) before making it visible.
        sync_tree(&draft.root())?;
        sync_dir(&draft.data)?;
        sync_dir(&target.data)?;
        if !self.config.headless {
            secure::create(&draft.data.join(".keyring-pending"), &[])?;
            crate::secret_service::set(&self.config.credential, self.keys.bytes())?;
        }
        rename_new(&draft.vault_file(), &target.vault_file())?;
        sync_dir(&target.vault)?;
        sync_dir(&draft.vault)?;

        // This is the single publication point. A reader can see the profile
        // only once its separately stored credential and vault are complete.
        rename_new(&draft.root(), &target.root())?;
        self.transaction.published = true;
        sync_dir(&target.data).map_err(|_| "E_RESTORE_PUBLICATION")?;
        sync_dir(&draft.data).map_err(|_| "E_RESTORE_PUBLICATION")?;
        Ok(())
    }
}

struct Transaction {
    target: Paths,
    draft: Paths,
    _data_lock: File,
    _vault_lock: File,
    published: bool,
}

impl Transaction {
    fn begin(paths: &Paths) -> Result<Self> {
        use privatale_sync::secure::prospective_directory;
        paths.validate_name()?;
        let data = prospective_directory(&paths.data)?;
        let vault = prospective_directory(&paths.vault)?;
        if data.starts_with(&vault) || vault.starts_with(&data) {
            return Err("E_VAULT_LOCATION");
        }
        let mut target = paths.clone();
        target.data = secure::directory(&data)?;
        target.vault = secure::directory(&vault)?;
        let data_lock = lock_root(&target.data, libc::LOCK_EX)?;
        let vault_lock = lock_root(&target.vault, libc::LOCK_EX)?;

        let stage_name = format!(".restore-{}", target.profile);
        let mut draft = target.clone();
        draft.data = target.data.join(&stage_name);
        draft.vault = target.vault.join(&stage_name);

        check_stage_root(&draft.data, &target.vault)?;
        check_stage_root(&draft.vault, &target.data)?;
        if exists(&target.root())? {
            // A kill just after the publication rename leaves only the
            // staging scaffolding. Keep any unrelated, incomplete draft.
            if !exists(&draft.root())? && !exists(&draft.vault_file())? {
                remove_stage_roots(&target, &draft)?;
            }
            return Err("E_EXISTS");
        }
        // Reconcile an earlier interruption before creating a new draft.
        clean_pending(&target, &draft)?;
        let transaction = Self {
            target,
            draft,
            _data_lock: data_lock,
            _vault_lock: vault_lock,
            published: false,
        };
        create_stage_root(&transaction.draft.data, &transaction.target.vault)?;
        create_stage_root(&transaction.draft.vault, &transaction.target.data)?;
        Ok(transaction)
    }
}

impl Drop for Transaction {
    fn drop(&mut self) {
        if self.published {
            let _ = remove_stage_roots(&self.target, &self.draft);
        } else {
            // If cleanup itself fails, leave the durable draft for the next
            // attempt to reconcile under the same exclusive locks.
            let _ = clean_pending(&self.target, &self.draft);
        }
    }
}

pub(super) fn shared_root_lock(path: &Path) -> Result<File> {
    lock_root(path, libc::LOCK_SH)
}

fn lock_root(path: &Path, mode: i32) -> Result<File> {
    let dir = File::open(path).safe("E_PATH")?;
    // SAFETY: dir is open and remains owned by this transaction.
    if unsafe { libc::flock(dir.as_raw_fd(), mode | libc::LOCK_NB) } != 0 {
        return Err("E_BUSY");
    }
    Ok(dir)
}

fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err("E_PATH"),
    }
}

fn check_stage_root(path: &Path, partner: &Path) -> Result<()> {
    if !exists(path)? {
        return Ok(());
    }
    privatale_sync::secure::existing_directory(path)?;
    let marker = path.join(".restore-partner");
    let expected = partner.as_os_str().as_bytes();
    if exists(&marker)? {
        privatale_sync::secure::inspect_file(&marker)?;
        let data = secure::read(&marker)?;
        if data.as_slice() == expected {
            return Ok(());
        }
        if !expected.starts_with(&data) {
            return Err("E_RESTORE_STAGE");
        }
    }
    // A kill between mkdir and completing this marker can leave an empty
    // directory or a partial marker. No draft may have been created yet.
    for entry in path.read_dir().safe("E_RESTORE_STAGE")? {
        if entry.safe("E_RESTORE_STAGE")?.file_name() != ".restore-partner" {
            return Err("E_RESTORE_STAGE");
        }
    }
    Ok(())
}

fn create_stage_root(path: &Path, partner: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .safe("E_RESTORE_STAGE")?;
    secure::create(
        &path.join(".restore-partner"),
        partner.as_os_str().as_bytes(),
    )?;
    sync_dir(path.parent().ok_or("E_PATH")?)
}

fn clean_pending(target: &Paths, draft: &Paths) -> Result<()> {
    let keyring_intent = draft.data.join(".keyring-pending");
    let pending_keyring = exists(&keyring_intent)?;
    let final_vault = target.vault_file();
    let pending_vault = exists(&final_vault)?;
    if pending_keyring || pending_vault {
        // No external state is written before the draft config is synced.
        // Avoid parsing a potentially partial config on early interruptions.
        if !exists(&draft.config())? {
            return Err("E_EXISTS");
        }
        privatale_sync::secure::inspect_file(&draft.config())?;
        let config = Config::read(draft)?;
        if pending_vault {
            // Only remove a vault that can be bound to this unpublished draft.
            privatale_sync::secure::inspect_file(&final_vault).map_err(|_| "E_EXISTS")?;
            privatale_sync::secure::inspect_file(&draft.store().join("state.db"))?;
            let (_, dev, inode) = binding(draft)?;
            let vault: Vault =
                serde_json::from_slice(&secure::read(&final_vault)?).safe("E_EXISTS")?;
            if vault.credential != config.credential
                || vault.path != target.root()
                || vault.dev != dev
                || vault.inode != inode
            {
                return Err("E_EXISTS");
            }
            fs::remove_file(final_vault).safe("E_RESTORE_STAGE")?;
            sync_dir(&target.vault)?;
        }
        if pending_keyring {
            crate::secret_service::remove(&config.credential)?;
            fs::remove_file(keyring_intent).safe("E_RESTORE_STAGE")?;
            sync_dir(&draft.data)?;
        }
    }
    remove_stage_roots(target, draft)
}

fn remove_stage_roots(target: &Paths, draft: &Paths) -> Result<()> {
    for (stage, root) in [(&draft.vault, &target.vault), (&draft.data, &target.data)] {
        if exists(stage)? {
            // Keep the pairing marker until all other children are removed.
            // A crash cannot leave a populated but unrecognizable draft.
            let marker = stage.join(".restore-partner");
            for entry in stage.read_dir().safe("E_RESTORE_STAGE")? {
                let entry = entry.safe("E_RESTORE_STAGE")?;
                let path = entry.path();
                if path == marker {
                    continue;
                }
                if entry.file_type().safe("E_RESTORE_STAGE")?.is_dir() {
                    fs::remove_dir_all(path).safe("E_RESTORE_STAGE")?;
                } else {
                    fs::remove_file(path).safe("E_RESTORE_STAGE")?;
                }
            }
            sync_dir(stage)?;
            if exists(&marker)? {
                fs::remove_file(marker).safe("E_RESTORE_STAGE")?;
            }
            fs::remove_dir(stage).safe("E_RESTORE_STAGE")?;
            sync_dir(root)?;
        }
    }
    Ok(())
}

fn rename_new(from: &Path, to: &Path) -> Result<()> {
    let from = CString::new(from.as_os_str().as_bytes()).safe("E_PATH")?;
    let to = CString::new(to.as_os_str().as_bytes()).safe("E_PATH")?;
    // SAFETY: both paths are live C strings under checked private roots.
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        Ok(())
    } else if io::Error::last_os_error().kind() == io::ErrorKind::AlreadyExists {
        Err("E_EXISTS")
    } else {
        Err("E_RESTORE_STAGE")
    }
}

fn sync_dir(path: &Path) -> Result<()> {
    File::open(path).safe("E_FILE")?.sync_all().safe("E_FILE")
}

fn sync_tree(path: &Path) -> Result<()> {
    for entry in path.read_dir().safe("E_FILE")? {
        let entry = entry.safe("E_FILE")?;
        let kind = entry.file_type().safe("E_FILE")?;
        if kind.is_dir() {
            sync_tree(&entry.path())?;
        } else if kind.is_file() {
            secure::open(&entry.path())?.sync_all().safe("E_FILE")?;
        } else {
            return Err("E_PATH");
        }
    }
    sync_dir(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct TestRoot(PathBuf);

    impl TestRoot {
        fn setup() -> (Self, Paths, Paths) {
            let name = format!(
                "privatale-restore-stage-{}",
                crate::hex(&crate::uuid().unwrap())
            );
            let root = Self(std::env::temp_dir().join(name));
            let paths = Paths {
                data: secure::directory(&root.0.join("data")).unwrap(),
                vault: secure::directory(&root.0.join("keys")).unwrap(),
                runtime: root.0.join("runtime"),
                profile: "sample".into(),
            };
            let mut draft = paths.clone();
            draft.data = paths.data.join(".restore-sample");
            draft.vault = paths.vault.join(".restore-sample");
            create_stage_root(&draft.data, &paths.vault).unwrap();
            create_stage_root(&draft.vault, &paths.data).unwrap();
            (root, paths, draft)
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn retry_discards_an_incompletely_written_config() {
        let (_root, target, draft) = TestRoot::setup();
        secure::directory(&draft.root()).unwrap();
        secure::create(&draft.config(), b"{").unwrap();

        let transaction = Transaction::begin(&target).unwrap();
        assert!(!exists(&draft.root()).unwrap());
        assert!(!exists(&target.root()).unwrap());
        assert!(matches!(Transaction::begin(&target), Err("E_BUSY")));
        assert!(matches!(target.lease(), Err("E_BUSY")));
        drop(transaction);
        assert!(!exists(&draft.data).unwrap() && !exists(&draft.vault).unwrap());
    }

    #[test]
    fn retry_reconciles_its_own_orphan_vault_and_preserves_a_foreign_one() {
        let (_root, target, draft) = TestRoot::setup();
        let config = Config {
            version: 1,
            owner: [1; 16],
            device: [2; 16],
            store_id: [3; 16],
            credential: [4; 16],
            headless: true,
            envelope: vec![0; 328],
        };
        secure::directory(&draft.store()).unwrap();
        secure::create(&draft.store().join("state.db"), &[]).unwrap();
        secure::create(&draft.config(), &serde_json::to_vec(&config).unwrap()).unwrap();
        let (_, dev, inode) = binding(&draft).unwrap();
        let mut vault = Vault {
            version: 2,
            credential: [5; 16],
            path: target.root(),
            dev,
            inode,
            marker_envelope: Vec::new(),
            recovery: None,
            pending_recovery: None,
            last_backup: None,
            account_format: None,
        };
        let foreign = serde_json::to_vec(&vault).unwrap();
        secure::create(&target.vault_file(), &foreign).unwrap();
        assert!(matches!(Transaction::begin(&target), Err("E_EXISTS")));
        assert_eq!(&*secure::read(&target.vault_file()).unwrap(), &foreign);

        vault.credential = config.credential;
        secure::replace(&target.vault_file(), &serde_json::to_vec(&vault).unwrap()).unwrap();
        let transaction = Transaction::begin(&target).unwrap();
        assert!(!exists(&target.vault_file()).unwrap());
        assert!(!exists(&draft.root()).unwrap());
        drop(transaction);
        assert!(!exists(&draft.data).unwrap() && !exists(&draft.vault).unwrap());
    }
}
