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
//! Local-only, experimental profile format. OS vault is outside clonable data.
use crate::{
    Result, Safe,
    secure::{self, Keys, Lease},
};
use privatale_core::{
    amk_v1,
    native_store::{Store, SyncStore},
    ports::{KeyStoreError, SecureKeyStore},
};
pub use privatale_sync::profile::BUDGET;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(crate) mod backup_restore;
// A document of the full text budget fits one IPC frame in the worst case.
const _: () = assert!(crate::secure::MAX_FRAME >= 6 * BUDGET.text_bytes + (1 << 20));
#[derive(Clone)]
pub struct Paths {
    pub data: PathBuf,
    pub vault: PathBuf,
    pub runtime: PathBuf,
    pub profile: String,
}
impl Paths {
    pub fn validate_name(&self) -> Result<()> {
        if self.profile.is_empty()
            || self.profile.len() > 64
            || !self
                .profile
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("E_PROFILE");
        }
        Ok(())
    }
    pub fn prepare(&mut self) -> Result<()> {
        self.validate_name()?;
        self.data = secure::directory(&self.data)?;
        self.vault = secure::directory(&self.vault)?;
        self.runtime = secure::directory(&self.runtime)?;
        if self.vault.starts_with(&self.data) || self.data.starts_with(&self.vault) {
            return Err("E_VAULT_LOCATION");
        }
        secure::tmpfs(&self.runtime)?;
        Ok(())
    }
    pub fn root(&self) -> PathBuf {
        self.data.join(&self.profile)
    }
    pub fn store(&self) -> PathBuf {
        self.root().join("store")
    }
    pub fn config(&self) -> PathBuf {
        self.root().join("profile.json")
    }
    pub fn sync_lock(&self) -> PathBuf {
        self.runtime.join(format!("{}.sync.lock", self.profile))
    }
    pub fn socket(&self) -> PathBuf {
        self.runtime.join(format!("{}.sock", self.profile))
    }
    pub fn vault_file(&self) -> PathBuf {
        self.vault.join(format!("{}.json", self.profile))
    }
    pub fn lease(&self) -> Result<Lease> {
        // A regular agent also claims the profile name when its root is
        // absent. Serialize that mkdir with backup restore publication.
        let _name = match fs::symlink_metadata(self.root()) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let guard = backup_restore::shared_root_lock(&self.data)?;
                if self
                    .data
                    .join(format!(".restore-{}", self.profile))
                    .try_exists()
                    .safe("E_PATH")?
                {
                    return Err("E_RESTORE_PENDING");
                }
                Some(guard)
            }
            _ => None,
        };
        secure::directory(&self.root())?;
        Lease::take(&self.root().join("writer.lock"))
    }
}

/// Read only the published copy's maintenance metadata. This never opens
/// SQLite, unlocks a vault or follows an unvalidated directory.
pub(crate) fn migration_backup_status(p: Option<&Paths>) -> serde_json::Value {
    fn add_version(dir: &Path, versions: &mut BTreeSet<u32>) -> Result<()> {
        match fs::symlink_metadata(dir) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err("E_MIGRATION_BACKUP"),
            Ok(_) => {}
        }
        let dir = privatale_sync::secure::existing_directory(dir).safe("E_MIGRATION_BACKUP")?;
        if let Some(version) = privatale_core::native_store::migration_backup_version(&dir)
            .safe("E_MIGRATION_BACKUP")?
        {
            versions.insert(version);
        }
        Ok(())
    }

    let versions = (|| {
        let mut versions = BTreeSet::new();
        if let Some(p) = p {
            add_version(&p.store(), &mut versions)?;
            let modules = p.root().join("modules");
            match fs::symlink_metadata(&modules) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err("E_MIGRATION_BACKUP"),
                Ok(_) => {
                    privatale_sync::secure::existing_directory(&modules)
                        .safe("E_MIGRATION_BACKUP")?;
                    for label in privatale_core::stream_v1::modules() {
                        add_version(&modules.join(label), &mut versions)?;
                    }
                }
            }
        }
        Ok(versions)
    })();

    match versions {
        Ok(versions) => serde_json::json!({"present": !versions.is_empty(), "versions": versions}),
        Err(code) => serde_json::json!({"status": code}),
    }
}

pub(crate) fn store_error(
    error: privatale_core::native_store::Error,
    fallback: &'static str,
) -> &'static str {
    match error {
        privatale_core::native_store::Error::MigrationBackup => "E_MIGRATION_BACKUP",
        _ => fallback,
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    pub owner: [u8; 16],
    pub device: [u8; 16],
    pub store_id: [u8; 16],
    pub credential: [u8; 16],
    pub headless: bool,
    pub envelope: Vec<u8>,
}
impl Config {
    pub fn read(p: &Paths) -> Result<Self> {
        let c: Self = serde_json::from_slice(&secure::read(&p.config())?).safe("E_PROFILE")?;
        if c.version != 1
            || [c.owner, c.device, c.store_id, c.credential].contains(&[0; 16])
            || (c.headless && c.envelope.len() != 328)
            || (!c.headless && !c.envelope.is_empty())
        {
            return Err("E_PROFILE");
        }
        Ok(c)
    }
    fn context(&self, id: [u8; 16]) -> amk_v1::Context {
        amk_v1::Context {
            owner_id: self.owner,
            envelope_id: id,
            format_version: 1,
            amk_version: 1,
        }
    }
    /// Only built-in module labels are passed here, never server strings or paths.
    pub fn module_dbkey(&self, k: &Keys, label: &str) -> Zeroizing<[u8; 32]> {
        self.module_dbkey_for_amk(k.amk(), label)
    }
    pub fn module_dbkey_for_amk(&self, amk: &[u8; 32], label: &str) -> Zeroizing<[u8; 32]> {
        let mut info = b"privatale/linux/sqlcipher/module/v1\0".to_vec();
        info.extend(self.owner);
        info.extend(self.store_id);
        info.extend(label.as_bytes());
        amk_v1::hkdf_key(amk, None, &info)
    }
    pub fn dbkey(&self, k: &Keys) -> Zeroizing<[u8; 32]> {
        privatale_core::native_store::local_profile::journal_db_key(
            k.amk(),
            &self.owner,
            &self.store_id,
        )
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Vault {
    version: u32,
    credential: [u8; 16],
    path: PathBuf,
    dev: u64,
    inode: u64,
    marker_envelope: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_recovery: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_backup: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_format: Option<Vec<u8>>,
}
fn binding(p: &Paths) -> Result<(PathBuf, u64, u64)> {
    secure::directory(&p.root())?;
    secure::directory(&p.store())?;
    let f = secure::open(&p.store().join("state.db"))?;
    let m = f.metadata().safe("E_BINDING")?;
    Ok((
        fs::canonicalize(p.root()).safe("E_BINDING")?,
        m.dev(),
        m.ino(),
    ))
}
pub use privatale_core::operations::account::password_policy;

struct ProfileKeys<'a> {
    config: &'a Config,
    password: &'a str,
}
fn key_error(error: KeyStoreError) -> &'static str {
    match error {
        KeyStoreError::Unlock => "E_UNLOCK",
        KeyStoreError::Wrap => "E_KEY_WRAP",
        KeyStoreError::Backend => "E_BACKEND",
        KeyStoreError::Service(code) => code,
    }
}
impl SecureKeyStore for ProfileKeys<'_> {
    type Keys = Keys;
    fn protect_marker(&self, k: &mut Keys) -> std::result::Result<Vec<u8>, KeyStoreError> {
        let (c, password) = (self.config, self.password);
        if c.headless {
            amk_v1::password_seal(
                &c.context(c.credential),
                password.as_bytes(),
                k.marker(),
                false,
            )
            .map_err(|_| KeyStoreError::Wrap)
        } else {
            crate::secret_service::set(&c.credential, k.bytes()).map_err(KeyStoreError::Service)?;
            Ok(Vec::new())
        }
    }
    fn unlock_into(
        &self,
        marker_envelope: &[u8],
        k: &mut Keys,
    ) -> std::result::Result<(), KeyStoreError> {
        let (c, password) = (self.config, self.password);
        if c.headless {
            let amk =
                amk_v1::password_open(&c.context(c.store_id), password.as_bytes(), &c.envelope)
                    .map_err(|_| KeyStoreError::Unlock)?;
            let marker = amk_v1::password_open(
                &c.context(c.credential),
                password.as_bytes(),
                marker_envelope,
            )
            .map_err(|_| KeyStoreError::Unlock)?;
            k.bytes()[..32].copy_from_slice(&*amk);
            k.bytes()[32..].copy_from_slice(&*marker);
        } else {
            if !password.is_empty() {
                return Err(KeyStoreError::Backend);
            }
            let b = crate::secret_service::get(&c.credential).map_err(KeyStoreError::Service)?;
            if b.as_bytes().len() != 64 {
                return Err(KeyStoreError::Unlock);
            }
            k.bytes().copy_from_slice(b.as_bytes());
        }
        Ok(())
    }
}
fn marker_envelope(c: &Config, k: &mut Keys, password: &str) -> Result<Vec<u8>> {
    ProfileKeys {
        config: c,
        password,
    }
    .protect_marker(k)
    .map_err(key_error)
}
fn persist_vault(
    p: &Paths,
    c: &Config,
    marker_envelope: Vec<u8>,
    recovery: Option<Vec<u8>>,
    last_backup: Option<Vec<u8>>,
    account_format: Option<Vec<u8>>,
) -> Result<()> {
    let _vault = backup_restore::shared_root_lock(&p.vault)?;
    let (path, dev, inode) = binding(p)?;
    let v = Vault {
        version: if recovery.is_some() { 2 } else { 1 },
        recovery,
        pending_recovery: None,
        last_backup,
        account_format,
        credential: c.credential,
        path,
        dev,
        inode,
        marker_envelope,
    };
    secure::replace(&p.vault_file(), &serde_json::to_vec(&v).safe("E_PROFILE")?)
}

pub fn unlock(p: &Paths, c: &Config, password: &str) -> Result<Keys> {
    let mut k = Keys::new()?;
    unlock_into(p, c, password, &mut k)?;
    Ok(k)
}
pub(crate) fn unlock_into(p: &Paths, c: &Config, password: &str, k: &mut Keys) -> Result<()> {
    let v: Vault =
        serde_json::from_slice(&secure::read(&p.vault_file()).map_err(|_| "E_RESTORE_REQUIRED")?)
            .safe("E_RESTORE_REQUIRED")?;
    let (path, dev, inode) = binding(p)?;
    if !matches!((v.version, v.recovery.is_some()), (1, false) | (2, true))
        || v.credential != c.credential
        || v.path != path
        || v.dev != dev
        || v.inode != inode
    {
        return Err("E_RESTORE_REQUIRED");
    }

    ProfileKeys {
        config: c,
        password,
    }
    .unlock_into(&v.marker_envelope, k)
    .map_err(key_error)
}
pub(crate) fn init(p: &Paths, headless: bool, password: &str) -> Result<Zeroizing<String>> {
    let code = Zeroizing::new(crate::random()?);
    drop(create(
        p,
        headless,
        password,
        crate::uuid()?,
        crate::uuid()?,
        Origin::Offline(&code),
    )?);
    Ok(crate::account::format_code(&code))
}
pub(crate) enum Origin<'a> {
    Offline(&'a [u8; 32]),
    NewAccount {
        code: &'a [u8; 32],
        id: [u8; 16],
    },
    Joined {
        amk: &'a [u8; 32],
        code: &'a [u8; 32],
        id: [u8; 16],
    },
}
/// Create the local profile. `owner` is a random local id for an offline
/// profile, or the account owner for a synced one; `amk` is supplied only when
/// joining an existing account. Returns the still-pinned keys for the caller.
pub(crate) fn create(
    p: &Paths,
    headless: bool,
    password: &str,
    owner: [u8; 16],
    device: [u8; 16],
    origin: Origin<'_>,
) -> Result<secure::PinnedKeys> {
    if p.config().exists() {
        return Err("E_EXISTS");
    }
    if headless {
        password_policy(password)?;
    } else if !password.is_empty() {
        return Err("E_BACKEND");
    }
    if owner == [0; 16] || device == [0; 16] {
        return Err("E_PROFILE");
    }
    let mut k = Keys::new()?;
    getrandom::fill(k.bytes()).safe("E_ENTROPY")?;
    if let Origin::Joined { amk, .. } = origin {
        k.bytes()[..32].copy_from_slice(amk);
    }
    let mut c = Config {
        version: 1,
        owner,
        device,
        store_id: crate::uuid()?,
        credential: crate::uuid()?,
        headless,
        envelope: Vec::new(),
    };
    if headless {
        c.envelope =
            amk_v1::password_seal(&c.context(c.store_id), password.as_bytes(), k.amk(), false)
                .safe("E_KEY_WRAP")?;
    }
    let wrapped_marker = marker_envelope(&c, &mut k, password)?;
    let k = secure::PinnedKeys::new(k)?;
    let store = Store::create(
        &p.store(),
        &c.dbkey(&k),
        c.owner,
        c.device,
        *k.marker(),
        BUDGET,
    )
    .safe("E_STORE")?;
    store.protect_memory().safe("E_MEMORY")?;
    let mut store = SyncStore::new(store).safe("E_STORE")?;
    if !matches!(origin, Origin::Offline(_)) {
        store.mark_account().safe("E_STORE")?;
    }
    store
        .migrate_journal(&c.dbkey(&k), k.amk())
        .map_err(|e| store_error(e, "E_STORE"))?;
    privatale_core::native_store::discard_migration_backup(&p.store())
        .map_err(|e| store_error(e, "E_STORE"))?;
    drop(store);
    let (code, account_id) = match origin {
        Origin::Offline(code) => (code, None),
        Origin::NewAccount { code, id } | Origin::Joined { code, id, .. } => (code, Some(id)),
    };
    let (frame, id) = recovery_frame(&c, &k, code, account_id)?;
    let recovery = seal_state(&c, &k, &recovery_state(code, id, account_id.is_some())?)?;
    secure::create(&p.root().join("recovery.pte"), &frame)?;
    persist_vault(p, &c, wrapped_marker, Some(recovery), None, None)?;
    secure::create(&p.config(), &serde_json::to_vec(&c).safe("E_PROFILE")?)?;
    Ok(k)
}
/// The candidate has the draft's owner, store identity and wrapped keys, and
/// its own SQLite inode. The canonical vault binding is written after creation.
pub(crate) fn bind_candidate(draft: &Paths, target: &Paths, c: &Config, k: &Keys) -> Result<()> {
    let vault: Vault =
        serde_json::from_slice(&secure::read(&draft.vault_file())?).safe("E_PROFILE")?;
    if vault.credential != c.credential {
        return Err("E_RESTORE_REQUIRED");
    }
    let source = draft.root().join("recovery.pte");
    let recovery = read_recovery(draft, c, k)?.ok_or("E_RECOVERY_MISSING")?;
    secure::create(&target.root().join("recovery.pte"), &secure::read(&source)?)?;
    persist_vault(
        target,
        c,
        vault.marker_envelope,
        Some(recovery),
        None,
        vault.account_format,
    )?;
    secure::create(&target.config(), &serde_json::to_vec(c).safe("E_PROFILE")?)
}

pub(crate) fn restore(p: &Paths, password: &str) -> Result<()> {
    let c = Config::read(p)?;
    let mut k = Keys::new()?;
    let exists = match fs::symlink_metadata(p.vault_file()) {
        Ok(m) if m.is_file() => true,
        Ok(_) => return Err("E_PROFILE"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => return Err("E_FILE"),
    };
    let previous = if exists {
        // Verify the bound path/inode, credential and password marker first.
        unlock_into(p, &c, password, &mut k)?;
        // Authenticate the exact recovery frame that will be persisted.
        let frame = read_recovery(p, &c, &k)?;
        if let Some(bytes) = &frame {
            open_state(&c, &k, bytes)?;
        }
        frame
    } else {
        if c.headless {
            let amk =
                amk_v1::password_open(&c.context(c.store_id), password.as_bytes(), &c.envelope)
                    .safe("E_UNLOCK")?;
            k.bytes()[..32].copy_from_slice(&*amk);
        } else {
            let b = crate::secret_service::get(&c.credential)?;
            if b.as_bytes().len() != 64 {
                return Err("E_UNLOCK");
            }
            k.bytes()[..32].copy_from_slice(&b.as_bytes()[..32]);
        }
        if p.root().join("recovery.pte").try_exists().safe("E_FILE")? {
            Some(seal_state(&c, &k, &[2])?)
        } else {
            None
        }
    };
    rebind(p, password, c, k, previous)
}

pub(crate) fn restore_with_code(p: &Paths, password: &str, code: &str) -> Result<()> {
    let mut c = Config::read(p)?;
    let code = crate::account::parse_code(code).safe("E_UNLOCK")?;
    let RecoveredAmk { amk, account_id } = recover_amk(p, &c, &code).safe("E_UNLOCK")?;
    let mut k = Keys::new()?;
    k.bytes()[..32].copy_from_slice(&*amk);
    drop(amk);
    if c.headless {
        password_policy(password)?;
        c.envelope =
            amk_v1::password_seal(&c.context(c.store_id), password.as_bytes(), k.amk(), false)
                .safe("E_KEY_WRAP")?;
    } else if !password.is_empty() {
        return Err("E_BACKEND");
    }
    let id = account_id.unwrap_or_else(|| privatale_core::recovery_v1::offline_code_id(&code));
    let plain = recovery_state(&code, id, true)?;
    let recovery = seal_state(&c, &k, &plain)?;
    rebind(p, password, c, k, Some(recovery))
}

/// Offline profiles have no server copy of module databases. Recovery must
/// reopen each existing built-in module with the new device and marker.
fn restore_modules(p: &Paths, c: &Config, k: &Keys) -> Result<()> {
    let root = p.root().join("modules");
    if !root.try_exists().safe("E_PATH")? {
        return Ok(());
    }
    for label in privatale_core::stream_v1::modules() {
        let path = root.join(label);
        if !path.try_exists().safe("E_PATH")? {
            continue;
        }
        let store = Store::restore(
            &path,
            &c.module_dbkey(k, label),
            c.owner,
            c.device,
            *k.marker(),
            BUDGET,
        )
        .map_err(|error| store_error(error, "E_RESTORE_REQUIRED"))?;
        store.protect_memory().safe("E_MEMORY")?;
        drop(
            SyncStore::for_stream(
                store,
                privatale_core::stream_v1::module_id(k.amk(), &c.owner, label),
            )
            .safe("E_STORE")?,
        );
    }
    Ok(())
}

fn rebind(
    p: &Paths,
    password: &str,
    mut c: Config,
    mut k: Keys,
    recovery: Option<Vec<u8>>,
) -> Result<()> {
    getrandom::fill(&mut k.bytes()[32..]).safe("E_ENTROPY")?;
    // A synced profile keeps its device id: its account session is bound to
    // it (sync-v1 §2). The new peer is what keeps restored copies apart in the
    // documents (CONF-10); a profile without an account becomes a new device.
    let offline = !p.root().join("account.pte").try_exists().safe("E_PATH")?;
    // An account restore on the original device keeps its receipt. Clones
    // have a different database inode or path; offline restores get a new device.
    let last_backup = if !offline && p.vault_file().try_exists().safe("E_FILE")? {
        let (path, dev, inode) = binding(p)?;
        // Code recovery also works when the previous vault is damaged.
        secure::read(&p.vault_file())
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Vault>(&bytes).ok())
            .filter(|vault| {
                vault.credential == c.credential
                    && vault.path == path
                    && vault.dev == dev
                    && vault.inode == inode
            })
            .and_then(|vault| vault.last_backup)
            .filter(|frame| open_backup_receipt(&c, &k, frame).is_ok())
    } else {
        None
    };
    let account_format = if p.vault_file().try_exists().safe("E_FILE")? {
        let vault = secure::read(&p.vault_file())?;
        // Code recovery can replace an unreadable vault. Preserve an existing
        // authenticated floor whenever the vault is readable.
        if let Ok(v) = serde_json::from_slice::<Vault>(&vault) {
            privatale_sync::account_format::writable(open_floor(&v, &c, &k)?)?;
            v.account_format
        } else {
            None
        }
    } else {
        None
    };
    if offline {
        c.device = crate::uuid()?;
    }
    c.credential = crate::uuid()?;
    let wrapped_marker = marker_envelope(&c, &mut k, password)?;
    let k = secure::PinnedKeys::new(k)?;
    let store = Store::restore(
        &p.store(),
        &c.dbkey(&k),
        c.owner,
        c.device,
        *k.marker(),
        BUDGET,
    )
    .map_err(|error| store_error(error, "E_RESTORE_REQUIRED"))?;
    store.protect_memory().safe("E_MEMORY")?;
    drop(SyncStore::new(store).safe("E_STORE")?);
    if offline {
        restore_modules(p, &c, &k)?;
    }
    persist_vault(p, &c, wrapped_marker, recovery, last_backup, account_format)?;
    let result = secure::replace(&p.config(), &serde_json::to_vec(&c).safe("E_PROFILE")?);
    drop(k);
    result
}

fn recovery_context(c: &Config) -> privatale_core::envelope::Context {
    privatale_core::envelope::Context {
        owner_id: c.owner.to_vec(),
        doc_id: c.store_id,
        item_id: *b"recovery-state01",
        key_version: 1,
        format_version: 0,
    }
}
fn recovery_key(k: &Keys) -> Zeroizing<[u8; 32]> {
    amk_v1::hkdf_key(k.amk(), None, b"privatale/profile-recovery/v1/state")
}
fn seal_state(c: &Config, k: &Keys, data: &[u8]) -> Result<Vec<u8>> {
    privatale_core::envelope::seal_with_nonce(
        &recovery_key(k),
        &crate::random()?,
        &recovery_context(c),
        data,
    )
    .safe("E_PROFILE")
}
fn read_recovery(p: &Paths, c: &Config, k: &Keys) -> Result<Option<Vec<u8>>> {
    let v: Vault = serde_json::from_slice(&secure::read(&p.vault_file())?).safe("E_PROFILE")?;
    let path = p.root().join("recovery.pte");
    if let Some(pending) = &v.pending_recovery {
        let data = Zeroizing::new(
            privatale_core::envelope::open(&recovery_key(k), &recovery_context(c), pending)
                .safe("E_PROFILE")?,
        );
        if data.len() != 146 || data[0] > 1 {
            return Err("E_PROFILE");
        }
        if path.try_exists().safe("E_PROFILE")? {
            let digest = privatale_core::sha256(&secure::read(&path)?);
            if digest == data[33..65] {
                return Ok(Some(seal_state(c, k, &data[65..])?));
            }
            if data[0] != 1 || digest != data[1..33] {
                return Err("E_PROFILE");
            }
        } else if data[0] != 0 {
            return Err("E_PROFILE");
        }
    }
    match (v.version, v.recovery) {
        (2, Some(frame)) => Ok(Some(frame)),
        (1, None) if !path.try_exists().safe("E_PROFILE")? => Ok(None),
        _ => Err("E_PROFILE"),
    }
}
fn state(p: &Paths, c: &Config, k: &Keys) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let Some(frame) = read_recovery(p, c, k)? else {
        return Ok(None);
    };
    Ok(Some(open_state(c, k, &frame)?))
}
fn open_state(c: &Config, k: &Keys, frame: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let data = Zeroizing::new(
        privatale_core::envelope::open(&recovery_key(k), &recovery_context(c), frame)
            .safe("E_PROFILE")?,
    );
    if data.as_slice() != [2] && (data.len() != 81 || data[0] > 1) {
        return Err("E_PROFILE");
    }
    Ok(data)
}
pub(crate) fn confirmed(p: &Paths, c: &Config, k: &Keys) -> Result<Option<bool>> {
    Ok(state(p, c, k)?.map(|v| v[0] != 0))
}
pub(crate) fn recovery_missing(p: &Paths, c: &Config, k: &Keys) -> Result<bool> {
    Ok(state(p, c, k)?.is_none_or(|v| v[0] == 2))
}
pub(crate) fn backup_keys(
    p: &Paths,
    c: &Config,
    k: &Keys,
) -> Result<([u8; 16], privatale_core::recovery_v1::BackupWriterKeys)> {
    let data = state(p, c, k)?.ok_or("E_RECOVERY_MISSING")?;
    match data[0] {
        0 => return Err("E_PROFILE_CONFIRM_REQUIRED"),
        1 => {}
        _ => return Err("E_RECOVERY_MISSING"),
    }
    Ok((
        data[1..17].try_into().map_err(|_| "E_PROFILE")?,
        privatale_core::recovery_v1::BackupWriterKeys {
            recipient: data[17..49].try_into().map_err(|_| "E_PROFILE")?,
            psk: Zeroizing::new(data[49..].try_into().map_err(|_| "E_PROFILE")?),
        },
    ))
}

fn backup_context(c: &Config) -> privatale_core::envelope::Context {
    let mut owner_id = c.owner.to_vec();
    owner_id.extend_from_slice(&c.store_id);
    privatale_core::envelope::Context {
        owner_id,
        doc_id: c.device,
        item_id: *b"backup-receipt01",
        key_version: 1,
        format_version: 0,
    }
}

pub(crate) struct BackupReceipt {
    pub created_at: i64,
    pub id: [u8; 32],
}

pub(crate) fn last_backup(p: &Paths, c: &Config, k: &Keys) -> Result<Option<BackupReceipt>> {
    let vault: Vault = serde_json::from_slice(&secure::read(&p.vault_file())?).safe("E_PROFILE")?;
    vault
        .last_backup
        .as_deref()
        .map(|frame| open_backup_receipt(c, k, frame))
        .transpose()
}
fn open_backup_receipt(c: &Config, k: &Keys, frame: &[u8]) -> Result<BackupReceipt> {
    let plain = Zeroizing::new(
        privatale_core::envelope::open(&recovery_key(k), &backup_context(c), frame)
            .safe("E_PROFILE")?,
    );
    if plain.len() != 40 {
        return Err("E_PROFILE");
    }
    Ok(BackupReceipt {
        created_at: i64::from_le_bytes(plain[..8].try_into().map_err(|_| "E_PROFILE")?),
        id: plain[8..].try_into().map_err(|_| "E_PROFILE")?,
    })
}

pub(crate) fn save_backup(p: &Paths, c: &Config, k: &Keys, receipt: &BackupReceipt) -> Result<()> {
    let mut vault: Vault =
        serde_json::from_slice(&secure::read(&p.vault_file())?).safe("E_PROFILE")?;
    let mut bytes = Zeroizing::new([0u8; 40]);
    bytes[..8].copy_from_slice(&receipt.created_at.to_le_bytes());
    bytes[8..].copy_from_slice(&receipt.id);
    vault.last_backup = Some(
        privatale_core::envelope::seal_with_nonce(
            &recovery_key(k),
            &crate::random()?,
            &backup_context(c),
            bytes.as_slice(),
        )
        .safe("E_PROFILE")?,
    );
    secure::replace(
        &p.vault_file(),
        &serde_json::to_vec(&vault).safe("E_PROFILE")?,
    )
}

fn recovery_state(code: &[u8; 32], id: [u8; 16], confirmed: bool) -> Result<Zeroizing<Vec<u8>>> {
    let keys = privatale_core::recovery_v1::writer_keys(code, &id).safe("E_KEY_WRAP")?;
    let mut state = Zeroizing::new(vec![0; 81]);
    state[0] = u8::from(confirmed);
    state[1..17].copy_from_slice(&id);
    state[17..49].copy_from_slice(&keys.recipient);
    state[49..].copy_from_slice(&*keys.psk);
    Ok(state)
}

const ACCOUNT_RECOVERY_MAGIC: &[u8; 4] = b"PTR1";

fn recovery_frame(
    c: &Config,
    k: &Keys,
    code: &[u8; 32],
    account_id: Option<[u8; 16]>,
) -> Result<(Vec<u8>, [u8; 16])> {
    let (frame, id) = if let Some(id) = account_id {
        let public = crate::account::recovery_public(code, c.owner, id)?;
        let sealed = amk_v1::device_seal(&c.context(c.store_id), &id, &public, k.amk())
            .safe("E_KEY_WRAP")?;
        let mut frame = Vec::with_capacity(20 + sealed.len());
        frame.extend_from_slice(ACCOUNT_RECOVERY_MAGIC);
        frame.extend_from_slice(&id);
        frame.extend_from_slice(&sealed);
        (frame, id)
    } else {
        let sealed =
            privatale_core::recovery_v1::seal_profile_amk(code, c.owner, c.store_id, k.amk())
                .safe("E_KEY_WRAP")?;
        (sealed, privatale_core::recovery_v1::offline_code_id(code))
    };
    Ok((frame, id))
}

pub(crate) fn verify_recovery(p: &Paths, c: &Config, k: &Keys, code: &str) -> Result<()> {
    let parsed = crate::account::parse_code(code)?;
    let account_id = verified_code_id(p, c, k, &parsed)?;
    if let Some(stored) = state(p, c, k)?.filter(|state| state[0] != 2) {
        let id = stored[1..17].try_into().map_err(|_| "E_PROFILE")?;
        if account_id.is_some_and(|account_id| account_id != id)
            || *stored != *recovery_state(&parsed, id, stored[0] == 1)?
        {
            return Err("E_PROFILE");
        }
    }
    Ok(())
}

pub(crate) fn add_recovery(p: &Paths, c: &Config, k: &Keys, input: &str) -> Result<()> {
    let previous = state(p, c, k)?;
    let mut account = crate::account::load(p, c, k)?;
    let (code, account_id) = if let Some(account) = &mut account {
        let code = crate::account::parse_code(input)?;
        crate::account::verify_recovery_code(c, k, account, &code)?;
        if account.recovery_public.is_none() {
            account.recovery_public = Some(crate::account::recovery_public(
                &code,
                c.owner,
                account.recovery_envelope,
            )?);
            crate::account::save(p, c, k, account)?;
        }
        (code, Some(account.recovery_envelope))
    } else {
        if previous.as_ref().is_some_and(|state| state[0] == 2) {
            return Err("E_RECOVERY_MISSING");
        }
        (crate::account::parse_code(input)?, None)
    };
    let (frame, id) = recovery_frame(c, k, &code, account_id)?;
    let confirmed = previous.is_none_or(|state| state[0] != 0);
    let recovery = recovery_state(&code, id, confirmed)?;
    let path = p.root().join("recovery.pte");
    let mut staged = Zeroizing::new(vec![0; 33]);
    if path.try_exists().safe("E_PROFILE")? {
        staged[0] = 1;
        staged[1..33].copy_from_slice(&privatale_core::sha256(&secure::read(&path)?));
    }
    staged.extend_from_slice(&privatale_core::sha256(&frame));
    staged.extend_from_slice(&recovery);

    let mut vault: Vault =
        serde_json::from_slice(&secure::read(&p.vault_file())?).safe("E_PROFILE")?;
    vault.recovery = read_recovery(p, c, k)?;
    vault.version = if vault.recovery.is_some() { 2 } else { 1 };
    vault.pending_recovery = Some(seal_state(c, k, &staged)?);
    secure::replace(
        &p.vault_file(),
        &serde_json::to_vec(&vault).safe("E_PROFILE")?,
    )?;
    // The published envelope selects the new sealed state by its digest. If
    // interrupted before publication, the previous key state still applies.
    secure::replace(&path, &frame)
}

struct RecoveredAmk {
    amk: Zeroizing<[u8; 32]>,
    account_id: Option<[u8; 16]>,
}

fn recover_amk(p: &Paths, c: &Config, code: &[u8; 32]) -> Result<RecoveredAmk> {
    let frame = secure::read(&p.root().join("recovery.pte"))?;
    if let Some(frame) = frame.strip_prefix(ACCOUNT_RECOVERY_MAGIC) {
        let (id, sealed) = frame.split_at_checked(16).ok_or("E_RECOVERY_CODE")?;
        let id = id.try_into().map_err(|_| "E_RECOVERY_CODE")?;
        let secret = crate::keyring::recovery_secret_key(code, c.owner, id);
        let amk = amk_v1::device_open(&c.context(c.store_id), &id, &secret, sealed)
            .safe("E_RECOVERY_CODE")?;
        return Ok(RecoveredAmk {
            amk,
            account_id: Some(id),
        });
    }
    let amk = privatale_core::recovery_v1::open_profile_amk(code, c.owner, c.store_id, &frame)
        .safe("E_RECOVERY_CODE")?;
    Ok(RecoveredAmk {
        amk,
        account_id: None,
    })
}

fn verified_code_id(p: &Paths, c: &Config, k: &Keys, code: &[u8; 32]) -> Result<Option<[u8; 16]>> {
    let recovered = recover_amk(p, c, code)?;
    if *recovered.amk != *k.amk() {
        return Err("E_RECOVERY_CODE");
    }
    Ok(recovered.account_id)
}

pub(crate) fn confirm(p: &Paths, c: &Config, k: &Keys, code: &str) -> Result<()> {
    let mut data = state(p, c, k)?.ok_or("E_RECOVERY_MISSING")?;
    let parsed = crate::account::parse_code(code)?;
    let id = verified_code_id(p, c, k, &parsed)?;
    if data[0] == 2 {
        let id = id.unwrap_or_else(|| privatale_core::recovery_v1::offline_code_id(&parsed));
        data = recovery_state(&parsed, id, true)?;
    }
    data[0] = 1;
    let mut vault: Vault =
        serde_json::from_slice(&secure::read(&p.vault_file())?).safe("E_PROFILE")?;
    vault.version = 2;
    vault.recovery = Some(seal_state(c, k, &data)?);
    vault.pending_recovery = None;
    secure::replace(
        &p.vault_file(),
        &serde_json::to_vec(&vault).safe("E_PROFILE")?,
    )
}

// A vault observation cannot be replayed as a server record. Owner and
// store identity survive restore; the device identifier and marker may change.
fn floor_key(c: &Config, k: &Keys) -> Zeroizing<[u8; 32]> {
    amk_v1::hkdf_key(
        k.amk(),
        Some(&c.owner),
        b"privatale/vault/account-format/v1",
    )
}
fn open_floor(v: &Vault, c: &Config, k: &Keys) -> Result<u32> {
    v.account_format.as_deref().map_or(Ok(0), |bytes| {
        privatale_core::format_v1::open(&floor_key(c, k), &c.store_id, 1, bytes)
            .safe("E_FORMAT_RECORD")
    })
}
// A second sealed observation survives loss of the optional legacy vault
// field. Both copies are store-bound. Taking the maximum also reconciles
// interruption between the two atomic publications.
fn floor_checkpoint(p: &Paths, c: &Config, k: &Keys) -> Result<u32> {
    let path = p.root().join("format-floor.pte");
    if !path.try_exists().safe("E_PATH")? {
        return Ok(0);
    }
    let bytes = secure::read(&path)?;
    privatale_core::format_v1::open(&floor_key(c, k), &c.store_id, 1, &bytes)
        .safe("E_FORMAT_RECORD")
}
pub(crate) fn format_floor(p: &Paths, c: &Config, k: &Keys) -> Result<u32> {
    let vault: Vault = serde_json::from_slice(&secure::read(&p.vault_file())?).safe("E_PROFILE")?;
    Ok(open_floor(&vault, c, k)?.max(floor_checkpoint(p, c, k)?))
}
pub(crate) fn remember_floor(p: &Paths, c: &Config, k: &Keys, minimum: u32) -> Result<()> {
    let mut vault: Vault =
        serde_json::from_slice(&secure::read(&p.vault_file())?).safe("E_PROFILE")?;
    let previous = open_floor(&vault, c, k)?;
    let checkpoint = floor_checkpoint(p, c, k)?;
    let highest = minimum.max(previous).max(checkpoint);
    if highest == previous && highest == checkpoint {
        return Ok(());
    }
    let sealed = privatale_core::format_v1::seal(
        &floor_key(c, k),
        &c.store_id,
        1,
        highest,
        &crate::random()?,
    )
    .safe("E_PROFILE")?;
    if checkpoint < highest {
        secure::replace(&p.root().join("format-floor.pte"), &sealed)?;
    }
    if previous == highest {
        return Ok(());
    }
    vault.account_format = Some(sealed);
    secure::replace(
        &p.vault_file(),
        &serde_json::to_vec(&vault).safe("E_PROFILE")?,
    )
}
