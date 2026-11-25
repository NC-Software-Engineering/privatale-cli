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
};
pub use privatale_sync::profile::BUDGET;
use serde::{Deserialize, Serialize};
use std::{fs, os::unix::fs::MetadataExt, path::PathBuf};
use zeroize::Zeroizing;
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
        secure::directory(&self.root())?;
        Lease::take(&self.root().join("writer.lock"))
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
        let mut info = b"privatale/linux/sqlcipher/module/v1\0".to_vec();
        info.extend(self.owner);
        info.extend(self.store_id);
        info.extend(label.as_bytes());
        amk_v1::hkdf_key(k.amk(), None, &info)
    }
    pub fn dbkey(&self, k: &Keys) -> Zeroizing<[u8; 32]> {
        let mut info = b"privatale/linux/sqlcipher/key/v1\0".to_vec();
        info.extend(self.owner);
        info.extend(self.store_id);
        amk_v1::hkdf_key(k.amk(), None, &info)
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
pub fn password_policy(password: &str) -> Result<()> {
    const COMMON: &[&str] = &[
        "password1234",
        "password12345",
        "password123456",
        "123456789012",
        "1234567890123",
        "12345678901234",
        "123456789012345",
        "1234567890123456",
        "qwertyuiop12",
        "qwertyuiop123",
        "iloveyou1234",
        "adminadmin12",
        "letmein12345",
        "welcome12345",
        "changeme1234",
    ];
    if password.chars().count() < 12
        || password.len() > 1024
        || COMMON.contains(&password.to_lowercase().as_str())
        || password.chars().all(|c| password.starts_with(c))
    {
        return Err("E_WEAK_PASSWORD");
    }
    Ok(())
}
fn marker_envelope(c: &Config, k: &mut Keys, password: &str) -> Result<Vec<u8>> {
    if c.headless {
        amk_v1::password_seal(
            &c.context(c.credential),
            password.as_bytes(),
            k.marker(),
            false,
        )
        .safe("E_KEY_WRAP")
    } else {
        crate::secret_service::set(&c.credential, k.bytes())?;
        Ok(Vec::new())
    }
}
fn persist_vault(p: &Paths, c: &Config, marker_envelope: Vec<u8>) -> Result<()> {
    let (path, dev, inode) = binding(p)?;
    let v = Vault {
        version: 1,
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
    if v.version != 1
        || v.credential != c.credential
        || v.path != path
        || v.dev != dev
        || v.inode != inode
    {
        return Err("E_RESTORE_REQUIRED");
    }

    if c.headless {
        let amk = amk_v1::password_open(&c.context(c.store_id), password.as_bytes(), &c.envelope)
            .safe("E_UNLOCK")?;
        let marker = amk_v1::password_open(
            &c.context(c.credential),
            password.as_bytes(),
            &v.marker_envelope,
        )
        .safe("E_UNLOCK")?;
        k.bytes()[..32].copy_from_slice(&*amk);
        k.bytes()[32..].copy_from_slice(&*marker);
    } else {
        if !password.is_empty() {
            return Err("E_BACKEND");
        }
        let b = crate::secret_service::get(&c.credential)?;
        if b.as_bytes().len() != 64 {
            return Err("E_UNLOCK");
        }
        k.bytes().copy_from_slice(b.as_bytes());
    }
    Ok(())
}
pub(crate) fn init(p: &Paths, headless: bool, password: &str) -> Result<()> {
    drop(create(
        p,
        headless,
        password,
        crate::uuid()?,
        crate::uuid()?,
        Origin::Offline,
    )?);
    Ok(())
}
pub(crate) enum Origin<'a> {
    Offline,
    NewAccount,
    Joined(&'a [u8; 32]),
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
    if let Origin::Joined(amk) = origin {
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
    if !matches!(origin, Origin::Offline) {
        store.mark_account().safe("E_STORE")?;
    }
    drop(store);
    persist_vault(p, &c, wrapped_marker)?;
    secure::create(&p.config(), &serde_json::to_vec(&c).safe("E_PROFILE")?)?;
    Ok(k)
}
/// The candidate has the draft's owner, store identity and wrapped keys, and
/// its own SQLite inode. The canonical vault binding is written after creation.
pub(crate) fn bind_candidate(draft: &Paths, target: &Paths, c: &Config) -> Result<()> {
    let vault: Vault =
        serde_json::from_slice(&secure::read(&draft.vault_file())?).safe("E_PROFILE")?;
    if vault.credential != c.credential {
        return Err("E_RESTORE_REQUIRED");
    }
    persist_vault(target, c, vault.marker_envelope)?;
    secure::create(&target.config(), &serde_json::to_vec(c).safe("E_PROFILE")?)
}

pub(crate) fn restore(p: &Paths, password: &str) -> Result<()> {
    let mut c = Config::read(p)?;
    let mut k = Keys::new()?;
    if c.headless {
        let amk = amk_v1::password_open(&c.context(c.store_id), password.as_bytes(), &c.envelope)
            .safe("E_UNLOCK")?;
        k.bytes()[..32].copy_from_slice(&*amk);
    } else {
        let b = crate::secret_service::get(&c.credential)?;
        if b.as_bytes().len() != 64 {
            return Err("E_UNLOCK");
        }
        k.bytes()[..32].copy_from_slice(&b.as_bytes()[..32]);
    }
    getrandom::fill(&mut k.bytes()[32..]).safe("E_ENTROPY")?;
    // A synced profile keeps its device id: its account session is bound to
    // it (sync-v1 §2). The new peer is what keeps restored copies apart in the
    // documents (CONF-10); a profile without an account becomes a new device.
    if !p.root().join("account.pte").exists() {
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
    .safe("E_RESTORE_REQUIRED")?;
    store.protect_memory().safe("E_MEMORY")?;
    drop(SyncStore::new(store).safe("E_STORE")?);
    persist_vault(p, &c, wrapped_marker)?;
    let result = secure::replace(&p.config(), &serde_json::to_vec(&c).safe("E_PROFILE")?);
    drop(k);
    result
}
