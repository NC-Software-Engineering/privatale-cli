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
fn persist_vault(
    p: &Paths,
    c: &Config,
    marker_envelope: Vec<u8>,
    recovery: Option<Vec<u8>>,
) -> Result<()> {
    let (path, dev, inode) = binding(p)?;
    let v = Vault {
        version: if recovery.is_some() { 2 } else { 1 },
        recovery,
        pending_recovery: None,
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
    drop(store);
    let (code, account_id) = match origin {
        Origin::Offline(code) => (code, None),
        Origin::NewAccount { code, id } | Origin::Joined { code, id, .. } => (code, Some(id)),
    };
    let (frame, id) = recovery_frame(&c, &k, code, account_id)?;
    let recovery = seal_state(&c, &k, &recovery_state(code, id, account_id.is_some())?)?;
    secure::create(&p.root().join("recovery.pte"), &frame)?;
    persist_vault(p, &c, wrapped_marker, Some(recovery))?;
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
    persist_vault(target, c, vault.marker_envelope, Some(recovery))?;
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
        .safe("E_RESTORE_REQUIRED")?;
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
    .safe("E_RESTORE_REQUIRED")?;
    store.protect_memory().safe("E_MEMORY")?;
    drop(SyncStore::new(store).safe("E_STORE")?);
    if offline {
        restore_modules(p, &c, &k)?;
    }
    persist_vault(p, &c, wrapped_marker, recovery)?;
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
    let account = crate::account::load(p, c, k)?;
    let (code, account_id) = if let Some(account) = &account {
        let code = crate::account::parse_code(input)?;
        crate::account::verify_recovery_code(c, k, account, &code)?;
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
