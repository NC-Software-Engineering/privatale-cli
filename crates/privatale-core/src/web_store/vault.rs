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
//! Worker-owned session. Only the encrypted profile is persisted by the host.
use super::*;
use crate::{
    amk_v1,
    operations::{self, account, events::Event},
    ports::{KeyStoreError, SecureKeyStore},
};
type Result<T> = operations::Result<T>;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    owner: Id,
    device: Id,
    password: Vec<u8>,
    recovery: Vec<u8>,
    marker: Vec<u8>,
}
pub enum Credential<'a> {
    Password(&'a str),
    Recovery(&'a str),
}
struct Wrap<'a> {
    context: Context,
    key: Zeroizing<[u8; 32]>,
    entropy: RefCell<&'a mut dyn EntropySource>,
}
impl SecureKeyStore for Wrap<'_> {
    type Keys = Zeroizing<[u8; 64]>;
    fn protect_marker(&self, keys: &mut Self::Keys) -> std::result::Result<Vec<u8>, KeyStoreError> {
        wire::seal_with_entropy(&self.key, &self.context, &keys[..], &mut |b| {
            self.entropy.borrow_mut().fill(b)
        })
        .map_err(|_| KeyStoreError::Wrap)
    }
    fn unlock_into(
        &self,
        marker: &[u8],
        keys: &mut Self::Keys,
    ) -> std::result::Result<(), KeyStoreError> {
        let body = Zeroizing::new(
            wire::open(&self.key, &self.context, marker).map_err(|_| KeyStoreError::Unlock)?,
        );
        if body.len() != 64 {
            return Err(KeyStoreError::Unlock);
        }
        keys.copy_from_slice(&body);
        Ok(())
    }
}
fn context(owner: Id, device: Id) -> Context {
    Context {
        owner_id: owner,
        device_id: device,
        doc_id: device,
        item_id: device,
        kind: Kind::Change,
        key_version: 1,
        epoch: 1,
        covers_up_to_seq: None,
    }
}
fn envelope(owner: Id, device: Id, code: bool) -> amk_v1::Context {
    let label = if code {
        b"code".as_slice()
    } else {
        b"password".as_slice()
    };
    let digest = crate::sha256(&[b"privatale/web-wrap/v1".as_slice(), label, &device].concat());
    account::recovery_context(owner, digest[..16].try_into().unwrap())
}
fn fresh(entropy: &mut dyn EntropySource) -> Result<Zeroizing<[u8; 32]>> {
    let mut value = Zeroizing::new([0; 32]);
    entropy.fill(&mut *value).map_err(|_| "E_ENTROPY")?;
    if *value == [0; 32] {
        return Err("E_ENTROPY".into());
    }
    Ok(value)
}
/// The caller supplies the authenticated owner, AMK and confirmed recovery secret.
/// No profile is returned if either wrap or the final encryption fails.
pub fn provision(
    owner: Id,
    amk: &[u8; 32],
    password: &str,
    code: &[u8; 32],
    entropy: &mut impl EntropySource,
) -> Result<Vec<u8>> {
    account::password_policy(password)?;
    if owner == META || amk == &[0; 32] || code == &[0; 32] {
        return Err("E_ACCOUNT".into());
    }
    let device = crate::ports::new_id(entropy).map_err(|_| "E_ENTROPY")?;
    let key = fresh(entropy)?;
    let secret = fresh(entropy)?;
    let mut keys = Zeroizing::new([0; 64]);
    keys[..32].copy_from_slice(amk);
    keys[32..].copy_from_slice(&*secret);
    let mut seal = |password: &str, is_code: bool| {
        amk_v1::password_seal_with_entropy(
            &envelope(owner, device, is_code),
            password.as_bytes(),
            &key,
            false,
            &mut |buf| entropy.fill(buf),
        )
        .map_err(|_| "E_KEY_WRAP")
    };
    let password = seal(password, false)?;
    let recovery = seal(&account::format_code(code), true)?;
    let wrap = Wrap {
        context: context(owner, device),
        key,
        entropy: RefCell::new(entropy),
    };
    let marker = wrap.protect_marker(&mut keys).map_err(|_| "E_KEY_WRAP")?;
    serde_json::to_vec(&Profile {
        owner,
        device,
        password,
        recovery,
        marker,
    })
    .map_err(|_| "E_STORE".into())
}

type SessionKeys = Zeroizing<[u8; 64]>;
fn open_keys(
    profile: &[u8],
    owner: Id,
    credential: Credential<'_>,
    entropy: &mut dyn EntropySource,
) -> Result<(Id, SessionKeys)> {
    let sealed: Profile = serde_json::from_slice(profile).map_err(|_| "E_UNLOCK")?;
    if sealed.owner != owner {
        return Err("E_UNLOCK".into());
    }
    let device = sealed.device;
    let (password, blob, is_code) = match credential {
        Credential::Password(s) => (Zeroizing::new(s.to_owned()), sealed.password, false),
        Credential::Recovery(s) => (
            account::format_code(&*account::parse_code(s)?),
            sealed.recovery,
            true,
        ),
    };
    let key = amk_v1::password_open(
        &envelope(owner, device, is_code),
        password.as_bytes(),
        &blob,
    )
    .map_err(|_| "E_UNLOCK")?;
    let mut keys = Zeroizing::new([0; 64]);
    Wrap {
        context: context(owner, device),
        key,
        entropy: RefCell::new(entropy),
    }
    .unlock_into(&sealed.marker, &mut keys)
    .map_err(|_| "E_UNLOCK")?;
    Ok((device, keys))
}
/// Replace only the local password envelope. Authenticate the marker before
/// handing the replacement to the caller for atomic compare-and-swap.
pub fn change_password(
    profile: &[u8],
    owner: Id,
    device: Id,
    current: &str,
    next: &str,
    entropy: &mut impl EntropySource,
) -> Result<Vec<u8>> {
    account::password_policy(next)?;
    let mut sealed: Profile = serde_json::from_slice(profile).map_err(|_| "E_UNLOCK")?;
    if sealed.owner != owner || sealed.device != device {
        return Err("E_UNLOCK".into());
    }
    let ctx = envelope(owner, device, false);
    let key = amk_v1::password_open(&ctx, current.as_bytes(), &sealed.password)
        .map_err(|_| "E_UNLOCK")?;
    let wrap = Wrap {
        context: context(owner, device),
        key,
        entropy: RefCell::new(entropy),
    };
    let mut keys = Zeroizing::new([0; 64]);
    wrap.unlock_into(&sealed.marker, &mut keys)
        .map_err(|_| "E_UNLOCK")?;
    sealed.password =
        amk_v1::password_seal_with_entropy(&ctx, next.as_bytes(), &wrap.key, false, &mut |buf| {
            wrap.entropy.borrow_mut().fill(buf)
        })
        .map_err(|_| "E_KEY_WRAP")?;
    serde_json::to_vec(&sealed).map_err(|_| "E_STORE".into())
}

/// Verify the sealed profile without opening the journal or emitting session events.
pub fn verify_recovery(
    profile: &[u8],
    owner: Id,
    code: &str,
    entropy: &mut dyn EntropySource,
) -> Result<()> {
    open_keys(profile, owner, Credential::Recovery(code), entropy).map(|_| ())
}
struct Unlocked {
    keys: Zeroizing<[u8; 64]>,
    store: WebStore,
}
#[derive(Default)]
pub struct Session {
    active: Option<Unlocked>,
    events: Events,
}
impl Session {
    pub fn unlock(
        &mut self,
        profile: &[u8],
        owner: Id,
        credential: Credential<'_>,
        disk: Rc<dyn Storage>,
        budget: Budget,
        mut entropy: Box<dyn EntropySource>,
    ) -> Result<()> {
        if self.active.is_some() {
            return Err("E_ALREADY_UNLOCKED".into());
        }
        let (device, keys) = open_keys(profile, owner, credential, entropy.as_mut())?;
        let store = WebStore::open(
            disk,
            owner,
            device,
            keys[..32].try_into().unwrap(),
            budget,
            entropy,
        )
        .map_err(open_error)?;
        self.active = Some(Unlocked { keys, store });
        self.events.push(Event::Unlocked);
        Ok(())
    }
    pub fn lock(&mut self) {
        if self.active.take().is_some() {
            self.events.push(Event::Locked)
        }
    }
    pub fn take_events(&mut self) -> Vec<Event> {
        self.events.take()
    }
    /// The binding exposes operations, never these borrowed keys.
    pub fn run<T>(
        &mut self,
        f: impl FnOnce(&mut WebStore, Key, &[u8; 32]) -> Result<T>,
    ) -> Result<T> {
        let active = self.active.as_mut().ok_or("E_LOCKED")?;
        let version = active.store.version();
        let amk = active.store.key(version).ok_or("E_LOCKED")?;
        let key = Key { amk: &amk, version };
        let result = f(
            &mut active.store,
            key,
            active.keys[32..].try_into().unwrap(),
        );
        for event in active.store.events.take() {
            self.events.push(event)
        }
        result
    }
}
impl WebStore {
    pub fn binding(&self) -> Option<Id> {
        self.ledger.borrow().progress.binding
    }
    pub fn save_binding(&mut self, id: Id) -> Result<()> {
        if id == META {
            return Err("E_ACCOUNT".into());
        }
        let mut p = self.progress();
        p.binding = Some(id);
        self.commit(p).map_err(|_| "E_STORE".into())
    }
}
