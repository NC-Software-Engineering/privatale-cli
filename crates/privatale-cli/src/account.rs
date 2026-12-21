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

//! Account binding of a profile: the sealed sync credential and the recovery
//! code that lets another profile join the same account (KEY-05/06).
//!
//! The credential file holds the server, its CA, the native access token and
//! (until confirmed) the pending recovery secret. It is sealed with a key
//! derived from the AMK, so only the unlocked agent can read it.
use crate::{
    Result, Safe,
    keyring::{self, Ring},
    profile::{Config, Paths},
    secure::{self, Keys},
    sync_v1::{
        client::{Client, Exchange, SyncError},
        http::HttpExchange,
        wire::{Envelope, b64_decode, b64_encode, uuid_string},
    },
};
use privatale_core::{amk_v1, envelope};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

const CREDENTIAL_ITEM: [u8; 16] = *b"privatale-acct-1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    pub version: u32,
    pub server: String,
    pub ca_pem: String,
    pub token: String,
    pub recovery_envelope: [u8; 16],
    /// Present until `account confirm` uploads the recovery envelope.
    pub pending_recovery: Option<[u8; 32]>,
    /// AMK versions 2 and later (version 1 is the profile AMK, CONF-13).
    #[serde(default)]
    pub keys: Vec<(u32, [u8; 32])>,
    /// This device's X25519 private key for device envelopes (§6.1).
    #[serde(default)]
    pub device_secret: Option<[u8; 32]>,
    /// AMK version whose key proof was registered for `device_secret`.
    #[serde(default)]
    pub device_proof_version: Option<u32>,
    #[serde(default)]
    pub device_key_registered: bool,
    /// Recipient key of recovery envelopes for versions 2 and later.
    #[serde(default)]
    pub recovery_public: Option<[u8; 32]>,
}

impl Drop for Account {
    fn drop(&mut self) {
        self.token.zeroize();
        self.pending_recovery.zeroize();
        for (_, k) in &mut self.keys {
            k.zeroize();
        }
        self.device_secret.zeroize();
    }
}

impl Account {
    pub fn ring(&self) -> Ring {
        let mut ring = Ring::new(&self.keys, self.device_secret);
        ring.recovery_recipient = self.recovery_public.map(|pk| (self.recovery_envelope, pk));
        ring
    }
}

pub(crate) fn recovery_public(
    secret: &[u8; 32],
    owner: [u8; 16],
    recovery_id: [u8; 16],
) -> Result<[u8; 32]> {
    amk_v1::device_public_key(&keyring::recovery_secret_key(secret, owner, recovery_id))
        .safe("E_KEY_WRAP")
}

pub(crate) fn verify_recovery_code(
    c: &Config,
    k: &Keys,
    account: &Account,
    code: &[u8; 32],
) -> Result<()> {
    if let Some(public) = account.recovery_public {
        let actual = recovery_public(code, c.owner, account.recovery_envelope)?;
        return if public == actual {
            Ok(())
        } else {
            Err("E_RECOVERY_CODE")
        };
    }
    if let Some(pending) = account.pending_recovery.as_ref() {
        return if shared::subtle_eq(pending, code) == 1 {
            Ok(())
        } else {
            Err("E_RECOVERY_CODE")
        };
    }
    // Profiles written before recovery_public was persisted can authenticate
    // the same code against the existing account recovery envelope.
    let mut remote = client(
        &account.server,
        &account.ca_pem,
        &account.token,
        c.device,
        c.owner,
    )?;
    let id = uuid_string(&account.recovery_envelope);
    let envelopes = remote.envelopes(1).map_err(sync_error)?;
    let row = envelopes
        .iter()
        .find(|row| {
            row.envelope_id == id
                && row.recipient_id == id
                && row.recipient_type == "recovery"
                && row.key_version == 1
        })
        .ok_or("E_RECOVERY_CODE")?;
    let bytes = b64_decode(&row.ciphertext).safe("E_SYNC_PROTOCOL")?;
    let recovered = amk_v1::recovery_open(
        &recovery_context(c.owner, account.recovery_envelope),
        code,
        &bytes,
    )
    .safe("E_RECOVERY_CODE")?;
    if shared::subtle_eq(&recovered, k.amk()) == 1 {
        Ok(())
    } else {
        Err("E_RECOVERY_CODE")
    }
}

/// The device id is bound to the session by the first server request, so a
/// retried create/join after a failure must reuse it. Not secret.
fn pending_device(p: &Paths) -> Result<[u8; 16]> {
    let path = p.root().join("device.pending");
    if path.exists() {
        let raw = secure::read(&path)?;
        return crate::id(std::str::from_utf8(&raw).safe("E_PROFILE")?.trim());
    }
    let device = crate::uuid()?;
    secure::create(&path, crate::hex(&device).as_bytes())?;
    Ok(device)
}

fn clear_pending_device(p: &Paths) {
    let _ = std::fs::remove_file(p.root().join("device.pending"));
}

fn file(p: &Paths) -> std::path::PathBuf {
    p.root().join("account.pte")
}

fn key(c: &Config, k: &Keys) -> Zeroizing<[u8; 32]> {
    let mut info = b"privatale/linux/account-credential/v1\0".to_vec();
    info.extend(c.owner);
    info.extend(c.store_id);
    amk_v1::hkdf_key(k.amk(), None, &info)
}

fn context(c: &Config) -> envelope::Context {
    envelope::Context {
        owner_id: c.owner.to_vec(),
        doc_id: c.store_id,
        item_id: CREDENTIAL_ITEM,
        key_version: 1,
        format_version: 0,
    }
}

pub fn save(p: &Paths, c: &Config, k: &Keys, a: &Account) -> Result<()> {
    let plain = Zeroizing::new(serde_json::to_vec(a).safe("E_ACCOUNT")?);
    let nonce: [u8; 24] = crate::random()?;
    let sealed =
        envelope::seal_with_nonce(&key(c, k), &nonce, &context(c), &plain).safe("E_ACCOUNT")?;
    secure::replace(&file(p), &sealed)
}

pub fn load(p: &Paths, c: &Config, k: &Keys) -> Result<Option<Account>> {
    // Only a file that is certainly absent means "no account": the caller
    // then stops queuing for a server. Any other failure must not look so.
    match std::fs::symlink_metadata(file(p)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("E_ACCOUNT"),
        Ok(_) => {}
    }
    let sealed = secure::read(&file(p))?;
    let plain = Zeroizing::new(envelope::open(&key(c, k), &context(c), &sealed).safe("E_ACCOUNT")?);
    let a: Account = serde_json::from_slice(&plain).safe("E_ACCOUNT")?;
    if a.version != 1 {
        return Err("E_ACCOUNT");
    }
    Ok(Some(a))
}

use privatale_core::operations::account as shared;
pub(crate) use shared::recovery_context;
pub use shared::{format_code, parse_code};

pub fn client(
    server: &str,
    ca: &str,
    token: &str,
    device: [u8; 16],
    owner: [u8; 16],
) -> Result<Client<HttpExchange>> {
    let ex = HttpExchange::new(server, ca.as_bytes()).map_err(|_| "E_SERVER")?;
    Ok(Client::new(
        ex,
        Zeroizing::new(token.to_string()),
        device,
        owner,
    ))
}

fn format_error(e: privatale_sync::account_format::Error) -> &'static str {
    match e {
        privatale_sync::account_format::Error::Transport(SyncError::NotFound) => {
            "E_FORMAT_ENDPOINT"
        }
        privatale_sync::account_format::Error::Transport(e) => sync_error(e),
        privatale_sync::account_format::Error::Invalid => "E_FORMAT_RECORD",
    }
}
/// Refresh the authenticated floor and durably retain it before permitting writes.
pub(crate) fn check_format(
    p: &Paths,
    c: &Config,
    k: &Keys,
    account: &Account,
    publish: u32,
) -> Result<()> {
    let mut remote = client(
        &account.server,
        &account.ca_pem,
        &account.token,
        c.device,
        c.owner,
    )?;
    check_format_on(p, c, k, &mut remote, &mut account.ring(), publish)
}
pub(crate) fn check_format_on<E: Exchange>(
    p: &Paths,
    c: &Config,
    k: &Keys,
    remote: &mut Client<E>,
    ring: &mut Ring,
    publish: u32,
) -> Result<()> {
    let known = crate::profile::format_floor(p, c, k)?;
    let found =
        privatale_sync::account_format::reconcile(remote, &c.owner, k.amk(), ring, known, publish)
            .map_err(format_error);
    // A lower, missing or unverifiable observation cannot undo a known fence.
    let minimum = match found {
        Ok(v) => v,
        Err("E_FORMAT_ENDPOINT") if known > 0 => {
            privatale_sync::account_format::writable(known)?;
            return Err("E_FORMAT_RECORD");
        }
        Err(e) => {
            privatale_sync::account_format::writable(known)?;
            return Err(e);
        }
    };
    crate::profile::remember_floor(p, c, k, minimum)?;
    privatale_sync::account_format::writable(minimum)
}
pub fn sync_error(e: SyncError) -> &'static str {
    match e {
        SyncError::Unauthenticated => "E_SYNC_AUTH",
        SyncError::DeviceMismatch | SyncError::DeviceRevoked => "E_SYNC_DEVICE",
        SyncError::QuotaExceeded { .. } => "E_SYNC_QUOTA",
        SyncError::StreamLimit => "E_SYNC_STREAM_LIMIT",
        SyncError::EnvelopeLimit => "E_SYNC_ENVELOPE_LIMIT",
        SyncError::Conflict | SyncError::StaleEpoch => "E_CONFLICT",
        SyncError::Offline => "E_SYNC_OFFLINE",
        SyncError::Transient => "E_SYNC_UNAVAILABLE",
        SyncError::Tls => "E_SYNC_TLS",
        SyncError::CursorAhead => "E_SYNC_AHEAD",
        _ => "E_SYNC_PROTOCOL",
    }
}

/// First profile of an account. Refuses if the account already has a recovery
/// envelope (use join). Returns the one-time recovery code to show.
pub fn create(
    p: &Paths,
    headless: bool,
    password: &str,
    server: &str,
    ca: &str,
    token: &str,
) -> Result<Zeroizing<String>> {
    shared::require_new_profile(p.config().exists())?;
    let device = pending_device(p)?;
    let mut remote = client(server, ca, token, device, [0; 16])?;
    let owner = remote.account().map_err(sync_error)?;
    let rows = remote.envelopes(1).map_err(sync_error)?;
    shared::create(rows.iter().map(|e| e.recipient_type.as_str()), || {
        create_for_owner(p, headless, password, server, ca, token, owner, device)
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn create_for_owner(
    p: &Paths,
    headless: bool,
    password: &str,
    server: &str,
    ca: &str,
    token: &str,
    owner: [u8; 16],
    device: [u8; 16],
) -> Result<Zeroizing<String>> {
    let secret = Zeroizing::new(crate::random::<32>()?);
    shared::provision(secret, crate::uuid, |secret, recovery_envelope| {
        let keys = crate::profile::create(
            p,
            headless,
            password,
            owner,
            device,
            crate::profile::Origin::NewAccount {
                code: secret,
                id: recovery_envelope,
            },
        )?;
        let c = Config::read(p)?;
        let a = Account {
            version: 1,
            server: server.into(),
            ca_pem: ca.into(),
            token: token.into(),
            recovery_envelope,
            pending_recovery: Some(*secret),
            keys: Vec::new(),
            device_secret: None,
            device_proof_version: None,
            device_key_registered: false,
            recovery_public: Some(recovery_public(secret, owner, recovery_envelope)?),
        };
        save(p, &c, &keys, &a)?;
        clear_pending_device(p);
        Ok(())
    })
}

/// KEY-05: the account is not active until the user re-enters the code. Only
/// then is the recovery envelope uploaded and the pending secret forgotten.
pub fn confirm(p: &Paths, c: &Config, k: &Keys, code: &str) -> Result<()> {
    let mut a = load(p, c, k)?.ok_or("E_NO_ACCOUNT")?;
    let context = recovery_context(c.owner, a.recovery_envelope);
    let shared::Confirmation {
        code: given,
        sealed,
    } = shared::confirm(
        code,
        a.pending_recovery.as_ref(),
        &context,
        k.amk(),
        &mut privatale_core::os_fill,
    )?;
    let mut remote = client(&a.server, &a.ca_pem, &a.token, c.device, c.owner)?;
    let id = uuid_string(&a.recovery_envelope);
    let envelope = Envelope {
        envelope_id: id.clone(),
        key_version: 1,
        recipient_type: "recovery".into(),
        recipient_id: id.clone(),
        ciphertext: b64_encode(&sealed),
    };
    match remote.put_envelopes(vec![envelope]) {
        Ok(()) => {}
        Err(SyncError::Conflict) => {
            // The previous PUT may have succeeded before the process stopped.
            // Sealing again uses a fresh nonce. Authenticate the stored key.
            let rows = remote.envelopes(1).map_err(sync_error)?;
            let row = rows
                .iter()
                .find(|e| {
                    e.envelope_id == id
                        && e.recipient_id == id
                        && e.key_version == 1
                        && e.recipient_type == "recovery"
                })
                .ok_or("E_ACCOUNT_CONFLICT")?;
            let bytes = b64_decode(&row.ciphertext).map_err(|_| "E_ACCOUNT_CONFLICT")?;
            shared::verify_confirmation(&context, &given, k.amk(), &bytes)?;
        }
        Err(e) => return Err(sync_error(e)),
    }
    a.recovery_public = Some(recovery_public(&given, c.owner, a.recovery_envelope)?);
    a.pending_recovery = None;
    save(p, c, k, &a)
}

/// Another profile joins with the recovery code: fetch the recovery envelope,
/// open the AMK and create a local profile for the account owner.
pub fn join(
    p: &Paths,
    headless: bool,
    password: &str,
    server: &str,
    ca: &str,
    token: &str,
    code: &str,
) -> Result<()> {
    shared::require_new_profile(p.config().exists())?;
    let secret = parse_code(code)?;
    let device = pending_device(p)?;
    let mut remote = client(server, ca, token, device, [0; 16])?;
    let owner = remote.account().map_err(sync_error)?;
    let envelopes = remote.envelopes(1).map_err(sync_error)?;
    let shared::Joined { amk, envelope_id } = shared::join(
        owner,
        &secret,
        &envelopes,
        |e| (&e.recipient_type, e.key_version),
        |e| {
            let id =
                crate::sync_v1::wire::parse_uuid(&e.envelope_id).map_err(|_| "E_SYNC_PROTOCOL")?;
            let bytes = b64_decode(&e.ciphertext).map_err(|_| "E_SYNC_PROTOCOL")?;
            Ok((id, bytes))
        },
    )?;
    // CONF-13/§6.1: later AMK versions are sealed to the recovery key, each
    // with the previous version.
    let recovery_key = keyring::recovery_secret_key(&secret, owner, envelope_id);
    let mut ring = Ring::default();
    // §6: a full page may hold more versions; ask again above the highest one
    // adopted.
    shared::adopt_pages(
        envelopes,
        keyring::MAX_LISTED_ENVELOPES,
        ring.max(),
        |page| {
            keyring::join_chain(&mut ring, &amk, owner, page, envelope_id, &recovery_key)?;
            Ok(ring.max())
        },
        |next| remote.envelopes(next).map_err(sync_error),
    )?;
    let floor =
        privatale_sync::account_format::reconcile(&mut remote, &owner, &amk, &mut ring, 0, 0)
            .map_err(format_error)?;
    privatale_sync::account_format::writable(floor)?;
    let keys = crate::profile::create(
        p,
        headless,
        password,
        owner,
        device,
        crate::profile::Origin::Joined {
            amk: &amk,
            code: &secret,
            id: envelope_id,
        },
    )?;
    let c = Config::read(p)?;
    let a = Account {
        version: 1,
        server: server.into(),
        ca_pem: ca.into(),
        token: token.into(),
        recovery_envelope: envelope_id,
        pending_recovery: None,
        keys: ring.export(),
        device_secret: None,
        device_proof_version: None,
        device_key_registered: false,
        recovery_public: Some(recovery_public(&secret, owner, envelope_id)?),
    };
    crate::profile::remember_floor(p, &c, &keys, floor)?;
    save(p, &c, &keys, &a)?;
    // §6.2: the joined versions are saved; declare them (best effort).
    let _ = remote.declare_held(ring.max());
    // Н11: the server lists this device as active from its first request on;
    // registering its envelope key now means a rotation made before its first
    // sync still seals the new version for it. The first sync retries if this
    // fails, so the join stands either way.
    let mut a = a;
    let _ = ensure_device_key(p, &c, &keys, &mut a, &mut remote);
    clear_pending_device(p);
    Ok(())
}

pub fn takeover(p: &Paths, c: &Config, k: &Keys, token: &str) -> Result<&'static str> {
    let mut a = load(p, c, k)?.ok_or("E_NO_ACCOUNT")?;
    let path = p.root().join("device-binding.pte");
    let mut ctx = context(c);
    ctx.item_id = *b"privatale-bind-1";
    let plain = Zeroizing::new(
        envelope::open(
            &key(c, k),
            &ctx,
            &secure::read(&path).map_err(|_| "E_BINDING_REQUIRED")?,
        )
        .safe("E_ACCOUNT")?,
    );
    shared::takeover(
        c.device,
        &plain,
        &mut a,
        |a, old| {
            let uri: ureq::http::Uri = a.server.parse().safe("E_SERVER")?;
            if uri.scheme_str() != Some("https")
                || uri.query().is_some()
                || !matches!(uri.path(), "" | "/")
            {
                return Err("E_SERVER");
            }
            let host = uri.host().ok_or("E_SERVER")?.to_ascii_lowercase();
            let origin = match uri.port_u16() {
                None | Some(443) => format!("https://{host}"),
                Some(port) => format!("https://{host}:{port}"),
            };
            let mut remote = client(&a.server, &a.ca_pem, token, c.device, c.owner)?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .safe("E_CLOCK")?
                .as_secs();
            remote
                .takeover(
                    old,
                    a.device_secret.as_ref().ok_or("E_ACCOUNT")?,
                    &origin,
                    now,
                )
                .map_err(sync_error)
        },
        |a| {
            a.token.zeroize();
            a.token = token.into();
            save(p, c, k, a)
        },
        |binding| {
            let sealed = envelope::seal_with_nonce(&key(c, k), &crate::random()?, &ctx, binding)
                .safe("E_ACCOUNT")?;
            secure::replace(&path, &sealed)
        },
    )
}
// A separate sealed file keeps the legacy account.pte JSON readable by older binaries.
fn remember_binding<E: Exchange>(
    p: &Paths,
    c: &Config,
    k: &Keys,
    client: &mut Client<E>,
) -> Result<()> {
    let path = p.root().join("device-binding.pte");
    let mut ctx = context(c);
    ctx.item_id = *b"privatale-bind-1";
    let cached = match std::fs::symlink_metadata(&path) {
        Ok(_) => {
            let bytes = secure::read(&path)?;
            let plain = Zeroizing::new(envelope::open(&key(c, k), &ctx, &bytes).safe("E_ACCOUNT")?);
            if plain.len() != 32 || plain[..16] != c.device {
                return Err("E_ACCOUNT");
            }
            Some(<[u8; 16]>::try_from(&plain[16..]).map_err(|_| "E_ACCOUNT")?)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err("E_ACCOUNT"),
    };
    if let Some(session) = client.registered_binding().map_err(sync_error)? {
        if cached == Some(session) {
            return Ok(());
        }
        let plain = [c.device, session].concat();
        let sealed = envelope::seal_with_nonce(&key(c, k), &crate::random()?, &ctx, &plain)
            .safe("E_ACCOUNT")?;
        secure::replace(&path, &sealed)?;
    }
    Ok(())
}

/// Generate (once) and register (idempotently) this device's envelope key
/// with a proof under the newest AMK version (§6.1). Saved before it is sent,
/// so a retry sends the same values.
pub fn ensure_device_key<E: Exchange>(
    p: &Paths,
    c: &Config,
    k: &Keys,
    a: &mut Account,
    client: &mut Client<E>,
) -> Result<()> {
    if a.device_key_registered {
        return remember_binding(p, c, k, client);
    }
    if a.device_secret.is_none() {
        let ring = a.ring();
        a.device_secret = Some(crate::random()?);
        a.device_proof_version = Some(ring.current(k.amk()).1);
        save(p, c, k, a)?;
    }
    let secret = a.device_secret.ok_or("E_ACCOUNT")?;
    let version = a.device_proof_version.ok_or("E_ACCOUNT")?;
    let ring = a.ring();
    let amk = ring.get(k.amk(), version).ok_or("E_ACCOUNT")?;
    let public = amk_v1::device_public_key(&secret).safe("E_KEY_WRAP")?;
    let proof = keyring::key_proof(amk, version, c.owner, c.device, &public);
    client
        .set_device_key(&public, &proof, version)
        .map_err(sync_error)?;
    a.device_key_registered = true;
    save(p, c, k, a)?;
    remember_binding(p, c, k, client)
}

/// KEY-07/CONF-13 (§6.1): register this device's key if needed, then rotate.
pub fn rotate<E: Exchange>(
    p: &Paths,
    c: &Config,
    k: &Keys,
    a: &mut Account,
    ring: &mut Ring,
    client: &mut Client<E>,
) -> Result<keyring::Rotation> {
    shared::rotate(&mut RotationHost {
        p,
        c,
        k,
        a,
        ring,
        client,
    })
}

struct RotationHost<'a, E: Exchange> {
    p: &'a Paths,
    c: &'a Config,
    k: &'a Keys,
    a: &'a mut Account,
    ring: &'a mut Ring,
    client: &'a mut Client<E>,
}
impl<E: Exchange> shared::Rotation for RotationHost<'_, E> {
    type Output = keyring::Rotation;
    fn prepare(&mut self) -> Result<[u8; 32]> {
        ensure_device_key(self.p, self.c, self.k, self.a, self.client)?;
        self.ring.device_secret = self.a.device_secret.map(Zeroizing::new);
        self.a.recovery_public.ok_or("E_RECOVERY_KEY")
    }
    fn rotate(&mut self, recovery: [u8; 32]) -> Result<Self::Output> {
        keyring::rotate(
            self.ring,
            self.k.amk(),
            self.client,
            self.c.owner,
            (self.a.recovery_envelope, recovery),
        )
        .map_err(|e| match e {
            keyring::KeyError::Sync(e) => sync_error(e),
            keyring::KeyError::Missing => "E_KEY_MISSING",
            keyring::KeyError::RecoveryRecipientMissing => "E_RECOVERY_KEY",
            keyring::KeyError::Crypto => "E_KEY_WRAP",
        })
    }
    fn changed(&self) -> bool {
        self.ring.changed
    }
    fn save(&mut self) -> Result<()> {
        self.a.keys = self.ring.export();
        save(self.p, self.c, self.k, self.a)?;
        self.ring.changed = false;
        Ok(())
    }
    fn declare(&mut self) {
        let _ = self.client.declare_held(self.ring.max());
    }
    fn check_format(&mut self) -> Result<()> {
        check_format_on(self.p, self.c, self.k, self.client, self.ring, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_code_round_trips_and_rejects_malformed_input() {
        let secret: [u8; 32] = core::array::from_fn(|i| (i * 37) as u8);
        let code = format_code(&secret);
        assert_eq!(code.len(), 79);
        assert_eq!(code.matches('-').count(), 15);
        assert_eq!(*parse_code(&code).unwrap(), secret);
        assert_eq!(
            *parse_code(&code.to_uppercase().replace('-', " ")).unwrap(),
            secret
        );
        let wrong = format!("g{}", &code[1..]);
        for bad in [
            "",
            "abc",
            &code[..78],
            &format!("{}0", code.as_str()),
            &wrong,
        ] {
            assert!(parse_code(bad).is_err(), "{bad}");
        }
        assert_eq!(shared::subtle_eq(&secret, &secret), 1);
        let mut other = secret;
        other[31] ^= 1;
        assert_eq!(shared::subtle_eq(&secret, &other), 0);
    }
}
