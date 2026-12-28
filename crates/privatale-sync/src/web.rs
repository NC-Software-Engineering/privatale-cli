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
//! Text-only replication in a Worker. A host supplies the authenticated exchange.
use crate::{
    keyring::{self, KeyError, Ring},
    machine::{Driver, Failure, Machine, Summary},
    sync_v1::client::{Client, Exchange, SyncError},
};
use privatale_core::{
    operations::{
        events::{Event, SyncState},
        store::{Error, RecordStore, ReplicationStore},
    },
    web_store::{Mailbox, WebStore},
};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

pub struct Web;
impl<E: Exchange> Driver<E> for Web {
    type Store = WebStore;
    type Dir = Mailbox;
    type Ring = Ring;
    type Media = ();
    type Inbox = Mailbox;
    type Outbox = Mailbox;
    fn inbox(dir: &Mailbox, _: [u8; 16]) -> Result<Mailbox, Error> {
        Ok(dir.clone())
    }
    fn outbox(dir: &Mailbox, _: [u8; 16]) -> Result<Mailbox, Error> {
        Ok(dir.clone())
    }
    fn current(m: &Machine<'_, E, Self>) -> (Zeroizing<[u8; 32]>, u32) {
        let (k, v) = m.ring.current(m.amk);
        (Zeroizing::new(*k), v)
    }
    fn install(m: &mut Machine<'_, E, Self>) -> Result<(), Failure> {
        for v in m.store.version() + 1..=m.ring.max() {
            m.store
                .add_version(v, m.ring.get(m.amk, v).ok_or(Failure::MissingKey)?)
                .map_err(|_| Failure::Store)?;
        }
        Ok(())
    }
    fn fetch_keys(m: &mut Machine<'_, E, Self>) -> Result<bool, Failure> {
        let n = match keyring::fetch(m.ring, m.amk, m.client, m.owner) {
            Err(KeyError::Missing) => return Ok(false),
            other => other.map_err(Failure::from)?,
        };
        Self::install(m)?;
        Ok(n > 0)
    }
    fn check_revocations(m: &mut Machine<'_, E, Self>) -> Result<Vec<String>, Failure> {
        Self::fetch_keys(m)?;
        m.ring.recovery_recipient = m.store.recovery_recipient();
        let warnings =
            keyring::reconcile_with_entropy(m.ring, m.amk, m.client, m.owner, &mut |buf| {
                m.store.fill_entropy(buf)
            })
            .map_err(Failure::from)?;
        Self::install(m)?;
        Ok(warnings)
    }
    fn upload_media(
        _: &mut Machine<'_, E, Self>,
        _: &mut Summary,
    ) -> Result<BTreeSet<[u8; 16]>, Failure> {
        Ok(BTreeSet::new())
    }
    fn release_media(_: &mut Machine<'_, E, Self>, _: &mut Summary) -> Result<(), Failure> {
        Ok(())
    }
    fn purge_expired(m: &mut Machine<'_, E, Self>, _: &mut Summary) -> Result<(), Failure> {
        let (amk, version) = Self::current(m);
        m.store
            .purge_expired(
                privatale_core::operations::Key { amk: &amk, version },
                m.now,
            )
            .map_err(|_| Failure::Store)
    }
}
/// Confirms that the session belongs to the profile's account before the
/// first request of a command. The first sync request of a session registers
/// this device for the session's owner, so a login with another account must
/// stop earlier. The enrollment lookup names no device and registers nothing
/// (sync-v1 §5.4). Without a request there is no lookup.
pub struct AccountGuard<E> {
    exchange: E,
    owner: [u8; 16],
    confirmed: bool,
}
impl<E: Exchange> AccountGuard<E> {
    pub fn new(exchange: E, owner: [u8; 16]) -> Self {
        Self {
            exchange,
            owner,
            confirmed: false,
        }
    }
    /// A refusal of the lookup answers the request it stands before.
    fn refused(&mut self, bearer: &str) -> Result<Option<(u16, Vec<u8>)>, SyncError> {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Session {
            owner_id: String,
        }
        if self.confirmed {
            return Ok(None);
        }
        let (status, body) = self
            .exchange
            .send("GET", "/keys/v1/enrollment", bearer, None)?;
        match status {
            200 => {}
            401 | 403 | 429 | 500..=599 => return Ok(Some((status, body))),
            _ => return Err(SyncError::Protocol),
        }
        let session: Session = serde_json::from_slice(&body).map_err(|_| SyncError::Protocol)?;
        if parse_uuid(&session.owner_id).map_err(|_| SyncError::Protocol)? != self.owner {
            return Err(SyncError::AccountMismatch);
        }
        self.confirmed = true;
        Ok(None)
    }
    /// A renewed session can belong to another login, so it is checked again.
    fn settled(&mut self, reply: (u16, Vec<u8>)) -> (u16, Vec<u8>) {
        self.confirmed &= reply.0 != 401;
        reply
    }
}
impl<E: Exchange> Exchange for AccountGuard<E> {
    fn send(
        &mut self,
        method: &str,
        target: &str,
        bearer: &str,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), SyncError> {
        match self.refused(bearer)? {
            Some(refusal) => Ok(refusal),
            None => {
                let reply = self.exchange.send(method, target, bearer, body)?;
                Ok(self.settled(reply))
            }
        }
    }
    fn send_octets(
        &mut self,
        method: &str,
        target: &str,
        bearer: &str,
        body: &[u8],
    ) -> Result<(u16, Vec<u8>), SyncError> {
        match self.refused(bearer)? {
            Some(refusal) => Ok(refusal),
            None => {
                let reply = self.exchange.send_octets(method, target, bearer, body)?;
                Ok(self.settled(reply))
            }
        }
    }
}
fn check<E: Exchange>(store: &WebStore, client: &Client<E>) -> Result<(), Failure> {
    if store.replica().device_id != client.device() || store.stream_id() != client.stream_id() {
        return Err(Failure::Store);
    }
    Ok(())
}
/// A new profile registers once. Further logins require the saved binding.
pub fn register<E: Exchange>(
    store: &mut WebStore,
    client: &mut Client<E>,
    secret: &[u8; 32],
) -> Result<(), Failure> {
    check(store, client)?;
    if store.account_id() != store.stream_id() || store.binding().is_some() {
        return Err(Failure::Store);
    }
    let version = store.version();
    let amk = store.key(version).ok_or(Failure::MissingKey)?;
    keyring::register(client, store.stream_id(), secret, &amk, version).map_err(Failure::from)?;
    let id = client.registered_binding()?.ok_or(Failure::Store)?;
    store.save_binding(id).map_err(|_| Failure::Store)
}
pub fn takeover<E: Exchange>(
    store: &mut WebStore,
    client: &mut Client<E>,
    secret: &[u8; 32],
    origin: &str,
    now: u64,
) -> Result<(), Failure> {
    check(store, client)?;
    let old = store.binding().ok_or(Failure::Store)?;
    let new = client.takeover(old, secret, origin, now)?;
    store.save_binding(new).map_err(|_| Failure::Store)
}
/// Import later versions before registering a recovered device.
pub fn resume_join<E: Exchange>(
    store: &mut WebStore,
    client: &mut Client<E>,
    id: [u8; 16],
    code: &[u8; 32],
) -> Result<(), Failure> {
    check(store, client)?;
    let owner = store.account_id();
    if client.account()? != owner {
        return Err(Failure::Store);
    }
    let root = store.key(1).ok_or(Failure::MissingKey)?;
    let key = keyring::recovery_secret_key(code, owner, id);
    let pk = privatale_core::amk_v1::device_public_key(&key).map_err(|_| Failure::Crypto)?;
    let mut ring = Ring::new(&[], None);
    account::adopt_pages(
        client.envelopes(1)?,
        keyring::MAX_LISTED_ENVELOPES,
        1,
        |page| {
            keyring::join_chain(&mut ring, &root, owner, page, id, &key)?;
            Ok(ring.max())
        },
        |next| client.envelopes(next).map_err(|_| "E_SYNC_PROTOCOL"),
    )
    .map_err(|_| Failure::Crypto)?;
    install_versions(store, &ring, &root)?;
    store.save_recipient((id, pk)).map_err(|_| Failure::Store)
}

fn install_versions(store: &mut WebStore, ring: &Ring, root: &[u8; 32]) -> Result<(), Failure> {
    for v in 2..=ring.max() {
        store
            .add_version(v, ring.get(root, v).ok_or(Failure::MissingKey)?)
            .map_err(|_| Failure::Store)?;
    }
    Ok(())
}

pub fn rotate<E: Exchange>(
    store: &mut WebStore,
    client: &mut Client<E>,
    secret: &[u8; 32],
    fill: &mut privatale_core::EntropySource<'_>,
) -> Result<(), Failure> {
    check(store, client)?;
    let owner = store.account_id();
    let recipient = store
        .recovery_recipient()
        .ok_or(Failure::RecoveryRecipientMissing)?;
    let root = store.key(1).ok_or(Failure::MissingKey)?;
    let mut ring = Ring::new(&[], Some(*secret));
    for v in 2..=store.version() {
        ring.insert(v, &*store.key(v).ok_or(Failure::MissingKey)?);
    }
    keyring::fetch(&mut ring, &root, client, owner).map_err(Failure::from)?;
    let version = ring.max() + 1;
    let devices = client.devices()?;
    if let Some(id) = store.pending_revoke()
        && !devices
            .iter()
            .any(|d| d.device_id == uuid_string(&id) && d.status == "revoked")
    {
        return Err(Failure::Store);
    }
    let rotation = keyring::rotate_with_entropy(
        &mut ring,
        &root,
        client,
        owner,
        recipient,
        (version, devices),
        fill,
    )
    .map_err(Failure::from)?;
    install_versions(store, &ring, &root)?;
    if !rotation.won {
        return Err(Failure::MissingKey);
    }
    store.set_pending_revoke(None).map_err(|_| Failure::Store)
}

pub fn sync<E: Exchange>(
    store: &mut WebStore,
    client: &mut Client<E>,
    secret: &[u8; 32],
    now: u64,
) -> Result<Summary, Failure> {
    check(store, client)?;
    if store.binding().is_none() {
        return Err(Failure::Store);
    }
    let root = store.key(1).ok_or(Failure::MissingKey)?;
    let mut ring = Ring::new(&[], Some(*secret));
    for v in 2..=store.version() {
        ring.insert(v, &*store.key(v).ok_or(Failure::MissingKey)?);
    }
    let mailbox = store.mailbox();
    store.events().push(Event::SyncChanged {
        state: SyncState::Running,
    });
    let result = Machine::<E, Web> {
        dir: &mailbox,
        owner: store.account_id(),
        store,
        amk: &root,
        ring: &mut ring,
        client,
        now,
        purge_trash: true,
        media: None,
    }
    .round();
    store.events().push(Event::SyncChanged {
        state: if result.is_ok() {
            SyncState::Idle
        } else {
            SyncState::Interrupted
        },
    });
    result
}

pub fn sync_module<E: Exchange>(
    store: &mut WebStore,
    client: &mut Client<E>,
    secret: &[u8; 32],
    now: u64,
) -> Result<Summary, Failure> {
    if store.account_id() != client.stream_id() || store.stream_id() == store.account_id() {
        return Err(Failure::Store);
    }
    client.select_stream(Some(store.stream_id()));
    let result = sync(store, client, secret, now);
    client.select_stream(None);
    result
}

use crate::sync_v1::wire::{Envelope, b64_decode, b64_encode, parse_uuid, uuid_string};
use privatale_core::operations::account;

/// Publish the confirmed recovery envelope before registering the device key.
/// If the reply was lost, verify the existing envelope before proceeding.
pub fn publish_root<E: Exchange>(
    store: &WebStore,
    client: &mut Client<E>,
    id: [u8; 16],
    confirmation: &account::Confirmation,
) -> Result<(), Failure> {
    check(store, client)?;
    let owner = store.account_id();
    if owner != store.stream_id() {
        return Err(Failure::Store);
    }
    let root = store.key(1).ok_or(Failure::MissingKey)?;
    let verify = |bytes: &[u8]| {
        account::verify_confirmation(
            &account::recovery_context(owner, id),
            &confirmation.code,
            &root,
            bytes,
        )
        .map_err(|_| Failure::Crypto)
    };
    verify(&confirmation.sealed)?;
    let name = uuid_string(&id);
    let (authenticated, existing) = client.enrollment()?;
    if authenticated != owner {
        return Err(Failure::Store);
    }
    if let Some(e) = existing {
        if e.envelope_id != name
            || e.recipient_id != name
            || e.recipient_type != "recovery"
            || e.key_version != 1
        {
            return Err(Failure::Crypto);
        }
        return verify(&b64_decode(&e.ciphertext).map_err(|_| Failure::Crypto)?);
    }
    client.put_envelopes(vec![Envelope {
        envelope_id: name.clone(),
        recipient_id: name,
        key_version: 1,
        recipient_type: "recovery".into(),
        ciphertext: b64_encode(&confirmation.sealed),
    }])?;
    Ok(())
}

/// Read-only join. A bad code must never create a new device or profile.
pub fn recover<E: Exchange>(
    client: &mut Client<E>,
    expected: [u8; 16],
    code: &str,
) -> Result<account::Joined, Failure> {
    let secret = account::parse_code(code).map_err(|_| Failure::Crypto)?;
    let (owner, root) = client.enrollment()?;
    if owner != expected || client.stream_id() != owner {
        return Err(Failure::Store);
    }
    let e = root.ok_or(Failure::MissingKey)?;
    if e.recipient_id != e.envelope_id {
        return Err(Failure::Crypto);
    }
    account::join(
        owner,
        &secret,
        &[e],
        |r| (&r.recipient_type, r.key_version),
        |r| {
            Ok((
                parse_uuid(&r.envelope_id).map_err(|_| "E_SYNC_PROTOCOL")?,
                b64_decode(&r.ciphertext).map_err(|_| "E_SYNC_PROTOCOL")?,
            ))
        },
    )
    .map_err(|_| Failure::Crypto)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: [u8; 16] = [7; 16];
    #[derive(Default)]
    struct Script {
        replies: Vec<(u16, Vec<u8>)>,
        sent: Vec<String>,
    }
    impl Exchange for &mut Script {
        fn send(
            &mut self,
            method: &str,
            target: &str,
            _: &str,
            _: Option<&[u8]>,
        ) -> Result<(u16, Vec<u8>), SyncError> {
            self.sent.push(format!("{method} {target}"));
            Ok(self.replies.remove(0))
        }
    }
    fn session(owner: [u8; 16]) -> (u16, Vec<u8>) {
        let body = format!(r#"{{"ownerId":"{}","root":null}}"#, uuid_string(&owner));
        (200, body.into_bytes())
    }
    fn exchange(script: &mut Script, targets: &[&str]) -> Vec<Result<u16, SyncError>> {
        let mut guard = AccountGuard::new(script, OWNER);
        targets
            .iter()
            .map(|t| guard.send("GET", t, "t", None).map(|r| r.0))
            .collect()
    }

    #[test]
    fn another_account_stops_before_any_other_request() {
        let mut script = Script {
            replies: vec![session([8; 16]), session([8; 16])],
            ..Default::default()
        };
        assert_eq!(
            exchange(&mut script, &["/devices/v1", "/sync/v1/account"]),
            [
                Err(SyncError::AccountMismatch),
                Err(SyncError::AccountMismatch)
            ]
        );
        assert_eq!(script.sent, ["GET /keys/v1/enrollment"; 2]);
    }

    #[test]
    fn the_right_account_is_confirmed_once() {
        let mut script = Script {
            replies: vec![session(OWNER), (204, vec![]), (404, vec![])],
            ..Default::default()
        };
        assert_eq!(exchange(&mut script, &["/a", "/b"]), [Ok(204), Ok(404)]);
        assert_eq!(script.sent, ["GET /keys/v1/enrollment", "GET /a", "GET /b"]);
    }

    #[test]
    fn a_renewed_session_is_checked_before_the_request_is_repeated() {
        let mut script = Script {
            replies: vec![session(OWNER), (401, vec![]), session([8; 16])],
            ..Default::default()
        };
        assert_eq!(
            exchange(&mut script, &["/a", "/a"]),
            [Ok(401), Err(SyncError::AccountMismatch)]
        );
        assert_eq!(script.sent.len(), 3);
    }

    #[test]
    fn a_failed_lookup_sends_nothing_else() {
        for status in [401, 403, 429, 503] {
            let mut script = Script {
                replies: vec![(status, vec![])],
                ..Default::default()
            };
            assert_eq!(exchange(&mut script, &["/a"]), [Ok(status)]);
            assert_eq!(script.sent.len(), 1);
        }
        for reply in [(404, vec![]), (409, vec![]), (200, b"{}".to_vec())] {
            let mut script = Script {
                replies: vec![reply],
                ..Default::default()
            };
            assert_eq!(exchange(&mut script, &["/a"]), [Err(SyncError::Protocol)]);
            assert_eq!(script.sent.len(), 1);
        }
    }
}
