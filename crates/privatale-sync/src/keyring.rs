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

//! AMK versions of a profile and the client key rules of
//! `docs/protocol/sync-v1.md` §6.1 (device key proofs, deterministic envelope
//! ids, the recovery recipient key, adopting a rotated AMK).
//!
//! Version 1 is the profile's own AMK, kept in the agent's locked memory.
//! Later versions live here and in the sealed account file.
use crate::sync_v1::wire::b64_encode;
use crate::sync_v1::{
    client::{Client, Exchange, SyncError},
    wire::{DeviceInfo, Envelope, b64_decode, parse_uuid, uuid_string},
};
use privatale_core::amk_v1;
#[cfg(target_os = "linux")]
use privatale_core::native_store::SyncStore;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub const DEVICE: u8 = 1;
pub const RECOVERY: u8 = 2;

#[derive(Default)]
pub struct Ring {
    pub recovery_recipient: Option<([u8; 16], [u8; 32])>,
    newer: BTreeMap<u32, Zeroizing<[u8; 32]>>,
    /// This device's X25519 private key for device envelopes.
    pub device_secret: Option<Zeroizing<[u8; 32]>>,
    /// Set when a version was added and the account file must be saved.
    pub changed: bool,
}

impl Ring {
    pub fn new(newer: &[(u32, [u8; 32])], device_secret: Option<[u8; 32]>) -> Self {
        Self {
            recovery_recipient: None,
            newer: newer
                .iter()
                .filter(|(v, _)| *v >= 2)
                .map(|(v, k)| (*v, Zeroizing::new(*k)))
                .collect(),
            device_secret: device_secret.map(Zeroizing::new),
            changed: false,
        }
    }
    pub fn max(&self) -> u32 {
        self.newer.keys().next_back().copied().unwrap_or(1)
    }
    /// The version and AMK new items are sealed with.
    pub fn current<'a>(&'a self, root: &'a [u8; 32]) -> (&'a [u8; 32], u32) {
        match self.newer.iter().next_back() {
            Some((v, k)) => (&**k, *v),
            None => (root, 1),
        }
    }
    pub fn get<'a>(&'a self, root: &'a [u8; 32], version: u32) -> Option<&'a [u8; 32]> {
        match version {
            1 => Some(root),
            v => self.newer.get(&v).map(|k| &**k),
        }
    }
    pub fn insert(&mut self, version: u32, amk: &[u8; 32]) {
        if version >= 2 && !self.newer.contains_key(&version) {
            self.newer.insert(version, Zeroizing::new(*amk));
            self.changed = true;
        }
    }
    /// Versions above 1, for the account file.
    pub fn export(&self) -> Vec<(u32, [u8; 32])> {
        self.newer.iter().map(|(v, k)| (*v, **k)).collect()
    }
    /// Let the store open items of every version this ring holds.
    #[cfg(target_os = "linux")]
    pub fn install(&self, store: &mut SyncStore, root: &[u8; 32]) -> crate::Result<()> {
        store.add_key(1, root).map_err(|_| "E_STORE")?;
        for (v, k) in &self.newer {
            store.add_key(*v, k).map_err(|_| "E_STORE")?;
        }
        Ok(())
    }
}

/// `keyProof` of §6.1: binds a device key to the account without the server
/// being able to produce one.
pub fn key_proof(
    amk: &[u8; 32],
    version: u32,
    owner: [u8; 16],
    device: [u8; 16],
    public_key: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut info = b"privatale/device-key-proof/v1\0".to_vec();
    info.extend(owner);
    info.extend(device);
    info.extend(public_key);
    info.extend(version.to_le_bytes());
    amk_v1::hkdf_key(amk, None, &info)
}

pub use crate::sync_v1::client::self_revocation_proof;
pub fn proof_matches(a: &[u8; 32], b: &[u8]) -> bool {
    if b.len() != 32 {
        return false;
    }
    a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// Deterministic envelope id for versions 2 and later (§6.1).
pub fn envelope_id(owner: [u8; 16], version: u32, kind: u8, recipient: [u8; 16]) -> [u8; 16] {
    let mut data = b"privatale/envelope-id/v1\0".to_vec();
    data.extend(owner);
    data.extend(version.to_le_bytes());
    data.push(kind);
    data.extend(recipient);
    let h = privatale_core::sha256(&data);
    let mut id: [u8; 16] = h[..16].try_into().expect("16 bytes");
    id[6] = (id[6] & 0x0f) | 0x80;
    id[8] = (id[8] & 0x3f) | 0x80;
    id
}

/// Recipient private key of recovery envelopes for versions 2 and later.
pub fn recovery_secret_key(
    secret: &[u8; 32],
    owner: [u8; 16],
    recovery_id: [u8; 16],
) -> Zeroizing<[u8; 32]> {
    let mut info = b"privatale/recovery-device-key/v1\0".to_vec();
    info.extend(owner);
    info.extend(recovery_id);
    amk_v1::hkdf_key(secret, None, &info)
}

pub fn context(owner: [u8; 16], envelope: [u8; 16], version: u32) -> amk_v1::Context {
    amk_v1::Context {
        owner_id: owner,
        envelope_id: envelope,
        amk_version: version,
        format_version: 1,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    Sync(SyncError),
    /// No device secret, or no envelope of this device for the version.
    Missing,
    RecoveryRecipientMissing,
    Crypto,
}

impl From<SyncError> for KeyError {
    fn from(e: SyncError) -> Self {
        KeyError::Sync(e)
    }
}

/// Fetch and open this device's envelopes above `ring.max()`; returns how many
/// versions were added (CONF-13).
pub fn fetch<E: Exchange>(
    ring: &mut Ring,
    root: &[u8; 32],
    client: &mut Client<E>,
    owner: [u8; 16],
) -> Result<usize, KeyError> {
    let Some(secret) = ring.device_secret.clone() else {
        return Err(KeyError::Missing);
    };
    // A full page (§6: at most 1000) may hold more: ask again above the
    // highest version adopted so far. Fetching declares nothing (§6.2).
    let mut added = 0;
    loop {
        let envelopes = client.envelopes(ring.max() + 1)?;
        let full = envelopes.len() >= MAX_LISTED_ENVELOPES;
        let n = open_chain(
            ring,
            root,
            owner,
            &envelopes,
            DEVICE,
            client.device(),
            &secret,
        )?;
        added += n;
        if !full || n == 0 {
            return Ok(added);
        }
    }
}

/// Envelopes returned by one `GET /keys/v1/envelopes` at most (§6, §8).
pub const MAX_LISTED_ENVELOPES: usize = 1000;

/// Adopt versions above `ring.max()` one at a time from the `kind` envelopes of
/// `recipient` (§6.1). The envelope of version `w` has the deterministic id and
/// must open with the AMK of `w - 1`, so the server cannot plant a version: a
/// forged one is `Crypto`. Stops at the first version without an envelope.
pub fn open_chain(
    ring: &mut Ring,
    root: &[u8; 32],
    owner: [u8; 16],
    envelopes: &[Envelope],
    kind: u8,
    recipient: [u8; 16],
    secret: &[u8; 32],
) -> Result<usize, KeyError> {
    let mut added = 0;
    loop {
        let w = ring.max() + 1;
        let id = envelope_id(owner, w, kind, recipient);
        let Some(e) = envelopes
            .iter()
            .find(|e| e.key_version == w && e.envelope_id == uuid_string(&id))
        else {
            return Ok(added);
        };
        let bytes = b64_decode(&e.ciphertext).map_err(|_| KeyError::Sync(SyncError::Protocol))?;
        let previous = Zeroizing::new(*ring.get(root, w - 1).ok_or(KeyError::Missing)?);
        let amk = amk_v1::chained_device_open(
            &context(owner, id, w),
            &recipient,
            secret,
            &bytes,
            &previous,
        )
        .map_err(|_| KeyError::Crypto)?;
        ring.insert(w, &amk);
        added += 1;
    }
}

/// Register `secret`'s public key for this device with a proof under
/// `version` (idempotent for the same inputs).
pub fn register<E: Exchange>(
    client: &mut Client<E>,
    owner: [u8; 16],
    secret: &[u8; 32],
    amk: &[u8; 32],
    version: u32,
) -> Result<(), KeyError> {
    let public = amk_v1::device_public_key(secret).map_err(|_| KeyError::Crypto)?;
    let proof = key_proof(amk, version, owner, client.device(), &public);
    Ok(client.set_device_key(&public, &proof, version)?)
}

#[derive(serde::Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Rotation {
    pub key_version: u32,
    /// Devices that received an envelope (this one included).
    pub devices: u32,
    /// Active devices without a verifiable key: they get no envelope and
    /// need the recovery code to continue.
    pub skipped: u32,
    /// False when another device rotated to this version first and its AMK
    /// was adopted instead.
    pub won: bool,
}

/// KEY-07/CONF-13 (§6.1): pick up versions others created, then rotate to the
/// next one. `recovery` is (recoveryId, recovery public key).
#[cfg(target_os = "linux")]
pub fn rotate<E: Exchange>(
    ring: &mut Ring,
    root: &[u8; 32],
    client: &mut Client<E>,
    owner: [u8; 16],
    recovery: ([u8; 16], [u8; 32]),
) -> Result<Rotation, KeyError> {
    fetch(ring, root, client, owner)?;
    let next = ring.max() + 1;
    rotate_to(ring, root, client, owner, recovery, next)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RevocationState {
    Pending,
    Completed,
    Unverified,
}

pub fn revocation_state(
    ring: &Ring,
    root: &[u8; 32],
    owner: [u8; 16],
    device: &DeviceInfo,
) -> Option<RevocationState> {
    if device.self_revocation.is_none() && (device.status != "revoked" || device.revoked_by_other) {
        return None;
    }
    let verified = device.self_revocation.as_ref().and_then(|r| {
        let id = parse_uuid(&device.device_id).ok()?;
        let key = ring.get(root, r.key_version)?;
        let proof = b64_decode(&r.proof).ok()?;
        proof_matches(
            &self_revocation_proof(key, r.key_version, owner, id),
            &proof,
        )
        .then_some(r.key_version)
    });
    Some(match verified {
        Some(v) if device.status == "revoked" && v == ring.max() => RevocationState::Pending,
        Some(_) if device.status == "revoked" => RevocationState::Completed,
        _ => RevocationState::Unverified,
    })
}

/// Check the authenticated account version before the round's first upload.
/// Concurrent readers target the same deterministic successor envelopes.
#[cfg(target_os = "linux")]
pub fn reconcile_self_revocations<E: Exchange>(
    ring: &mut Ring,
    root: &[u8; 32],
    client: &mut Client<E>,
    owner: [u8; 16],
) -> Result<Vec<String>, KeyError> {
    reconcile_with_entropy(ring, root, client, owner, &mut privatale_core::os_fill)
}
pub(crate) fn reconcile_with_entropy<E: Exchange>(
    ring: &mut Ring,
    root: &[u8; 32],
    client: &mut Client<E>,
    owner: [u8; 16],
    fill: &mut privatale_core::EntropySource<'_>,
) -> Result<Vec<String>, KeyError> {
    let devices = client.devices()?;
    if devices
        .iter()
        .filter_map(|d| d.self_revocation.as_ref())
        .any(|r| r.key_version >= ring.max())
        && ring.device_secret.is_some()
    {
        fetch(ring, root, client, owner)?;
    }
    let mut pending = false;
    let mut warnings = Vec::new();
    for d in &devices {
        match revocation_state(ring, root, owner, d) {
            Some(RevocationState::Pending) => pending = true,
            Some(RevocationState::Unverified) => warnings.push(d.device_id.clone()),
            _ => {}
        }
    }
    if pending {
        let recovery = ring
            .recovery_recipient
            .ok_or(KeyError::RecoveryRecipientMissing)?;
        let version = ring.max().checked_add(1).ok_or(KeyError::Missing)?;
        rotate_with_entropy(
            ring,
            root,
            client,
            owner,
            recovery,
            (version, devices),
            fill,
        )?;
    }
    Ok(warnings)
}

/// One rotation attempt to `version`; on a concurrent winner its AMK is
/// adopted. Public for tests of that race.
#[cfg(target_os = "linux")]
pub fn rotate_to<E: Exchange>(
    ring: &mut Ring,
    root: &[u8; 32],
    client: &mut Client<E>,
    owner: [u8; 16],
    recovery: ([u8; 16], [u8; 32]),
    version: u32,
) -> Result<Rotation, KeyError> {
    let devices = client.devices()?;
    rotate_listed(ring, root, client, owner, recovery, version, devices)
}

#[cfg(target_os = "linux")]
fn rotate_listed<E: Exchange>(
    ring: &mut Ring,
    root: &[u8; 32],
    client: &mut Client<E>,
    owner: [u8; 16],
    recovery: ([u8; 16], [u8; 32]),
    version: u32,
    devices: Vec<DeviceInfo>,
) -> Result<Rotation, KeyError> {
    rotate_with_entropy(
        ring,
        root,
        client,
        owner,
        recovery,
        (version, devices),
        &mut privatale_core::os_fill,
    )
}

pub(crate) fn rotate_with_entropy<E: Exchange>(
    ring: &mut Ring,
    root: &[u8; 32],
    client: &mut Client<E>,
    owner: [u8; 16],
    (recovery_id, recovery_key): ([u8; 16], [u8; 32]),
    (version, devices): (u32, Vec<DeviceInfo>),
    fill: &mut privatale_core::EntropySource<'_>,
) -> Result<Rotation, KeyError> {
    // Every envelope of `version` is sealed with the AMK of `version - 1`.
    if ring.device_secret.is_none() || version != ring.max() + 1 {
        return Err(KeyError::Missing);
    }
    let previous = Zeroizing::new(*ring.get(root, version - 1).ok_or(KeyError::Missing)?);
    let mut amk = Zeroizing::new([0u8; 32]);
    fill(amk.as_mut()).map_err(|_| KeyError::Crypto)?;
    let mut envelopes = Vec::new();
    let mut skipped = 0;
    let mut seal = |id: [u8; 16], recipient: [u8; 16], pk: &[u8; 32]| {
        amk_v1::chained_device_seal_with_entropy(
            &context(owner, id, version),
            &recipient,
            pk,
            &amk,
            &previous,
            fill,
        )
        .map_err(|_| KeyError::Crypto)
    };
    for d in devices {
        if d.status != "active" || d.self_revocation.is_some() {
            continue;
        }
        let device = parse_uuid(&d.device_id).map_err(|_| KeyError::Sync(SyncError::Protocol))?;
        let verified = match (&d.public_key, &d.key_proof, d.proof_key_version) {
            (Some(pk), Some(proof), Some(v)) => {
                let pk: Option<[u8; 32]> = b64_decode(pk).ok().and_then(|b| b.try_into().ok());
                let proof = b64_decode(proof).unwrap_or_default();
                pk.filter(|pk| {
                    ring.get(root, v).is_some_and(|amk| {
                        proof_matches(&key_proof(amk, v, owner, device, pk), &proof)
                    })
                })
            }
            _ => None,
        };
        let Some(pk) = verified else {
            skipped += 1;
            continue;
        };
        let id = envelope_id(owner, version, DEVICE, device);
        envelopes.push(Envelope {
            envelope_id: uuid_string(&id),
            key_version: version,
            recipient_type: "device".into(),
            recipient_id: uuid_string(&device),
            ciphertext: b64_encode(&seal(id, device, &pk)?),
        });
    }
    let devices = envelopes.len() as u32;
    let id = envelope_id(owner, version, RECOVERY, recovery_id);
    envelopes.push(Envelope {
        envelope_id: uuid_string(&id),
        key_version: version,
        recipient_type: "recovery".into(),
        recipient_id: uuid_string(&recovery_id),
        ciphertext: b64_encode(&seal(id, recovery_id, &recovery_key)?),
    });
    let stored = match client.put_envelopes(envelopes) {
        Ok(()) => true,
        Err(SyncError::Conflict) => false,
        Err(e) => return Err(e.into()),
    };
    // Adopt whatever is stored for `version`: ours, or the concurrent winner's
    // if it opens with the previous AMK.
    fetch(ring, root, client, owner)?;
    let got = ring.get(root, version).ok_or(KeyError::Missing)?;
    Ok(Rotation {
        key_version: version,
        devices,
        skipped,
        won: stored && *got == *amk,
    })
}

/// Open the later AMK versions a joining device gets through the recovery
/// key, each with the previous one (§6.1). KEY-03: a recovery envelope that
/// does not open with the previous version (planted without that AMK) ends
/// the chain; the device joins with the versions it verified, and items of a
/// later version are put aside like any it cannot verify.
pub fn join_chain(
    ring: &mut Ring,
    amk: &[u8; 32],
    owner: [u8; 16],
    envelopes: &[Envelope],
    recovery: [u8; 16],
    recovery_key: &[u8; 32],
) -> crate::Result<()> {
    match open_chain(
        ring,
        amk,
        owner,
        envelopes,
        RECOVERY,
        recovery,
        recovery_key,
    ) {
        Ok(_) | Err(KeyError::Crypto) => Ok(()),
        Err(_) => Err("E_SYNC_PROTOCOL"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_revocation_receipts_drive_only_authenticated_rotations() {
        use crate::sync_v1::client::Shared;
        let owner = [3; 16];
        let root = [5; 32];
        for (proof_key, expected) in [
            (Some([5; 32]), Some(RevocationState::Pending)),
            (Some([6; 32]), Some(RevocationState::Unverified)),
            (None, None),
        ] {
            let server = Shared::new();
            let device = |id: u8, token: &str| {
                server.0.lock().unwrap().issue_session(owner, token);
                Client::new(
                    server.clone(),
                    Zeroizing::new(token.to_owned()),
                    [id; 16],
                    owner,
                )
            };
            let mut departed = device(1, "a");
            let mut peer = device(2, "b");
            if let Some(k) = proof_key {
                departed.self_revoke(&k, 1).unwrap();
            } else {
                departed.account().unwrap();
                peer.revoke(departed.device()).unwrap();
            }
            let secret = [9; 32];
            register(&mut peer, owner, &secret, &root, 1).unwrap();
            let mut ring = Ring::new(&[], Some(secret));
            ring.recovery_recipient = Some(([4; 16], amk_v1::device_public_key(&[7; 32]).unwrap()));
            let list = peer.devices().unwrap();
            let revoked = list.iter().find(|d| d.status == "revoked").unwrap();
            assert!(revocation_state(&ring, &root, owner, revoked) == expected);
            if proof_key.is_none() {
                let mut legacy = revoked.clone();
                legacy.revoked_by_other = false;
                assert!(
                    revocation_state(&ring, &root, owner, &legacy)
                        == Some(RevocationState::Unverified)
                );
            }
            if proof_key == Some(root) {
                let recipient = ring.recovery_recipient.take();
                assert!(matches!(
                    reconcile_self_revocations(&mut ring, &root, &mut peer, owner),
                    Err(KeyError::RecoveryRecipientMissing)
                ));
                assert_eq!(ring.max(), 1);
                ring.recovery_recipient = recipient;
            }
            for _ in 0..2 {
                let notices =
                    reconcile_self_revocations(&mut ring, &root, &mut peer, owner).unwrap();
                if proof_key == Some(root) {
                    assert!(notices.is_empty());
                    assert_eq!(ring.max(), 2);
                    assert!(
                        revocation_state(&ring, &root, owner, revoked)
                            == Some(RevocationState::Completed)
                    );
                } else if proof_key.is_none() {
                    assert!(notices.is_empty());
                    assert_eq!(ring.max(), 1);
                } else {
                    assert_eq!(notices.as_slice(), std::slice::from_ref(&revoked.device_id));
                    assert_eq!(ring.max(), 1);
                }
            }
        }
    }

    #[test]
    fn envelope_ids_are_deterministic_uuid_v8_and_bound_to_every_input() {
        let a = envelope_id([1; 16], 2, DEVICE, [3; 16]);
        assert_eq!(a, envelope_id([1; 16], 2, DEVICE, [3; 16]));
        assert_eq!(a[6] >> 4, 8);
        assert_eq!(a[8] >> 6, 2);
        for other in [
            envelope_id([2; 16], 2, DEVICE, [3; 16]),
            envelope_id([1; 16], 3, DEVICE, [3; 16]),
            envelope_id([1; 16], 2, RECOVERY, [3; 16]),
            envelope_id([1; 16], 2, DEVICE, [4; 16]),
        ] {
            assert_ne!(a, other);
        }
        assert!(parse_uuid(&uuid_string(&a)).is_ok());
    }

    #[test]
    fn key_proof_depends_on_the_amk_and_every_bound_field() {
        let p = key_proof(&[7; 32], 1, [1; 16], [2; 16], &[3; 32]);
        assert!(proof_matches(&p, &*p));
        for other in [
            key_proof(&[8; 32], 1, [1; 16], [2; 16], &[3; 32]),
            key_proof(&[7; 32], 2, [1; 16], [2; 16], &[3; 32]),
            key_proof(&[7; 32], 1, [9; 16], [2; 16], &[3; 32]),
            key_proof(&[7; 32], 1, [1; 16], [9; 16], &[3; 32]),
            key_proof(&[7; 32], 1, [1; 16], [2; 16], &[9; 32]),
        ] {
            assert!(!proof_matches(&p, &*other));
        }
        assert!(!proof_matches(&p, &p[..31]));
    }

    #[test]
    fn ring_seals_with_the_newest_version_and_keeps_older_ones() {
        let mut r = Ring::new(&[], None);
        assert_eq!(r.current(&[1; 32]), (&[1; 32], 1));
        r.insert(3, &[3; 32]);
        r.insert(2, &[2; 32]);
        r.insert(3, &[9; 32]);
        assert!(r.changed);
        assert_eq!(r.current(&[1; 32]), (&[3; 32], 3));
        assert_eq!(r.get(&[1; 32], 1), Some(&[1; 32]));
        assert_eq!(r.get(&[1; 32], 2), Some(&[2; 32]));
        assert_eq!(r.get(&[1; 32], 4), None);
        assert_eq!(r.export(), vec![(2, [2; 32]), (3, [3; 32])]);
        r.insert(1, &[5; 32]);
        assert_eq!(r.get(&[1; 32], 1), Some(&[1; 32]), "version 1 is the root");
    }
}
