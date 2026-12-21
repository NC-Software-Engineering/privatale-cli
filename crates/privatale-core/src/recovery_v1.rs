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
//! Versioned backup key derivation from a recovery code and its public identifier.
use crate::{amk_v1, sync_item_v1::Error};
use zeroize::Zeroizing;

/// The writer retains only the recipient public key and the authentication PSK.
/// Neither is a substitute for the recovery code when decrypting a backup.
pub struct BackupWriterKeys {
    pub recipient: [u8; 32],
    pub psk: Zeroizing<[u8; 32]>,
}

/// Stable public backup identifier for the same offline recovery code, even
/// when the original vault is unavailable.
pub fn offline_code_id(code: &[u8; 32]) -> [u8; 16] {
    let material = amk_v1::hkdf_key(code, None, b"privatale/backup/v1/offline-code-id");
    material[..16].try_into().expect("first 16 bytes")
}

/// Derivation is independent of profile owner so a backup can be opened standalone.
pub fn recipient_secret(code: &[u8; 32], code_id: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    amk_v1::hkdf_key(code, Some(code_id), b"privatale/backup/v1/recipient")
}

pub fn writer_keys(code: &[u8; 32], code_id: &[u8; 16]) -> Result<BackupWriterKeys, Error> {
    Ok(BackupWriterKeys {
        recipient: amk_v1::device_public_key(&recipient_secret(code, code_id))?,
        psk: amk_v1::hkdf_key(code, Some(code_id), b"privatale/backup/v1/psk"),
    })
}

/// A local recovery envelope is bound to the original owner and store, not to
/// a device identity (which changes during restore).
fn profile_context(owner: [u8; 16], store: [u8; 16]) -> amk_v1::Context {
    amk_v1::Context {
        owner_id: owner,
        envelope_id: store,
        format_version: 1,
        amk_version: 1,
    }
}

fn profile_secret(code: &[u8; 32], owner: [u8; 16], store: [u8; 16]) -> Zeroizing<[u8; 32]> {
    let mut info = b"privatale/profile-recovery/v1/recipient\0".to_vec();
    info.extend(owner);
    info.extend(store);
    amk_v1::hkdf_key(code, None, &info)
}

#[cfg(target_os = "linux")]
pub fn seal_profile_amk(
    code: &[u8; 32],
    owner: [u8; 16],
    store: [u8; 16],
    amk: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    seal_profile_amk_with_entropy(code, owner, store, amk, &mut crate::os_fill)
}

pub fn seal_profile_amk_with_entropy(
    code: &[u8; 32],
    owner: [u8; 16],
    store: [u8; 16],
    amk: &[u8; 32],
    fill: &mut crate::EntropySource<'_>,
) -> Result<Vec<u8>, Error> {
    let pk = amk_v1::device_public_key(&profile_secret(code, owner, store))?;
    amk_v1::device_seal_with_entropy(&profile_context(owner, store), &store, &pk, amk, fill)
}

pub fn open_profile_amk(
    code: &[u8; 32],
    owner: [u8; 16],
    store: [u8; 16],
    frame: &[u8],
) -> Result<Zeroizing<[u8; 32]>, Error> {
    amk_v1::device_open(
        &profile_context(owner, store),
        &store,
        &profile_secret(code, owner, store),
        frame,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_envelope_rejects_substitution() {
        let (code, owner, store, amk) = ([1; 32], [2; 16], [3; 16], [4; 32]);
        assert_eq!(
            seal_profile_amk_with_entropy(&code, owner, store, &amk, &mut |buf| {
                buf[0] = 1;
                Err(Error::EntropyUnavailable)
            }),
            Err(Error::EntropyUnavailable)
        );
        let mut frame = seal_profile_amk_with_entropy(&code, owner, store, &amk, &mut |buf| {
            buf.fill(5);
            Ok(())
        })
        .unwrap();
        assert!(!frame.windows(amk.len()).any(|window| window == amk));
        assert!(*open_profile_amk(&code, owner, store, &frame).unwrap() == amk);
        for (c, o, s) in [
            ([9; 32], owner, store),
            (code, [8; 16], store),
            (code, owner, [7; 16]),
        ] {
            assert!(open_profile_amk(&c, o, s, &frame).is_err());
        }
        *frame.last_mut().unwrap() ^= 1;
        assert!(open_profile_amk(&code, owner, store, &frame).is_err());
    }

    #[test]
    fn backup_writer_keys_separate_purposes_and_code_ids() {
        let code = [11; 32];
        let id = [22; 16];
        let keys = writer_keys(&code, &id).unwrap();
        assert_ne!(offline_code_id(&code), offline_code_id(&[12; 32]));
        assert_eq!(
            keys.recipient,
            amk_v1::device_public_key(&recipient_secret(&code, &id)).unwrap()
        );
        assert!(*keys.psk != *recipient_secret(&code, &id));
        for (code, id) in [(code, [23; 16]), ([12; 32], id)] {
            let other = writer_keys(&code, &id).unwrap();
            assert!(other.recipient != keys.recipient && *other.psk != *keys.psk);
        }
    }
}
