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

//! Account-wide minimum readable/writable format. Only an incompatible migration
//! raises the floor; legacy accounts without a record use zero.
use crate::amk_v1::hkdf_key;
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};

pub const TYPED_JOURNAL: u32 = 1;
pub const JOURNAL_DATES: u32 = 2;
pub const JOURNAL_TREE: u32 = 3;
pub const TAG_REFERENCES: u32 = JOURNAL_TREE + 1;
pub const CONTACT_LINKS: u32 = TAG_REFERENCES + 1;
pub const SUPPORTED: u32 = CONTACT_LINKS;
pub const RECORD_BYTES: usize = 24 + 4 + 16;

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidRecord;

fn cipher(
    amk: &[u8; 32],
    owner: &[u8; 16],
    version: u32,
) -> Result<(XChaCha20Poly1305, Vec<u8>), InvalidRecord> {
    if version == 0 {
        return Err(InvalidRecord);
    }
    let mut context = b"privatale/account-format/v1\0".to_vec();
    context.extend(owner);
    context.extend(version.to_le_bytes());
    let key = hkdf_key(amk, None, &context);
    Ok((XChaCha20Poly1305::new((&*key).into()), context))
}

pub fn seal(
    amk: &[u8; 32],
    owner: &[u8; 16],
    version: u32,
    minimum: u32,
    nonce: &[u8; 24],
) -> Result<Vec<u8>, InvalidRecord> {
    let (cipher, aad) = cipher(amk, owner, version)?;
    let encrypted = cipher
        .encrypt(
            nonce.into(),
            Payload {
                msg: &minimum.to_le_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| InvalidRecord)?;
    let mut record = nonce.to_vec();
    record.extend(encrypted);
    Ok(record)
}
pub fn open(
    amk: &[u8; 32],
    owner: &[u8; 16],
    version: u32,
    record: &[u8],
) -> Result<u32, InvalidRecord> {
    if record.len() != RECORD_BYTES {
        return Err(InvalidRecord);
    }
    let (cipher, aad) = cipher(amk, owner, version)?;
    let nonce: &[u8; 24] = record[..24].try_into().map_err(|_| InvalidRecord)?;
    let plain = cipher
        .decrypt(
            nonce.into(),
            Payload {
                msg: &record[24..],
                aad: &aad,
            },
        )
        .map_err(|_| InvalidRecord)?;
    Ok(u32::from_le_bytes(
        plain.try_into().map_err(|_| InvalidRecord)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn floor_authenticates_the_account_key_version_and_entire_payload() {
        let key = [3; 32];
        let owner = [1; 16];
        let nonce = [5; 24];
        let mut frame = seal(&key, &owner, 2, u32::MAX, &nonce).unwrap();
        assert_eq!(frame.len(), RECORD_BYTES);
        assert_eq!(open(&key, &owner, 2, &frame), Ok(u32::MAX));
        assert_eq!(open(&key, &[4; 16], 2, &frame), Err(InvalidRecord));
        assert_eq!(open(&key, &owner, 1, &frame), Err(InvalidRecord));
        assert_eq!(open(&[4; 32], &owner, 2, &frame), Err(InvalidRecord));
        frame[24] ^= 1;
        assert_eq!(open(&key, &owner, 2, &frame), Err(InvalidRecord));
        assert_eq!(open(&key, &owner, 2, &frame[..43]), Err(InvalidRecord));
    }
}
