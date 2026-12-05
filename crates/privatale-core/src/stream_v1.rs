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
//! Owner-scoped stream identity and key separation. Main retains v1 crypto.
use crate::amk_v1::hkdf_key;
use zeroize::Zeroizing;

/// Modules using the synthetic test-record codec, in stable iteration order.
pub const TEST_MODULES: &[&str] = &["test-record", "test-record-2", "test-record-3"];

/// The journal uses the owner's existing v1 stream ID and encryption domain.
pub const JOURNAL: &str = "journal";
#[cfg(feature = "native-store")]
pub(crate) const JOURNAL_CODEC: ModuleCodec = ModuleCodec {
    header: b"PTT1\x00\x04\x00\x01\x00\x01",
    accepts_legacy: true,
};

pub const CONTACTS: &str = "contacts";
pub const TAGS: &str = "tags";
pub const FINANCE: &str = "finance";

/// Module rule descriptors apply to every version of the logical field.
#[derive(Clone, Copy, Default)]
pub struct FieldDescriptor {
    pub sensitive: bool,
}

#[derive(Clone, Copy, Default)]
pub struct ModuleFields {
    pub contact_name: FieldDescriptor,
    pub email: FieldDescriptor,
    pub phone: FieldDescriptor,
    pub account_name: FieldDescriptor,
    pub amount: FieldDescriptor,
}

/// Field policy for the current contacts and finance codec rules (revision 2).
pub const MODULE_FIELDS: ModuleFields = {
    let public = FieldDescriptor { sensitive: false };
    ModuleFields {
        contact_name: public,
        email: public,
        phone: public,
        account_name: public,
        amount: public,
    }
};

impl FieldDescriptor {
    pub fn visible(self, include_sensitive: bool) -> bool {
        !self.sensitive || include_sensitive
    }
}

// PTT1 followed by type, schema and rules (network byte order).
pub(crate) const TEST_RECORD_HEADER: &[u8; 10] = b"PTT1\x00\x01\x00\x01\x00\x01";
pub(crate) const FINANCE_HEADER: &[u8; 10] = b"PTT1\x00\x02\x00\x01\x00\x02";

pub(crate) const CONTACTS_HEADER: &[u8; 10] = b"PTT1\x00\x03\x00\x01\x00\x02";

// Builds without local storage enumerate module labels but do not parse envelopes.
#[cfg_attr(not(feature = "native-store"), allow(dead_code))]
pub(crate) struct ModuleCodec {
    pub header: &'static [u8; 10],
    pub accepts_legacy: bool,
}

pub(crate) fn codecs() -> impl Iterator<Item = (&'static str, ModuleCodec)> {
    TEST_MODULES
        .iter()
        .map(|&label| {
            (
                label,
                ModuleCodec {
                    header: TEST_RECORD_HEADER,
                    accepts_legacy: true,
                },
            )
        })
        .chain([
            (
                TAGS,
                ModuleCodec {
                    header: b"PTT1\x00\x05\x00\x01\x00\x01",
                    accepts_legacy: false,
                },
            ),
            (
                FINANCE,
                ModuleCodec {
                    header: FINANCE_HEADER,
                    accepts_legacy: false,
                },
            ),
            (
                CONTACTS,
                ModuleCodec {
                    header: CONTACTS_HEADER,
                    accepts_legacy: false,
                },
            ),
        ])
}

pub fn modules() -> impl Iterator<Item = &'static str> {
    codecs().map(|(label, _)| label)
}

/// All addressable document streams, including the owner's main journal.
pub fn document_modules() -> impl Iterator<Item = &'static str> {
    std::iter::once(JOURNAL).chain(modules())
}

/// Stable across rotations: always supply version one of the account master key.
pub fn module_id(first_amk: &[u8; 32], owner: &[u8; 16], label: &str) -> [u8; 16] {
    if label == JOURNAL {
        return *owner;
    }
    let info = [
        b"privatale/stream-id/v1\0".as_slice(),
        owner,
        label.as_bytes(),
    ]
    .concat();
    let raw = hkdf_key(first_amk, None, &info);
    let mut id = [0; 16];
    id.copy_from_slice(&raw[..16]);
    id[6] = (id[6] & 15) | 0x80;
    id[8] = (id[8] & 63) | 0x80;
    id
}

/// Key input for existing item encryption at a particular AMK version.
pub fn item_base(amk: &[u8; 32], owner: &[u8; 16], stream: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    if owner == stream {
        return Zeroizing::new(*amk);
    }
    hkdf_key(
        amk,
        None,
        &[b"privatale/stream-key/v1\0".as_slice(), owner, stream].concat(),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_hkdf_sha256_vector() {
        let owner = core::array::from_fn(|i| i as u8);
        let amk = core::array::from_fn(|i| 64 + i as u8);
        let id = module_id(&amk, &owner, "tasks");
        assert_eq!(
            id,
            [
                54, 209, 63, 84, 154, 167, 138, 248, 147, 251, 9, 138, 57, 49, 243, 173
            ]
        );
        let key = item_base(&amk, &owner, &id);
        assert_eq!(
            *key,
            [
                146, 18, 12, 204, 74, 89, 145, 171, 100, 232, 243, 117, 145, 88, 165, 111, 201,
                154, 246, 179, 217, 194, 178, 152, 142, 253, 32, 88, 41, 206, 110, 148
            ]
        );
        assert_ne!(id, owner);
        assert_ne!(*key, amk);
        assert_ne!(module_id(&amk, &[7; 16], "tasks"), id);
        assert_ne!(*item_base(&amk, &[7; 16], &id), *key);
    }
    #[test]
    fn main_compatible_and_modules_separate() {
        let owner = [1; 16];
        let amk = [2; 32];
        let a = module_id(&amk, &owner, "a");
        let b = module_id(&amk, &owner, "b");
        assert_ne!(a, b);
        assert_eq!(a[6] >> 4, 8);
        assert_eq!(a[8] >> 6, 2);
        assert_eq!(*item_base(&amk, &owner, &owner), amk);
        assert_ne!(*item_base(&amk, &owner, &a), *item_base(&amk, &owner, &b));
        assert_ne!(
            *item_base(&amk, &owner, &a),
            *item_base(&[3; 32], &owner, &a)
        );
    }
}
