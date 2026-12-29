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
//! The shared operations layer.
//!
//! `docs/architecture/core-operations-v1.md` is the contract. A host (the
//! Linux agent, the browser binding) turns a request of its carrier into one
//! call here and serializes what the call returns. The rules of an operation
//! live here: its checks, their order and the error code of each.
//!
//! An operation reaches the data through [`store::Store`] and the clock and
//! the random source through [`Host`]. It opens no file and no connection.
use crate::documents::DocumentId;

pub mod account;
pub mod backup;
pub mod contacts;
pub mod events;
pub mod export;
pub mod finance;
pub mod journal;
pub mod migration;
pub mod release;
pub mod store;
pub mod tags;

/// Version of the CLI agent protocol. The Worker API is versioned independently.
pub const VERSION: u32 = 1;

/// One error code of the contract, such as `E_NOT_FOUND`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Code(&'static str);

impl Code {
    pub const CONFLICT: Self = Self("E_CONFLICT");
    pub const CURRENCY: Self = Self("E_CURRENCY");
    pub const FINANCE: Self = Self("E_FINANCE");
    pub const MODULE_REQUIRED: Self = Self("E_MODULE_REQUIRED");
    pub const MONEY: Self = Self("E_MONEY");
    pub const DATE: Self = Self("E_DATE");
    pub const DELETED: Self = Self("E_DELETED");
    pub const DOCUMENT: Self = Self("E_DOCUMENT");
    pub const ENCRYPTED_ONLY: Self = Self("E_ENCRYPTED_ONLY");
    pub const FIND_MATCH: Self = Self("E_FIND_MATCH");
    pub const FORGET_UNSEEN: Self = Self("E_FORGET_UNSEEN");
    pub const ID: Self = Self("E_ID");
    pub const MIGRATION_BACKUP: Self = Self("E_MIGRATION_BACKUP");
    pub const NOT_DELETED: Self = Self("E_NOT_DELETED");
    pub const NOT_FOUND: Self = Self("E_NOT_FOUND");
    pub const PARENT_CYCLE: Self = Self("E_PARENT_CYCLE");
    pub const PROTOCOL: Self = Self("E_PROTOCOL");
    pub const PURGED: Self = Self("E_PURGED");
    pub const PURGE_UNSEEN: Self = Self("E_PURGE_UNSEEN");
    pub const QUERY: Self = Self("E_QUERY");
    pub const RELOCK: Self = Self("E_RELOCK");
    pub const REVIEW: Self = Self("E_REVIEW");
    pub const STALE_REVISION: Self = Self("E_STALE_REVISION");
    pub const STORE: Self = Self("E_STORE");
    pub const TRASH_ENTRY_REVIEW_REQUIRED: Self = Self("E_TRASH_ENTRY_REVIEW_REQUIRED");
    pub const TRASH_REVIEW_REQUIRED: Self = Self("E_TRASH_REVIEW_REQUIRED");
    pub const USAGE: Self = Self("E_USAGE");

    pub const QUEUE_FULL: Self = Self("E_QUEUE_FULL");
    pub const TAG_CYCLE: Self = Self("E_TAG_CYCLE");
    pub const TAG_NAME_TAKEN: Self = Self("E_TAG_NAME_TAKEN");

    /// Every code that this layer itself returns. A host port can return
    /// others; they pass through unchanged.
    pub const OWN: [Self; 30] = [
        Self::CONFLICT,
        Self::CURRENCY,
        Self::FINANCE,
        Self::MODULE_REQUIRED,
        Self::MONEY,
        Self::DATE,
        Self::DELETED,
        Self::DOCUMENT,
        Self::ENCRYPTED_ONLY,
        Self::FIND_MATCH,
        Self::FORGET_UNSEEN,
        Self::ID,
        Self::MIGRATION_BACKUP,
        Self::NOT_DELETED,
        Self::NOT_FOUND,
        Self::PARENT_CYCLE,
        Self::PROTOCOL,
        Self::PURGED,
        Self::PURGE_UNSEEN,
        Self::QUERY,
        Self::RELOCK,
        Self::REVIEW,
        Self::STALE_REVISION,
        Self::STORE,
        Self::TRASH_ENTRY_REVIEW_REQUIRED,
        Self::TRASH_REVIEW_REQUIRED,
        Self::USAGE,
        Self::QUEUE_FULL,
        Self::TAG_CYCLE,
        Self::TAG_NAME_TAKEN,
    ];

    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

/// A code from the host's side of an operation (a port, a file, the clock).
impl From<&'static str> for Code {
    fn from(code: &'static str) -> Self {
        Self(code)
    }
}

impl From<Code> for &'static str {
    fn from(code: Code) -> Self {
        code.0
    }
}

impl core::fmt::Display for Code {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0)
    }
}

pub type Result<T> = core::result::Result<T, Code>;

/// The clock and the random source. A failure is an error of the operation;
/// there is no fallback value.
pub trait Host {
    /// Milliseconds since the Unix epoch.
    fn now_ms(&self) -> Result<u64>;
    /// A new random record ID.
    fn new_id(&self) -> Result<DocumentId>;
}

/// The account key that seals a local change, and its version.
#[derive(Clone, Copy)]
pub struct Key<'a> {
    pub amk: &'a [u8; 32],
    pub version: u32,
}

/// An ID of the contract: 32 lowercase hexadecimal characters, not all zero.
pub fn parse_id(text: &str) -> Result<DocumentId> {
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    if pairs.len() != 16 || !rest.is_empty() {
        return Err(Code::ID);
    }
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut id = [0; 16];
    for (out, [high, low]) in id.iter_mut().zip(pairs) {
        *out = digit(*high).ok_or(Code::ID)? << 4 | digit(*low).ok_or(Code::ID)?;
    }
    if id == [0; 16] {
        return Err(Code::ID);
    }
    Ok(id)
}

pub fn format_id(id: &[u8]) -> String {
    use core::fmt::Write;
    let mut text = String::with_capacity(id.len() * 2);
    for byte in id {
        write!(text, "{byte:02x}").expect("write to String");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_32_lowercase_hex_and_not_zero() {
        let text = "000102030405060708090a0b0c0d0e0f";
        let id = parse_id(text).unwrap();
        assert_eq!(id[15], 15);
        assert_eq!(format_id(&id), text);
        for bad in [
            "",
            "00000000000000000000000000000000",
            "000102030405060708090A0B0C0D0E0F",
            "000102030405060708090a0b0c0d0e0",
            "000102030405060708090a0b0c0d0e0f0",
            "000102030405060708090a0b0c0d0e0g",
            "+00102030405060708090a0b0c0d0e0f",
            "000102030405060708090a0b0c0d0e\u{e9}",
        ] {
            assert_eq!(parse_id(bad), Err(Code::ID), "{bad}");
        }
    }

    #[test]
    fn every_own_code_is_in_the_contract() {
        let contract = include_str!("../../../docs/architecture/core-operations-v1.md");
        let table = contract.split("## Error codes").nth(1).unwrap();
        for (i, code) in Code::OWN.iter().enumerate() {
            assert!(
                table.contains(&format!("| `{code}` |")),
                "{code} is not in the table of error codes"
            );
            assert!(!Code::OWN[..i].contains(code), "{code} is listed twice");
        }
    }
}
