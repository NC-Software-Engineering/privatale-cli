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
//! Platform-owned identity for a journal without an account. The caller
//! protects the AMK and separately retains the local owner, device and store IDs.
use super::{Error, Store, SyncStore};
use crate::{amk_v1, documents::Budget};
use std::path::Path;
use zeroize::Zeroizing;

pub struct LocalProfileIdentity {
    pub owner: [u8; 16],
    pub device: [u8; 16],
    pub store_id: [u8; 16],
}

/// Preserve the original Linux journal KDF domain across platforms.
pub fn journal_db_key(amk: &[u8; 32], owner: &[u8; 16], store: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let mut info = b"privatale/linux/sqlcipher/key/v1\0".to_vec();
    info.extend(owner);
    info.extend(store);
    amk_v1::hkdf_key(amk, None, &info)
}

impl LocalProfileIdentity {
    pub fn create(
        &self,
        directory: &Path,
        amk: &[u8; 32],
        marker: [u8; 32],
        budget: Budget,
    ) -> Result<SyncStore, Error> {
        let key = journal_db_key(amk, &self.owner, &self.store_id);
        Self::offline(
            Store::create(directory, &key, self.owner, self.device, marker, budget)?,
            &key,
            amk,
        )
    }

    pub fn open(
        &self,
        directory: &Path,
        amk: &[u8; 32],
        marker: [u8; 32],
        budget: Budget,
    ) -> Result<SyncStore, Error> {
        let key = journal_db_key(amk, &self.owner, &self.store_id);
        Self::offline(
            Store::open(directory, &key, self.owner, self.device, marker, budget)?,
            &key,
            amk,
        )
    }

    fn offline(store: Store, key: &[u8; 32], amk: &[u8; 32]) -> Result<SyncStore, Error> {
        store.protect_memory()?;
        let mut store = SyncStore::new(store)?;
        if !store.keep_local()? {
            return Err(Error::WrongOwner);
        }
        store.migrate_journal(key, amk)?;
        store.finish_profile_open()?;
        Ok(store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reopen_requires_original_identity_and_keystore_secret() {
        let id = LocalProfileIdentity {
            owner: [1; 16],
            device: [2; 16],
            store_id: [3; 16],
        };
        let budget = Budget {
            encoded_bytes: 1_000_000,
            text_bytes: 100_000,
        };
        let mut suffix = [0; 16];
        getrandom::fill(&mut suffix).unwrap();
        let root =
            std::env::temp_dir().join(format!("pt-profile-{:x}", u128::from_le_bytes(suffix)));
        let key = [4; 32];
        let marker = [5; 32];
        drop(id.create(&root, &key, marker, budget).unwrap());
        assert!(id.open(&root, &key, marker, budget).unwrap().is_local());
        assert!(id.open(&root, &[6; 32], marker, budget).is_err());
        assert!(matches!(
            id.open(&root, &key, [7; 32], budget),
            Err(Error::RestoreRequired)
        ));
        let other = LocalProfileIdentity {
            device: [8; 16],
            ..id
        };
        assert!(matches!(
            other.open(&root, &key, marker, budget),
            Err(Error::RestoreRequired)
        ));
        std::fs::remove_dir_all(root).unwrap();
    }
}
