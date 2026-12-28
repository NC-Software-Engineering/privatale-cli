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
//! Host capabilities. Implementations keep transport credentials separate from
//! record data and never persist a partially filled random buffer.
use crate::sync_item_v1::Error as CryptoError;
use zeroize::Zeroizing;

#[cfg(feature = "documents")]
pub use crate::operations::store::{
    ApplyStore, Error as StoreError, Inbox, Outbox, RecordStore, ReplicationStore, Store,
};

pub trait EntropySource {
    /// Fill the entire buffer, or fail. The caller must discard it on failure.
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), CryptoError>;
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub struct OsEntropy;
#[cfg(any(target_os = "linux", target_os = "android"))]
impl EntropySource for OsEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), CryptoError> {
        getrandom::fill(bytes).map_err(|_| CryptoError::EntropyUnavailable)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockError;
pub trait Clock {
    fn unix_ms(&self) -> Result<u64, ClockError>;
}
#[cfg(target_os = "linux")]
pub struct SystemClock;
#[cfg(target_os = "linux")]
impl Clock for SystemClock {
    fn unix_ms(&self) -> Result<u64, ClockError> {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ClockError)?
            .as_millis()
            .try_into()
            .map_err(|_| ClockError)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyStoreError {
    Backend,
    Unlock,
    Wrap,
    Service(&'static str),
}

/// The host owns the protected allocation. Never return an unlocked copy.
pub trait SecureKeyStore {
    type Keys;
    fn protect_marker(&self, keys: &mut Self::Keys) -> Result<Vec<u8>, KeyStoreError>;
    fn unlock_into(&self, marker: &[u8], keys: &mut Self::Keys) -> Result<(), KeyStoreError>;
}

/// A rejected credential can be replaced only by the session owner.
/// A fixed token (Linux) requires explicit user reauthentication.
pub trait SessionProvider {
    fn bearer(&self) -> &str;
    fn refresh(&mut self) -> Result<(), SyncError>;
}

impl SessionProvider for Zeroizing<String> {
    fn bearer(&self) -> &str {
        self.as_str()
    }
    fn refresh(&mut self) -> Result<(), SyncError> {
        Err(SyncError::Unauthenticated)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncError {
    Unauthenticated,
    DeviceMismatch,
    DeviceRevoked,
    /// The session belongs to another account than the local profile.
    AccountMismatch,
    CursorExpired {
        min_seq: u64,
    },
    QuotaExceeded {
        used: u64,
        quota: u64,
    },
    BatchTooLarge,
    /// `413 envelope_limit`: storing the envelopes would exceed the owner's
    /// envelope limits (§6); retrying does not help.
    EnvelopeLimit,
    StreamLimit,
    InvalidRequest,
    NotFound,
    DocPurged,
    StaleEpoch,
    /// `409 cursor_ahead`: the server knows less than this device (restored
    /// from a backup?); pulling on would skip what it assigns next.
    CursorAhead,
    /// `blobRef` names no committed, unreferenced blob of this owner.
    BlobMissing,
    /// `blob_mismatch`: the uploaded chunks do not match the manifest.
    BlobMismatch,
    /// `410 blob_deleted`: a media blob that a client deleted (final, §7).
    BlobDeleted,
    Conflict,
    /// Connection failure, `429` or `5xx`: safe to retry with backoff.
    Transient,
    /// No connection to the remote service. Scheduled work waits for connectivity.
    Offline,
    /// The TLS handshake failed (wrong CA, bad certificate): retrying does
    /// not help, the configuration must change.
    Tls,
    /// The server broke the contract (malformed or inconsistent response).
    Protocol,
}

/// One HTTP-shaped request/response exchange. Implementations never log the
/// bearer token or bodies.
pub trait SyncTransport {
    fn send(
        &mut self,
        method: &str,
        target: &str,
        bearer: &str,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), SyncError>;
    /// Like [`SyncTransport::send`] with an `application/octet-stream` body (blob
    /// chunks, §7). Transports without content types reuse `send`.
    fn send_octets(
        &mut self,
        method: &str,
        target: &str,
        bearer: &str,
        body: &[u8],
    ) -> Result<(u16, Vec<u8>), SyncError> {
        self.send(method, target, bearer, Some(body))
    }
}

/// Only commit a new identifier after every byte has been supplied.
/// Retain the Linux rejection of all-zero identifiers before setting UUID bits.
pub fn new_id(source: &mut impl EntropySource) -> Result<[u8; 16], CryptoError> {
    let mut id = [0; 16];
    source.fill(&mut id)?;
    if id == [0; 16] {
        return Err(CryptoError::EntropyUnavailable);
    }
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct Memory(RefCell<Option<Zeroizing<[u8; 64]>>>);
    impl Clock for Memory {
        fn unix_ms(&self) -> Result<u64, ClockError> {
            Ok(1234)
        }
    }
    impl SecureKeyStore for Memory {
        type Keys = Zeroizing<[u8; 64]>;
        fn protect_marker(&self, keys: &mut Self::Keys) -> Result<Vec<u8>, KeyStoreError> {
            self.0.replace(Some(keys.clone()));
            Ok(Vec::new())
        }
        fn unlock_into(&self, _: &[u8], keys: &mut Self::Keys) -> Result<(), KeyStoreError> {
            keys.copy_from_slice(
                self.0
                    .borrow()
                    .as_ref()
                    .ok_or(KeyStoreError::Unlock)?
                    .as_slice(),
            );
            Ok(())
        }
    }
    impl EntropySource for Memory {
        fn fill(&mut self, bytes: &mut [u8]) -> Result<(), CryptoError> {
            bytes[0] = 1;
            Err(CryptoError::EntropyUnavailable)
        }
    }
    #[test]
    fn memory_ports_preserve_failure_and_key_ownership() {
        let mut host = Memory(RefCell::new(None));
        let mut keys = Zeroizing::new([2; 64]);
        assert_eq!(host.unix_ms(), Ok(1234));
        assert_eq!(host.unlock_into(&[], &mut keys), Err(KeyStoreError::Unlock));
        assert_eq!(new_id(&mut host), Err(CryptoError::EntropyUnavailable));
        assert!(host.0.borrow().is_none());
        host.protect_marker(&mut keys).unwrap();
        keys.fill(0);
        host.unlock_into(&[], &mut keys).unwrap();
        assert_eq!(*keys, [2; 64]);
    }
}
