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
//! P1 cryptography profiles and experimental P2 document and Linux storage modules.
//! The P2 disk format is experimental.

/// Host entropy port. Fill the entire buffer with fresh cryptographic randomness
/// or return EntropyUnavailable, including after a partial write. Browser hosts
/// must use Web Crypto. No operation retries with a deterministic source.
pub type EntropySource<'a> = dyn FnMut(&mut [u8]) -> Result<(), sync_item_v1::Error> + 'a;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn os_fill(bytes: &mut [u8]) -> Result<(), sync_item_v1::Error> {
    ports::EntropySource::fill(&mut ports::OsEntropy, bytes)
}

pub mod amk_v1;
#[cfg(feature = "documents")]
pub mod backup_v1;
pub mod blob_v1;
#[cfg(feature = "documents")]
pub mod documents;
pub mod envelope;
#[cfg(feature = "documents")]
pub mod export_json;
pub mod format_v1;
pub mod framing;
pub mod keys;
#[cfg(target_os = "linux")]
pub mod linux_crypto;
#[cfg(feature = "documents")]
pub mod markdown;
#[cfg(all(
    feature = "native-store",
    any(target_os = "linux", target_os = "android")
))]
pub mod native_store;
#[cfg(feature = "documents")]
pub mod operations;
pub mod ports;
#[cfg(feature = "documents")]
pub mod record;
#[cfg(feature = "documents")]
pub mod recovery_v1;
#[cfg(feature = "documents")]
pub mod references;
pub mod stream_v1;
pub mod sync_item_v1;
#[cfg(feature = "documents")]
pub mod web_store;

/// Padmé: E = floor(log2(L)), S = floor(log2(E)) + 1;
/// Round up to a multiple of 2^(E-S), with a minimum of 256 bytes.
/// SHA-256 of public bytes (blob upload integrity, envelope ids). Not a key
/// derivation or authentication primitive.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}

/// [`sha256`] over a stream of public bytes (a media blob's ciphertext, which
/// is too large to hold at once).
#[derive(Clone, Default)]
pub struct Sha256Stream(sha2::Sha256);

impl Sha256Stream {
    pub fn update(&mut self, data: &[u8]) {
        sha2::Digest::update(&mut self.0, data);
    }
    pub fn finish(self) -> [u8; 32] {
        sha2::Digest::finalize(self.0).into()
    }
}

/// Uses integer arithmetic. None indicates u64 overflow.
pub fn padded_len(length: u64) -> Option<u64> {
    let length = length.max(256);
    let exponent = 63 - length.leading_zeros();
    let significant_bits = 32 - exponent.leading_zeros();
    let mask = (1_u64 << (exponent - significant_bits)) - 1;
    length.checked_add(mask).map(|value| value & !mask)
}

/// Prototype WASM ABI. Zero indicates overflow.
#[unsafe(no_mangle)]
pub extern "C" fn prototype_padme_len(length: u64) -> u64 {
    padded_len(length).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_vectors() {
        for line in include_str!("../../../test-vectors/padme.csv")
            .lines()
            .skip(1)
        {
            let (input, expected) = line.split_once(',').unwrap();
            let input = input.parse().unwrap();
            let expected = if expected == "overflow" {
                None
            } else {
                Some(expected.parse().unwrap())
            };
            assert_eq!(padded_len(input), expected, "length {input}");
        }
    }

    #[test]
    fn monotonic_idempotent_and_never_shorter() {
        let mut previous = 256;
        for input in 0..100_000 {
            let padded = padded_len(input).unwrap();
            assert!(padded >= input && padded >= 256 && padded >= previous);
            assert_eq!(padded_len(padded), Some(padded));
            previous = padded;
        }
    }

    #[test]
    fn power_boundaries_and_overflow() {
        for bit in 8..64 {
            let power = 1_u64 << bit;
            assert_eq!(padded_len(power), Some(power));
            assert_eq!(padded_len(power - 1), Some(power));
            assert!(padded_len(power + 1).unwrap() > power);
        }
        // The largest representable aligned number. The next one overflows.
        let largest = !((1_u64 << 57) - 1);
        assert_eq!(padded_len(largest), Some(largest));
        assert_eq!(padded_len(largest + 1), None);
        assert_eq!(prototype_padme_len(u64::MAX), 0);
    }
}
