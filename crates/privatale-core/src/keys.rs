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
//! Temporary HKDF profile for the synthetic P1 prototype.
//! This helper derives prototype keys from a caller-provided AMK.
//! The planned client uses a random 32-byte AMK. The caller supplies it here.
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Exact info bytes: NUL-terminated ASCII domain, docId (16 bytes) and keyVersion (u32 LE).
/// Derivation uses the inputs as supplied, without normalization, salt, ownerId or itemId.
pub fn document_key_info(doc_id: &[u8; 16], key_version: u32) -> Vec<u8> {
    let mut info = b"privatale-prototype/document-key/HKDF-SHA256/v0\0".to_vec();
    info.extend_from_slice(doc_id);
    info.extend_from_slice(&key_version.to_le_bytes());
    info
}

/// HKDF-SHA-256 extract and expand with no salt and a 32-byte output.
/// The version labels the supplied AMK. The caller loads the appropriate key.
/// Drop clears the output. The caller owns the input AMK. This does not establish
/// erasure of temporary HKDF/HMAC copies, registers or WASM memory.
pub fn derive_document_key(
    amk: &[u8; 32],
    doc_id: &[u8; 16],
    key_version: u32,
) -> Zeroizing<[u8; 32]> {
    let info = document_key_info(doc_id, key_version);
    let mut output = Zeroizing::new([0_u8; 32]);
    Hkdf::<Sha256>::new(None, amk)
        .expand(&info, output.as_mut())
        .expect("32-byte output is below HKDF-SHA-256's fixed 8160-byte limit");
    output
}
