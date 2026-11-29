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
//! Temporary P1 format for synthetic data.
//! `PTP0` | u64 little-endian length | payload | zero-filled Padmé padding.
//! The AEAD layer must verify the tag before decoding.

use crate::padded_len;

const MAGIC: &[u8; 4] = b"PTP0";
const HEADER_LEN: usize = 12;
/// Prototype resource limit. Product and media quotas are separate.
pub const MAX_PAYLOAD_LEN: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    TooLarge,
    InvalidHeader,
    InvalidLength,
    InvalidPadding,
}

/// Serialize bytes, including the header in the padded length.
/// Use this unencrypted format only with synthetic journal data.
pub fn encode(payload: &[u8]) -> Result<Vec<u8>, FrameError> {
    if payload.len() > MAX_PAYLOAD_LEN {
        return Err(FrameError::TooLarge);
    }
    // The limit above keeps the length representable on both supported targets.
    let end = HEADER_LEN + payload.len();
    let size = padded_len(end as u64).ok_or(FrameError::TooLarge)? as usize;
    let mut frame = vec![0; size];
    frame[..4].copy_from_slice(MAGIC);
    frame[4..HEADER_LEN].copy_from_slice(&(payload.len() as u64).to_le_bytes());
    frame[HEADER_LEN..end].copy_from_slice(payload);
    Ok(frame)
}

/// Decode without allocation and return a borrowed slice after all checks pass.
/// Payload integrity and authenticity require a separate authentication step.
pub fn decode(frame: &[u8]) -> Result<&[u8], FrameError> {
    let max_frame = padded_len((HEADER_LEN + MAX_PAYLOAD_LEN) as u64).unwrap() as usize;
    if frame.len() > max_frame {
        return Err(FrameError::TooLarge);
    }
    if frame.len() < HEADER_LEN || &frame[..4] != MAGIC {
        return Err(FrameError::InvalidHeader);
    }
    let length = u64::from_le_bytes(frame[4..HEADER_LEN].try_into().unwrap());
    // Check the length before converting to usize, including on 32-bit WASM.
    if length > MAX_PAYLOAD_LEN as u64 {
        return Err(FrameError::TooLarge);
    }
    let end = HEADER_LEN + length as usize;
    let expected = padded_len(end as u64).ok_or(FrameError::TooLarge)? as usize;
    if frame.len() != expected {
        return Err(FrameError::InvalidLength);
    }
    if frame[end..].iter().any(|byte| *byte != 0) {
        return Err(FrameError::InvalidPadding);
    }
    Ok(&frame[HEADER_LEN..end])
}
