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

//! Inline and blob-backed sync envelopes shared by both stores.
use super::{Error, MAX_LARGE_BODY, large_join, large_parts};
use crate::{blob_v1, sync_item_v1};
use zeroize::Zeroizing;
const HEADER: usize = 45;
/// Exact local length of a large item whose stream header says `padded`, or
/// None when it is outside the bounded profile.
fn large_len(padded: u64) -> Option<usize> {
    let max = blob_v1::sizes(MAX_LARGE_BODY as u64).ok()?.0;
    if padded > max {
        return None;
    }
    let n = padded.div_ceil(blob_v1::CHUNK as u64);
    usize::try_from(20 + HEADER as u64 + padded + 40 * n).ok()
}

/// Structural check of a stored ciphertext before it is queued.
pub(crate) fn well_formed(ciphertext: &[u8]) -> bool {
    if ciphertext.starts_with(b"PTI1") {
        return ciphertext.len() <= sync_item_v1::MAX_INLINE;
    }
    let Some((_, stream)) = large_parts(ciphertext) else {
        return false;
    };
    let padded = u64::from_le_bytes(stream[37..45].try_into().expect("header"));
    stream.starts_with(b"PTB1") && large_len(padded) == Some(ciphertext.len())
}

pub(crate) fn seal_item(
    amk: &[u8; 32],
    c: &sync_item_v1::Context,
    body: &[u8],
    fill: &mut crate::EntropySource<'_>,
) -> Result<Vec<u8>, Error> {
    match sync_item_v1::seal_with_entropy(amk, c, body, fill) {
        Ok(ct) if ct.len() <= sync_item_v1::MAX_INLINE => return Ok(ct),
        Ok(_) | Err(sync_item_v1::Error::TooLarge) => {}
        Err(sync_item_v1::Error::EntropyUnavailable) => return Err(Error::EntropyUnavailable),
        Err(_) => return Err(Error::Crypto),
    }
    if body.len() > MAX_LARGE_BODY || c.kind == sync_item_v1::Kind::Purge {
        return Err(Error::Crypto);
    }
    let mut blob_id = [0; 16];
    fill(&mut blob_id).map_err(|_| Error::EntropyUnavailable)?;
    let base = sync_item_v1::derive_document_key(amk, &c.doc_id, c.key_version)
        .map_err(|_| Error::Crypto)?;
    let context = blob_v1::Context::Sync {
        item: c.clone(),
        blob_id,
    };
    let mut enc = blob_v1::Encoder::new_with_entropy(context, &base, body.len() as u64, fill)
        .map_err(|_| Error::Crypto)?;
    let (_, count, _) = blob_v1::sizes(body.len() as u64).map_err(|_| Error::Crypto)?;
    let mut out = large_join(blob_id, &enc.header());
    let mut at = 0;
    for _ in 0..count {
        let n = enc.next_body_len().map_err(|_| Error::Crypto)?;
        out.extend(
            enc.next_with_entropy(&body[at..at + n], fill)
                .map_err(|_| Error::Crypto)?,
        );
        at += n;
    }
    enc.finish().map_err(|_| Error::Crypto)?;
    debug_assert!(well_formed(&out));
    Ok(out)
}

pub(crate) fn open_item(
    amk: &[u8; 32],
    c: &sync_item_v1::Context,
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    if ciphertext.starts_with(b"PTI1") {
        return sync_item_v1::open(amk, c, ciphertext).map_err(|_| Error::Crypto);
    }
    if !well_formed(ciphertext) {
        return Err(Error::Crypto);
    }
    let (blob_id, stream) = large_parts(ciphertext).ok_or(Error::Crypto)?;
    let base = sync_item_v1::derive_document_key(amk, &c.doc_id, c.key_version)
        .map_err(|_| Error::Crypto)?;
    let context = blob_v1::Context::Sync {
        item: c.clone(),
        blob_id,
    };
    let mut reader =
        blob_v1::Reader::new(context, &base, &stream[..HEADER]).map_err(|_| Error::Crypto)?;
    let padded = u64::from_le_bytes(stream[37..45].try_into().expect("header")) as usize;
    let mut body = Zeroizing::new(Vec::new());
    let (mut at, mut offset) = (HEADER, 0usize);
    while offset < padded {
        let len = 40 + (padded - offset).min(blob_v1::CHUNK);
        let prefix = reader
            .authenticated_prefix(&stream[at..at + len])
            .map_err(|_| Error::Crypto)?;
        body.extend_from_slice(&prefix);
        at += len;
        offset += blob_v1::CHUNK;
    }
    reader.finish().map_err(|_| Error::Crypto)?;
    if at != stream.len() {
        return Err(Error::Crypto);
    }
    Ok(std::mem::take(&mut *body))
}
