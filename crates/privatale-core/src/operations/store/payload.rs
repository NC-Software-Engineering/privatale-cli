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
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Common disposition of an authenticated incoming transition. The caller
/// retains the storage transaction and any recovery-copy policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Admission {
    Purge,
    Superseded,
    Advance,
    Merge,
}

pub(crate) fn admission(c: &sync_item_v1::Context, retired: bool, epoch: Option<u64>) -> Admission {
    if c.kind == sync_item_v1::Kind::Purge {
        Admission::Purge
    } else if retired || epoch.is_some_and(|e| e > c.epoch) {
        Admission::Superseded
    } else if epoch.is_some_and(|e| e < c.epoch) {
        Admission::Advance
    } else {
        Admission::Merge
    }
}

/// A purge or the authenticated start of a newer epoch can supersede a
/// pending transition. A change alone cannot establish the new epoch.
pub(crate) fn waits_behind_transition(c: &sync_item_v1::Context, epoch: Option<u64>) -> bool {
    use sync_item_v1::Kind;
    c.kind != Kind::Purge && (c.kind == Kind::Change || epoch.is_none_or(|e| e >= c.epoch))
}

pub(crate) fn is_shallow(bytes: &[u8]) -> bool {
    let shallow = loro::LoroDoc::new();
    shallow.import(bytes).is_ok() && shallow.is_shallow()
}
pub(crate) fn undecodable(packet: &crate::documents::Packet) -> bool {
    loro::LoroDoc::new().import(&packet.bytes).is_err()
}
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

/// The AMK versions a store can open; new items use `version`.
pub(crate) struct Ring<'a> {
    stream: Option<[u8; 16]>,
    pub amk: &'a [u8; 32],
    pub version: u32,
    older: &'a BTreeMap<u32, Zeroizing<[u8; 32]>>,
}

impl<'a> Ring<'a> {
    pub fn new(
        amk: &'a [u8; 32],
        version: u32,
        older: &'a BTreeMap<u32, Zeroizing<[u8; 32]>>,
    ) -> Self {
        Self {
            amk,
            version,
            older,
            stream: None,
        }
    }
    pub(crate) fn in_stream(mut self, id: [u8; 16]) -> Self {
        self.stream = Some(id);
        self
    }
    fn get(&self, version: u32) -> Result<&[u8; 32], Error> {
        if version == self.version {
            return Ok(self.amk);
        }
        self.older
            .get(&version)
            .map(|k| &**k)
            .ok_or(Error::MissingKey)
    }
    #[cfg(feature = "native-store")]
    pub fn holds(&self, version: u32) -> bool {
        self.get(version).is_ok()
    }
    pub fn open(&self, c: &sync_item_v1::Context, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        let base = crate::stream_v1::item_base(
            self.get(c.key_version)?,
            &c.owner_id,
            &self.stream.unwrap_or(c.owner_id),
        );
        let mut bytes = open_item(&base, c, ciphertext)?;
        if c.kind == sync_item_v1::Kind::Purge {
            return Ok(bytes);
        }
        if !bytes.starts_with(b"PTT1") {
            if self.codec(c)?.is_some_and(|codec| !codec.accepts_legacy) {
                return Err(Error::UnsupportedBody);
            }
            return Ok(bytes);
        }
        if !matches!(
            c.kind,
            sync_item_v1::Kind::Change | sync_item_v1::Kind::Snapshot
        ) || bytes.len() <= 10
        {
            return Err(Error::InvalidDocument);
        }
        let word = |at| u16::from_be_bytes([bytes[at], bytes[at + 1]]);
        let descriptor = (word(4), word(6), word(8));
        if descriptor.0 == 0 || descriptor.1 == 0 || descriptor.2 == 0 {
            return Err(Error::InvalidDocument);
        }
        let expected = self.body_header(c)?;
        let finance_v1 = expected == crate::stream_v1::FINANCE_HEADER && descriptor == (2, 1, 1);
        let contacts_v1 = expected == crate::stream_v1::CONTACTS_HEADER && descriptor == (3, 1, 1);
        if expected.is_empty() || (!bytes.starts_with(expected) && !finance_v1 && !contacts_v1) {
            return Err(Error::UnsupportedBody);
        }
        if !bytes[10..].starts_with(b"loro") {
            return Err(Error::InvalidDocument);
        }
        bytes.drain(..10);
        Ok(bytes)
    }
    fn codec(
        &self,
        c: &sync_item_v1::Context,
    ) -> Result<Option<crate::stream_v1::ModuleCodec>, Error> {
        if !matches!(
            c.kind,
            sync_item_v1::Kind::Change | sync_item_v1::Kind::Snapshot
        ) {
            return Ok(None);
        }
        let Some(stream) = self.stream.filter(|id| id != &c.owner_id) else {
            return Ok(Some(crate::stream_v1::JOURNAL_CODEC));
        };
        let key = self.get(1)?;
        Ok(crate::stream_v1::codecs().find_map(|(label, codec)| {
            (stream == crate::stream_v1::module_id(key, &c.owner_id, label)).then_some(codec)
        }))
    }
    fn body_header(&self, c: &sync_item_v1::Context) -> Result<&'static [u8], Error> {
        Ok(self
            .codec(c)?
            .map_or(&[][..], |codec| codec.header.as_slice()))
    }
    #[cfg(feature = "native-store")]
    pub(crate) fn body_limit(&self, c: &sync_item_v1::Context) -> Result<usize, Error> {
        Ok(MAX_LARGE_BODY - self.body_header(c)?.len())
    }
    pub fn seal_with_entropy(
        &self,
        c: &sync_item_v1::Context,
        body: &[u8],
        fill: &mut crate::EntropySource<'_>,
    ) -> Result<Vec<u8>, Error> {
        if c.key_version != self.version {
            return Err(Error::Crypto);
        }
        let base =
            crate::stream_v1::item_base(self.amk, &c.owner_id, &self.stream.unwrap_or(c.owner_id));
        let header = self.body_header(c)?;
        if header.is_empty() {
            return seal_item(&base, c, body, fill);
        }
        if body.len() > MAX_LARGE_BODY - header.len() {
            return Err(Error::Crypto);
        }
        let mut framed = Zeroizing::new(Vec::with_capacity(header.len() + body.len()));
        framed.extend_from_slice(header);
        framed.extend_from_slice(body);
        seal_item(&base, c, &framed, fill)
    }
}
