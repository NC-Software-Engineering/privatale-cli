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

//! AMK versions (CONF-13) and blob-backed large items (STO-06).
//!
//! A sync item whose `PTI1` envelope would exceed the 1 MiB inline limit is
//! sealed as a class-2 `PTB1` stream instead. Locally (outbox, inbox,
//! quarantine) such an item is stored as `PTL1 || blobId16 || stream`; the
//! `PTL1` wrapper never goes on the wire. The transport uploads `stream` as
//! blob `blobId` and sends the item with a `blobRef`; a receiver downloads the
//! stream and rebuilds the same bytes. `blobId` is bound into every record's
//! AAD, so a blob moved to another item fails to open.
use super::super::Error;
use crate::{blob_v1, sync_item_v1};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub const LARGE_MAGIC: &[u8; 4] = b"PTL1";
/// Bounded resource profile of a blob-backed item: the decrypted body is held
/// in memory, so it is capped well below the 64 MiB queue budget.
pub const MAX_LARGE_BODY: usize = 16 * 1024 * 1024;
const HEADER: usize = 45;

/// The blob id and the `PTB1` stream of a locally stored large item.
pub fn large_parts(ciphertext: &[u8]) -> Option<([u8; 16], &[u8])> {
    if ciphertext.len() < 20 + HEADER || &ciphertext[..4] != LARGE_MAGIC {
        return None;
    }
    Some((ciphertext[4..20].try_into().ok()?, &ciphertext[20..]))
}

/// Rebuild the local form from a downloaded blob. The stream is unverified
/// until the store opens it.
pub fn large_join(blob_id: [u8; 16], stream: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(20 + stream.len());
    out.extend_from_slice(LARGE_MAGIC);
    out.extend_from_slice(&blob_id);
    out.extend_from_slice(stream);
    out
}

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
) -> Result<Vec<u8>, Error> {
    match sync_item_v1::seal(amk, c, body) {
        Ok(ct) if ct.len() <= sync_item_v1::MAX_INLINE => return Ok(ct),
        Ok(_) | Err(sync_item_v1::Error::TooLarge) => {}
        Err(sync_item_v1::Error::EntropyUnavailable) => return Err(Error::EntropyUnavailable),
        Err(_) => return Err(Error::Crypto),
    }
    if body.len() > MAX_LARGE_BODY || c.kind == sync_item_v1::Kind::Purge {
        return Err(Error::Crypto);
    }
    let mut blob_id = [0; 16];
    getrandom::fill(&mut blob_id).map_err(|_| Error::EntropyUnavailable)?;
    let base = sync_item_v1::derive_document_key(amk, &c.doc_id, c.key_version)
        .map_err(|_| Error::Crypto)?;
    let context = blob_v1::Context::Sync {
        item: c.clone(),
        blob_id,
    };
    let mut enc =
        blob_v1::Encoder::new(context, &base, body.len() as u64).map_err(|_| Error::Crypto)?;
    let (_, count, _) = blob_v1::sizes(body.len() as u64).map_err(|_| Error::Crypto)?;
    let mut out = large_join(blob_id, &enc.header());
    let mut at = 0;
    for _ in 0..count {
        let n = enc.next_body_len().map_err(|_| Error::Crypto)?;
        out.extend(enc.next(&body[at..at + n]).map_err(|_| Error::Crypto)?);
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
    pub(super) fn in_stream(mut self, id: [u8; 16]) -> Self {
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
    pub(super) fn body_limit(&self, c: &sync_item_v1::Context) -> Result<usize, Error> {
        Ok(MAX_LARGE_BODY - self.body_header(c)?.len())
    }
    pub fn seal(&self, c: &sync_item_v1::Context, body: &[u8]) -> Result<Vec<u8>, Error> {
        if c.key_version != self.version {
            return Err(Error::Crypto);
        }
        let base =
            crate::stream_v1::item_base(self.amk, &c.owner_id, &self.stream.unwrap_or(c.owner_id));
        let header = self.body_header(c)?;
        if header.is_empty() {
            return seal_item(&base, c, body);
        }
        if body.len() > MAX_LARGE_BODY - header.len() {
            return Err(Error::Crypto);
        }
        let mut framed = Zeroizing::new(Vec::with_capacity(header.len() + body.len()));
        framed.extend_from_slice(header);
        framed.extend_from_slice(body);
        seal_item(&base, c, &framed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(kind: sync_item_v1::Kind) -> sync_item_v1::Context {
        sync_item_v1::Context {
            owner_id: [1; 16],
            doc_id: [2; 16],
            item_id: [3; 16],
            device_id: [4; 16],
            key_version: 2,
            kind,
            epoch: 1,
            covers_up_to_seq: None,
        }
    }

    #[test]
    fn maximum_large_body_round_trips() {
        let context = context(sync_item_v1::Kind::Change);
        let body = vec![0xa5; MAX_LARGE_BODY];
        let sealed = seal_item(&[7; 32], &context, &body).unwrap();
        assert_eq!(open_item(&[7; 32], &context, &sealed).unwrap(), body);
    }

    #[test]
    fn large_items_round_trip_and_bind_blob_id_and_context() {
        let c = context(sync_item_v1::Kind::Change);
        let small = seal_item(&[7; 32], &c, b"small").unwrap();
        assert!(small.starts_with(b"PTI1"));
        let body: Vec<u8> = (0..3 * 1024 * 1024 + 17)
            .map(|i| (i * 31 % 251) as u8)
            .collect();
        let large = seal_item(&[7; 32], &c, &body).unwrap();
        assert!(well_formed(&large));
        assert!(large.len() > sync_item_v1::MAX_INLINE);
        assert_eq!(open_item(&[7; 32], &c, &large).unwrap(), body);
        // Wrong key, wrong context, a swapped blob id, truncation and a
        // flipped byte all fail before anything is returned.
        assert_eq!(open_item(&[8; 32], &c, &large), Err(Error::Crypto));
        let mut other = c.clone();
        other.item_id = [9; 16];
        assert_eq!(open_item(&[7; 32], &other, &large), Err(Error::Crypto));
        let (id, stream) = large_parts(&large).unwrap();
        let mut moved = id;
        moved[0] ^= 1;
        assert_eq!(
            open_item(&[7; 32], &c, &large_join(moved, stream)),
            Err(Error::Crypto)
        );
        assert_eq!(
            open_item(&[7; 32], &c, &large[..large.len() - 1]),
            Err(Error::Crypto)
        );
        let mut flipped = large.clone();
        let mid = flipped.len() / 2;
        flipped[mid] ^= 1;
        assert_eq!(open_item(&[7; 32], &c, &flipped), Err(Error::Crypto));
        // Outside the bounded profile nothing is sealed.
        assert_eq!(
            seal_item(&[7; 32], &c, &vec![0; MAX_LARGE_BODY + 1]),
            Err(Error::Crypto)
        );
    }

    #[test]
    fn ring_opens_older_versions_and_seals_only_with_the_current_one() {
        let mut older = BTreeMap::new();
        older.insert(1, Zeroizing::new([5; 32]));
        let ring = Ring::new(&[7; 32], 2, &older);
        let mut v1 = context(sync_item_v1::Kind::Change);
        v1.key_version = 1;
        let old = seal_item(&[5; 32], &v1, b"old").unwrap();
        assert_eq!(ring.open(&v1, &old).unwrap(), b"old");
        assert_eq!(ring.seal(&v1, b"x"), Err(Error::Crypto));
        let mut v3 = v1.clone();
        v3.key_version = 3;
        assert_eq!(ring.open(&v3, &old), Err(Error::MissingKey));
        assert!(ring.holds(1) && ring.holds(2) && !ring.holds(3));
    }
}

#[cfg(test)]
mod typed_read_tests {
    use super::*;
    use crate::sync_item_v1::{Context, Kind};

    #[test]
    fn typed_descriptor_checks_structure_stream_and_versions_after_authentication() {
        let first = [7; 32];
        let rotated = [8; 32];
        let owner = [1; 16];
        let stream = crate::stream_v1::module_id(&first, &owner, "test-record");
        let older = BTreeMap::from([(1, Zeroizing::new(first))]);
        let ring = Ring::new(&rotated, 2, &older).in_stream(stream);
        let context = Context {
            owner_id: owner,
            doc_id: [2; 16],
            device_id: [3; 16],
            item_id: [4; 16],
            key_version: 2,
            epoch: 1,
            kind: Kind::Snapshot,
            covers_up_to_seq: Some(2),
        };
        let base = crate::stream_v1::item_base(&rotated, &owner, &stream);
        let read = |body: &[u8]| ring.open(&context, &seal_item(&base, &context, body).unwrap());
        assert_eq!(read(b"PTT1"), Err(Error::InvalidDocument));
        assert_eq!(
            read(b"PTT1\0\x01\0\0\0\x01loro"),
            Err(Error::InvalidDocument)
        );
        assert_eq!(read(b"PTT1\0\x01\0\x01\0\x01"), Err(Error::InvalidDocument));
        assert_eq!(
            read(b"PTT1\0\x01\0\x01\0\x01invalid"),
            Err(Error::InvalidDocument)
        );
        assert_eq!(
            read(b"PTT1\0\x01\0\x02\0\x01future"),
            Err(Error::UnsupportedBody)
        );
        let written = ring.seal(&context, b"loro").unwrap();
        assert_eq!(
            open_item(&base, &context, &written).unwrap(),
            b"PTT1\0\x01\0\x01\0\x01loro"
        );
        assert_eq!(ring.body_limit(&context).unwrap(), MAX_LARGE_BODY - 10);
        let supported = b"PTT1\0\x01\0\x01\0\x01loro";
        assert_eq!(read(supported).unwrap(), b"loro");
        let financial_stream =
            crate::stream_v1::module_id(&first, &owner, crate::stream_v1::FINANCE);
        let financial = Ring::new(&rotated, 2, &older).in_stream(financial_stream);
        let fbase = crate::stream_v1::item_base(&rotated, &owner, &financial_stream);
        let fbody = financial.seal(&context, b"loro").unwrap();
        assert_eq!(
            open_item(&fbase, &context, &fbody).unwrap(),
            [crate::stream_v1::FINANCE_HEADER.as_slice(), b"loro"].concat()
        );
        assert_eq!(financial.open(&context, &fbody).unwrap(), b"loro");
        let legacy = seal_item(&fbase, &context, b"PTT1\0\x02\0\x01\0\x01loro").unwrap();
        assert_eq!(financial.open(&context, &legacy).unwrap(), b"loro");
        for wrong in [
            supported.as_slice(),
            b"loro".as_slice(),
            b"PTT1\0\x02\0\x01\0\x03loro",
        ] {
            assert!(
                financial
                    .open(&context, &seal_item(&fbase, &context, wrong).unwrap())
                    .is_err()
            );
        }
        let main = Ring::new(&rotated, 2, &older).in_stream(owner);
        assert_eq!(
            main.open(&context, &seal_item(&rotated, &context, supported).unwrap()),
            Err(Error::UnsupportedBody)
        );
        let mut corrupted = ring.seal(&context, supported).unwrap();
        *corrupted.last_mut().unwrap() ^= 1;
        assert_eq!(ring.open(&context, &corrupted), Err(Error::Crypto));
    }
}
