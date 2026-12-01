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
//! Portable, authenticated logical backups. See docs/protocol/backup-v1.md.
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read, Write},
};

use crate::recovery_v1::BackupWriterKeys;

mod frames;
mod verify;
pub use frames::HEADER_LEN;
use frames::{FrameError, FrameReader, FrameWriter};
#[cfg(all(
    feature = "native-store",
    any(target_os = "linux", target_os = "android")
))]
pub(crate) use verify::check_media;
pub use verify::{RestoreStage, restore, verify};

#[derive(Debug)]
pub enum Error {
    Format,
    Authentication,
    Limit,
    Source,
    InvalidDocument([u8; 16]),
    InvalidBlob([u8; 16]),
    /// Fixed error code from a caller-owned transactional restore target.
    Stage(&'static str),
    Io(io::Error),
}

impl From<FrameError> for Error {
    fn from(value: FrameError) -> Self {
        match value {
            FrameError::Format => Self::Format,
            FrameError::Authentication => Self::Authentication,
            FrameError::Limit => Self::Limit,
            FrameError::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof => Self::Format,
            FrameError::Io(e) => Self::Io(e),
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        FrameError::from_io(e).into()
    }
}

/// Inspect the public code ID and wire length without authenticating the archive.
pub fn inspect_header(input: impl Read, size: u64) -> Result<[u8; 16], Error> {
    let records = size
        .checked_sub(frames::HEADER_LEN as u64)
        .ok_or(Error::Format)?;
    if records == 0 || !records.is_multiple_of(frames::RECORD_LEN as u64) {
        return Err(Error::Format);
    }
    header_code_id(input)
}

/// Public diagnostic identifier of a recognizable header, even if its body is damaged.
pub fn header_code_id(input: impl Read) -> Result<[u8; 16], Error> {
    Ok(frames::read_header(input)?[5..21].try_into().unwrap())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Document {
    pub module: String,
    pub id: [u8; 16],
    pub epoch: u64,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blob {
    pub module: String,
    pub doc_id: [u8; 16],
    pub id: [u8; 16],
    /// Number of ciphertext bytes, or an explicit omission.
    pub size: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub owner: [u8; 16],
    /// Unix seconds.
    pub created_at: i64,
    pub modules: Vec<String>,
    pub documents: Vec<Document>,
    pub blobs: Vec<Blob>,
}

/// All reads in one encoding must refer to a consistent inventory.
pub trait BackupSource {
    fn manifest(&mut self) -> Result<Manifest, Error>;
    fn document(&mut self, doc: &Document) -> Result<Box<dyn Read + '_>, Error>;
    fn blob(&mut self, blob: &Blob) -> Result<Box<dyn Read + '_>, Error>;
}

/// A private restore transaction. Implementations must discard *all* staged
/// writes on drop, and publish atomically only in a successful commit.
/// Item readers must be consumed fully. Omitted blobs appear only in the manifest.
pub trait BackupStage {
    type Output;
    fn document(&mut self, doc: &Document, data: &mut dyn Read) -> Result<(), Error>;
    fn blob(&mut self, blob: &Blob, data: &mut dyn Read) -> Result<(), Error>;
    fn commit(self, manifest: Manifest) -> Result<Self::Output, Error>;
}

pub(crate) const MAX_MODULES: usize = 256;
pub(crate) const MAX_ENTRIES: usize = 65_536;

fn counts(modules: usize, docs: usize, blobs: usize) -> Result<(), Error> {
    if modules > MAX_MODULES || docs.saturating_add(blobs) > MAX_ENTRIES {
        return Err(Error::Limit);
    }
    Ok(())
}

fn valid_label(label: &str) -> bool {
    (1..=64).contains(&label.len())
        && label.as_bytes()[0].is_ascii_lowercase()
        && label
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

// Indexes encode references compactly and reject ambiguous identities before staging.
struct Index<'a> {
    modules: BTreeMap<&'a str, u16>,
    docs: BTreeMap<(&'a str, [u8; 16]), u32>,
}

impl Manifest {
    fn index(&self) -> Result<Index<'_>, Error> {
        counts(self.modules.len(), self.documents.len(), self.blobs.len())?;
        if self.owner == [0; 16] {
            return Err(Error::Format);
        }
        let mut modules = BTreeMap::new();
        for (i, label) in self.modules.iter().enumerate() {
            if !valid_label(label) || modules.insert(label.as_str(), i as u16).is_some() {
                return Err(Error::Format);
            }
        }
        let mut docs = BTreeMap::new();
        for (i, doc) in self.documents.iter().enumerate() {
            if doc.id == [0; 16]
                || !modules.contains_key(doc.module.as_str())
                || doc.size == 0
                || docs
                    .insert((doc.module.as_str(), doc.id), i as u32)
                    .is_some()
            {
                return Err(Error::Format);
            }
        }
        let mut seen = BTreeSet::new();
        for blob in &self.blobs {
            let key = (blob.module.as_str(), blob.doc_id);
            if !docs.contains_key(&key) || !seen.insert((key, blob.id)) || blob.size == Some(0) {
                return Err(Error::Format);
            }
        }
        Ok(Index { modules, docs })
    }

    fn write(&self, out: &mut impl Write, idx: &Index<'_>) -> Result<(), Error> {
        out.write_all(&self.owner)?;
        out.write_all(&self.created_at.to_le_bytes())?;
        out.write_all(&(self.modules.len() as u16).to_le_bytes())?;
        out.write_all(&(self.documents.len() as u32).to_le_bytes())?;
        out.write_all(&(self.blobs.len() as u32).to_le_bytes())?;
        for label in &self.modules {
            out.write_all(&[label.len() as u8])?;
            out.write_all(label.as_bytes())?;
        }
        for doc in &self.documents {
            out.write_all(&idx.modules[doc.module.as_str()].to_le_bytes())?;
            out.write_all(&doc.id)?;
            out.write_all(&doc.epoch.to_le_bytes())?;
            out.write_all(&doc.size.to_le_bytes())?;
        }
        for blob in &self.blobs {
            out.write_all(&idx.docs[&(blob.module.as_str(), blob.doc_id)].to_le_bytes())?;
            out.write_all(&blob.id)?;
            out.write_all(&blob.size.unwrap_or(0).to_le_bytes())?;
        }
        Ok(())
    }

    fn read(input: &mut impl Read) -> Result<Self, Error> {
        let owner = field(input)?;
        let created_at = i64::from_le_bytes(field(input)?);
        let module_count = u16::from_le_bytes(field(input)?) as usize;
        let doc_count = u32::from_le_bytes(field(input)?) as usize;
        let blob_count = u32::from_le_bytes(field(input)?) as usize;
        counts(module_count, doc_count, blob_count)?;
        let mut modules = Vec::new();
        for _ in 0..module_count {
            let [len] = field(input)?;
            if !(1..=64).contains(&len) {
                return Err(Error::Format);
            }
            let mut bytes = vec![0; usize::from(len)];
            input.read_exact(&mut bytes)?;
            modules.push(String::from_utf8(bytes).map_err(|_| Error::Format)?);
        }
        let mut documents = Vec::new();
        for _ in 0..doc_count {
            let i = u16::from_le_bytes(field(input)?) as usize;
            documents.push(Document {
                module: modules.get(i).ok_or(Error::Format)?.clone(),
                id: field(input)?,
                epoch: u64::from_le_bytes(field(input)?),
                size: u64::from_le_bytes(field(input)?),
            });
        }
        let mut blobs = Vec::new();
        for _ in 0..blob_count {
            let i = u32::from_le_bytes(field(input)?) as usize;
            let doc = documents.get(i).ok_or(Error::Format)?;
            let id = field(input)?;
            let size = u64::from_le_bytes(field(input)?);
            blobs.push(Blob {
                module: doc.module.clone(),
                doc_id: doc.id,
                id,
                size: (size != 0).then_some(size),
            });
        }
        let manifest = Self {
            owner,
            created_at,
            modules,
            documents,
            blobs,
        };
        manifest.index()?;
        Ok(manifest)
    }
}

fn field<const N: usize>(input: &mut impl Read) -> Result<[u8; N], Error> {
    let mut value = [0; N];
    input.read_exact(&mut value)?;
    Ok(value)
}

fn copy_item(mut input: Box<dyn Read + '_>, size: u64, out: &mut impl Write) -> Result<(), Error> {
    if io::copy(&mut input.by_ref().take(size), out)? != size || input.read(&mut [0])? != 0 {
        return Err(Error::Source);
    }
    Ok(())
}

/// On error the destination may contain an unfinished stream. Publish it only on success.
pub fn encode(
    out: impl Write,
    source: &mut impl BackupSource,
    code_id: &[u8; 16],
    keys: &BackupWriterKeys,
    rng: &mut impl rand_core::CryptoRng,
) -> Result<(), Error> {
    let manifest = source.manifest()?;
    let idx = manifest.index()?;
    let mut writer = FrameWriter::new(out, code_id, keys, rng)?;
    manifest.write(&mut writer, &idx)?;
    drop(idx);
    for doc in &manifest.documents {
        copy_item(source.document(doc)?, doc.size, &mut writer)?;
    }
    for blob in &manifest.blobs {
        if let Some(size) = blob.size {
            copy_item(source.blob(blob)?, size, &mut writer)?;
        }
    }
    writer.finish()?;
    Ok(())
}

/// Linux writer using a fresh, fallibly obtained 32-byte HPKE input.
#[cfg(target_os = "linux")]
pub fn encode_native(
    out: impl Write,
    source: &mut impl BackupSource,
    code_id: &[u8; 16],
    keys: &BackupWriterKeys,
) -> Result<(), Error> {
    let mut rng = crate::amk_v1::Coins::from_os().map_err(|_| Error::Source)?;
    encode(out, source, code_id, keys, &mut rng)
}

fn stage_error(error: Error) -> Error {
    match error {
        Error::Io(e) => Error::from(e),
        other => other,
    }
}

pub fn decode<S: BackupStage>(
    input: impl Read,
    code: &[u8; 32],
    stage: S,
) -> Result<S::Output, Error> {
    decode_with(input, code, |_| Ok(stage))
}

fn decode_with<S: BackupStage>(
    input: impl Read,
    code: &[u8; 32],
    start: impl FnOnce(&Manifest) -> Result<S, Error>,
) -> Result<S::Output, Error> {
    let mut reader = FrameReader::new(input, code)?;
    let manifest = Manifest::read(&mut reader)?;
    let mut stage = start(&manifest)?;
    for doc in &manifest.documents {
        let mut item = reader.by_ref().take(doc.size);
        stage.document(doc, &mut item).map_err(stage_error)?;
        if item.limit() != 0 {
            return Err(Error::Format);
        }
    }
    for blob in &manifest.blobs {
        if let Some(size) = blob.size {
            let mut item = reader.by_ref().take(size);
            stage.blob(blob, &mut item).map_err(stage_error)?;
            if item.limit() != 0 {
                return Err(Error::Format);
            }
        }
    }
    reader.finish()?;
    stage.commit(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefix(modules: u16, documents: u32, blobs: u32) -> Vec<u8> {
        let mut bytes = vec![1; 16];
        bytes.extend(0_i64.to_le_bytes());
        bytes.extend(modules.to_le_bytes());
        bytes.extend(documents.to_le_bytes());
        bytes.extend(blobs.to_le_bytes());
        bytes
    }

    #[test]
    fn manifest_rejects_excess_counts_before_reading_the_table() {
        for bytes in [
            prefix(257, 0, 0),
            prefix(0, 65536, 1),
            prefix(0, 0, u32::MAX),
        ] {
            assert!(matches!(
                Manifest::read(&mut bytes.as_slice()),
                Err(Error::Limit)
            ));
        }
    }

    #[test]
    fn manifest_rejects_invalid_identities_and_references() {
        let mut zero_owner = prefix(0, 0, 0);
        zero_owner[..16].fill(0);
        let mut unsafe_name = prefix(1, 0, 0);
        unsafe_name.extend_from_slice(b"\x02..");
        let mut orphan = prefix(0, 0, 1);
        orphan.extend(0_u32.to_le_bytes());
        let mut zero_doc = prefix(1, 1, 0);
        zero_doc.extend_from_slice(b"\x07journal");
        zero_doc.extend(0_u16.to_le_bytes());
        zero_doc.extend([0; 16]);
        zero_doc.extend(1_u64.to_le_bytes());
        zero_doc.extend(1_u64.to_le_bytes());
        for bytes in [zero_owner, zero_doc, unsafe_name, orphan] {
            assert!(matches!(
                Manifest::read(&mut bytes.as_slice()),
                Err(Error::Format)
            ));
        }
    }
}
