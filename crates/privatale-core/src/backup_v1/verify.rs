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
//! Shared semantic validation for inspection and transactional restore.
use super::{BackupStage, Blob, Document, Error, Manifest, decode_with};
use crate::{
    blob_v1,
    documents::{Budget, Entry, FileKey, Packet, Replica},
};
use std::{
    collections::{BTreeMap, btree_map::Entry as Slot},
    io::{self, Read, Write},
};
use zeroize::Zeroize;

/// Private restore target. Drop must discard incomplete staging. The creator
/// and item methods may write only to that staging area. Only `commit` may
/// publish, after validation of all items and the last authenticated frame.
pub trait RestoreStage {
    type Output;
    type BlobWriter: Write;

    fn document(&mut self, doc: &Document, entry: &Entry) -> Result<(), Error>;
    fn open_blob(&mut self, blob: &Blob) -> Result<Self::BlobWriter, Error>;
    fn finish_blob(&mut self, blob: &Blob, writer: Self::BlobWriter) -> Result<(), Error>;
    fn commit(self, manifest: Manifest) -> Result<Self::Output, Error>;
}

/// Return the manifest only after every item and the final frame have passed.
/// The embedding supplies its editing budget and its module-specific record validators.
pub fn verify(
    input: impl Read,
    code: &[u8; 32],
    budget: Budget,
    validate_module: impl FnMut(&Document, &Entry) -> bool,
) -> Result<Manifest, Error> {
    restore(input, code, budget, validate_module, |_| Ok(ReadOnly))
}

/// Read the manifest and then stream validated records into a private restore
/// target. The manifest passed to `start` is provisional until `commit`.
/// Blob writers receive original inner ciphertext, including its header.
pub fn restore<S: RestoreStage>(
    input: impl Read,
    code: &[u8; 32],
    budget: Budget,
    validate_module: impl FnMut(&Document, &Entry) -> bool,
    start: impl FnOnce(&Manifest) -> Result<S, Error>,
) -> Result<S::Output, Error> {
    decode_with(input, code, |manifest| {
        Ok(Verify {
            owner: manifest.owner,
            budget,
            reference_limit: manifest.blobs.len(),
            validate_module,
            references: BTreeMap::new(),
            target: start(manifest)?,
        })
    })
}

struct ReadOnly;
impl RestoreStage for ReadOnly {
    type Output = Manifest;
    type BlobWriter = io::Sink;

    fn document(&mut self, _: &Document, _: &Entry) -> Result<(), Error> {
        Ok(())
    }

    fn open_blob(&mut self, _: &Blob) -> Result<Self::BlobWriter, Error> {
        Ok(io::sink())
    }

    fn finish_blob(&mut self, _: &Blob, _: Self::BlobWriter) -> Result<(), Error> {
        Ok(())
    }

    fn commit(self, manifest: Manifest) -> Result<Manifest, Error> {
        Ok(manifest)
    }
}

struct Reference {
    size: u64,
    key: FileKey,
}

struct Verify<F, S> {
    validate_module: F,
    owner: [u8; 16],
    budget: Budget,
    reference_limit: usize,
    references: BTreeMap<(String, [u8; 16], [u8; 16]), Reference>,
    target: S,
}

// An authenticated logical EOF inside a declared object is an object error.
// Preserve FrameReader's errors (notably a failed tag) and filesystem errors.
fn read_exact_object(
    input: &mut dyn Read,
    buf: &mut [u8],
    invalid: impl FnOnce() -> Error,
) -> Result<(), Error> {
    input.read_exact(buf).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            invalid()
        } else {
            e.into()
        }
    })
}

impl<F: FnMut(&Document, &Entry) -> bool, S: RestoreStage> BackupStage for Verify<F, S> {
    type Output = S::Output;

    fn document(&mut self, doc: &Document, input: &mut dyn Read) -> Result<(), Error> {
        let invalid = || Error::InvalidDocument(doc.id);
        let len = usize::try_from(doc.size).map_err(|_| invalid())?;
        if len > self.budget.encoded_bytes {
            return Err(invalid());
        }
        let mut packet = Packet {
            doc_id: doc.id,
            epoch: doc.epoch,
            bytes: vec![0; len],
        };
        let entry = (|| {
            read_exact_object(input, &mut packet.bytes, invalid)?;
            let meta = loro::LoroDoc::decode_import_blob_meta(&packet.bytes, true)
                .map_err(|_| invalid())?;
            if !meta.mode.is_snapshot() {
                return Err(invalid());
            }
            // Import into a disposable in-memory replica, never create local identity.
            let replica = Replica {
                device_id: [1; 16],
                peer_id: 1,
            };
            Entry::from_snapshot(&packet, replica, self.budget).map_err(|_| invalid())
        })();
        packet.bytes.zeroize();
        let entry = entry?;
        if !(self.validate_module)(doc, &entry) {
            return Err(invalid());
        }
        let attachments = entry.attachments().map_err(|_| invalid())?;
        for attachment in attachments.into_values() {
            let can_insert = self.references.len() < self.reference_limit;
            match self
                .references
                .entry((doc.module.clone(), doc.id, attachment.blob_id))
            {
                Slot::Vacant(slot) if can_insert => {
                    slot.insert(Reference {
                        size: attachment.size,
                        key: attachment.file_key,
                    });
                }
                Slot::Occupied(slot)
                    if slot.get().size == attachment.size
                        && slot.get().key.as_bytes() == attachment.file_key.as_bytes() => {}
                _ => return Err(Error::InvalidBlob(attachment.blob_id)),
            }
        }
        self.target.document(doc, &entry)
    }

    fn blob(&mut self, blob: &Blob, input: &mut dyn Read) -> Result<(), Error> {
        let reference = self
            .references
            .remove(&(blob.module.clone(), blob.doc_id, blob.id))
            .ok_or(Error::InvalidBlob(blob.id))?;
        let context = blob_v1::Context::Media {
            owner_id: self.owner,
            doc_id: blob.doc_id,
            blob_id: blob.id,
            format_version: 1,
        };
        let mut writer = self.target.open_blob(blob)?;
        check_media(
            input,
            context,
            &reference.key,
            reference.size,
            blob.size.ok_or(Error::InvalidBlob(blob.id))?,
            |record| writer.write_all(record).map_err(Error::Io),
        )?;
        self.target.finish_blob(blob, writer)
    }

    fn commit(mut self, manifest: Manifest) -> Result<Self::Output, Error> {
        for blob in manifest.blobs.iter().filter(|blob| blob.size.is_none()) {
            self.references
                .remove(&(blob.module.clone(), blob.doc_id, blob.id))
                .ok_or(Error::InvalidBlob(blob.id))?;
        }
        if let Some((_, _, id)) = self.references.into_keys().next() {
            return Err(Error::InvalidBlob(id));
        }
        self.target.commit(manifest)
    }
}

pub(crate) fn check_media(
    input: &mut dyn Read,
    context: blob_v1::Context,
    key: &FileKey,
    plain_len: u64,
    wire_len: u64,
    mut ciphertext: impl FnMut(&[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    let blob_v1::Context::Media { blob_id, .. } = context else {
        return Err(Error::Source);
    };
    let invalid = || Error::InvalidBlob(blob_id);
    let (padded, count, wire) = blob_v1::sizes(plain_len).map_err(|_| invalid())?;
    if wire != wire_len {
        return Err(invalid());
    }
    let mut header = [0; 45];
    read_exact_object(input, &mut header, invalid)?;
    let mut reader =
        blob_v1::Reader::new(context, key.as_bytes(), &header).map_err(|_| invalid())?;
    ciphertext(&header)?;
    let mut buf = vec![0; blob_v1::CHUNK + 40];
    let mut decoded = 0u64;
    for i in 0..count {
        let bytes = (padded - i * blob_v1::CHUNK as u64).min(blob_v1::CHUNK as u64) as usize + 40;
        let record = &mut buf[..bytes];
        read_exact_object(input, record, invalid)?;
        decoded += reader
            .authenticated_prefix(record)
            .map_err(|_| invalid())?
            .len() as u64;
        ciphertext(record)?;
    }
    reader.finish().map_err(|_| invalid())?;
    if decoded != plain_len {
        return Err(invalid());
    }
    Ok(())
}
