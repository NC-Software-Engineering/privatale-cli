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
//! Read the logical current-epoch snapshots of an unlocked profile. Queues,
//! recovery bases and retired documents are outside the archive.
use super::*;
use crate::backup_v1::{BackupSource, Blob, Document, Error as BackupError, Manifest};
use crate::{blob_v1, record::AttachmentMetadata};
use rusqlite::{Row, Transaction};
use std::io::{self, Cursor, Read};
use zeroize::Zeroize;

struct BackupModule<'a> {
    tx: Transaction<'a>,
    budget: Budget,
    replica: Replica,
}

/// Completed ciphertext file at offset zero and optional SHA-256 retained by
/// the local media repository until upload is acknowledged.
pub struct BackupBlobFile {
    pub file: File,
    pub sha256: Option<[u8; 32]>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    len: u64,
    changed: (i64, i64),
}
impl FileStamp {
    fn read(file: &File) -> io::Result<Self> {
        let m = file.metadata()?;
        if !m.is_file() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Self {
            dev: m.dev(),
            ino: m.ino(),
            len: m.len(),
            changed: (m.ctime(), m.ctime_nsec()),
        })
    }
}
/// Authenticate the inner media stream and remember exactly which ciphertext
/// bytes we checked so the later archive copy cannot substitute other bytes.
fn verify_media(
    media: &mut BackupBlobFile,
    owner: [u8; 16],
    doc: DocumentId,
    attachment: &AttachmentMetadata,
) -> Result<SelectedFile, BackupError> {
    let stamp = FileStamp::read(&media.file).map_err(|_| BackupError::Source)?;
    let context = blob_v1::Context::Media {
        owner_id: owner,
        doc_id: doc,
        blob_id: attachment.blob_id,
        format_version: 1,
    };
    let mut hash = crate::Sha256Stream::default();
    crate::backup_v1::check_media(
        &mut media.file,
        context,
        &attachment.file_key,
        attachment.size,
        stamp.len,
        |record| {
            hash.update(record);
            Ok(())
        },
    )
    .map_err(|_| BackupError::Source)?;
    let digest = hash.finish();
    if media.sha256.is_some_and(|expected| expected != digest) {
        return Err(BackupError::Source);
    }
    Ok(SelectedFile { stamp, digest })
}

pub(super) fn check_local_media(
    blob: &mut BackupBlobFile,
    owner: [u8; 16],
    doc: DocumentId,
    metadata: &AttachmentMetadata,
) -> bool {
    verify_media(blob, owner, doc, metadata).is_ok()
}
struct SelectedFile {
    stamp: FileStamp,
    digest: [u8; 32],
}
struct CheckedBlob {
    file: File,
    stamp: FileStamp,
    remaining: u64,
    hash: Option<(crate::Sha256Stream, [u8; 32])>,
}
impl Read for CheckedBlob {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = self.file.read(buf)?;
        self.remaining = self
            .remaining
            .checked_sub(n as u64)
            .ok_or(io::ErrorKind::InvalidData)?;
        if n == 0 && self.remaining != 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if let Some((hash, _)) = &mut self.hash {
            hash.update(&buf[..n]);
        }
        if self.remaining == 0
            && (FileStamp::read(&self.file)? != self.stamp
                || self.hash.take().is_some_and(|(h, want)| h.finish() != want))
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(n)
    }
}

/// A stable SQL view for one backup. The caller supplies every installed
/// module (even when empty) and the journal. Acquire this view while holding
/// the profile's single editing authority. Its read transactions remain open
/// through the last payload read, then roll back on drop.
///
/// The opener returns the complete immutable ciphertext file, or `None` for
/// an absent file. I/O and security failures must be propagated. No network
/// fetch is performed. Present media are authenticated here with the snapshot's
/// file key; the outer encoder receives only their original ciphertext.
pub struct SqlBackupSource<'a, F> {
    owner: [u8; 16],
    created_at: i64,
    modules: BTreeMap<&'a str, BackupModule<'a>>,
    open_blob: F,
    files: BTreeMap<(String, DocumentId, [u8; 16]), SelectedFile>,
}

impl<'a, F> SqlBackupSource<'a, F>
where
    F: FnMut(&str, DocumentId, [u8; 16]) -> Result<Option<BackupBlobFile>, BackupError>,
{
    pub fn new(
        journal: &'a mut SyncStore,
        modules: impl IntoIterator<Item = (&'a str, &'a mut SyncStore)>,
        created_at: i64,
        open_blob: F,
    ) -> Result<Self, BackupError> {
        let owner = journal.store.owner;
        let device = journal.store.replica.device_id;
        let mut profile_marker = None;
        let mut matched_streams = BTreeSet::new();
        let mut views = BTreeMap::new();
        for (label, store) in std::iter::once(("journal", journal)).chain(modules) {
            if views.len() >= crate::backup_v1::MAX_MODULES
                || !(1..=64).contains(&label.len())
                || views.contains_key(label)
                || !matched_streams.insert(store.stream)
                || (label == "journal") != (store.stream == owner)
            {
                return Err(BackupError::Source);
            }
            let tx = store
                .store
                .db
                .transaction()
                .map_err(|_| BackupError::Source)?;
            // This first SELECT pins the SQLite read transaction immediately.
            let id = identity(&tx).map_err(|_| BackupError::Source)?;
            if id.owner != owner
                || id.device != device
                || id.peer != store.store.replica.peer_id
                || profile_marker.is_some_and(|marker| marker != id.marker)
            {
                return Err(BackupError::Source);
            }
            profile_marker = Some(id.marker);
            views.insert(
                label,
                BackupModule {
                    tx,
                    replica: store.store.replica,
                    budget: store.store.budget,
                },
            );
        }
        Ok(Self {
            owner,
            created_at,
            modules: views,
            open_blob,
            files: BTreeMap::new(),
        })
    }
}

fn field<const N: usize>(row: &Row<'_>, column: usize) -> Result<[u8; N], BackupError> {
    row.get(column).map_err(|_| BackupError::Source)
}

impl<F> BackupSource for SqlBackupSource<'_, F>
where
    F: FnMut(&str, DocumentId, [u8; 16]) -> Result<Option<BackupBlobFile>, BackupError>,
{
    fn manifest(&mut self) -> Result<Manifest, BackupError> {
        let mut documents = Vec::new();
        let mut blobs = Vec::new();
        self.files.clear();
        for (&module, view) in &self.modules {
            let mut stmt = view
                .tx
                .prepare("SELECT id,epoch,length(snapshot),snapshot FROM documents WHERE id NOT IN (SELECT doc FROM sync_retired) ORDER BY id")
                .map_err(|_| BackupError::Source)?;
            let mut rows = stmt.query([]).map_err(|_| BackupError::Source)?;
            while let Some(row) = rows.next().map_err(|_| BackupError::Source)? {
                if documents.len() + blobs.len() >= crate::backup_v1::MAX_ENTRIES {
                    return Err(BackupError::Source);
                }
                let id = field(row, 0)?;
                let epoch = u64::from_be_bytes(field(row, 1)?);
                let size = usize::try_from(row.get::<_, i64>(2).map_err(|_| BackupError::Source)?)
                    .map_err(|_| BackupError::Source)?;
                if size > view.budget.encoded_bytes {
                    return Err(BackupError::Source);
                }
                let mut packet = Packet {
                    doc_id: id,
                    epoch,
                    bytes: row.get(3).map_err(|_| BackupError::Source)?,
                };
                let entry = Entry::from_snapshot(&packet, view.replica, view.budget);
                packet.bytes.zeroize();
                let attachments = entry
                    .and_then(|entry| entry.attachments())
                    .map_err(|_| BackupError::Source)?;
                documents.push(Document {
                    module: module.to_owned(),
                    id,
                    epoch,
                    size: size as u64,
                });
                // Different attachment IDs may reference the same encrypted stream.
                let mut unique = BTreeMap::<_, AttachmentMetadata>::new();
                for item in attachments.into_values() {
                    if let Some(first) = unique.get(&item.blob_id) {
                        if first.size != item.size
                            || first.file_key.as_bytes() != item.file_key.as_bytes()
                        {
                            return Err(BackupError::Source);
                        }
                    } else {
                        unique.insert(item.blob_id, item);
                    }
                }
                for (blob_id, attachment) in unique {
                    if documents.len() + blobs.len() >= crate::backup_v1::MAX_ENTRIES {
                        return Err(BackupError::Source);
                    }
                    let size = if let Some(mut media) = (self.open_blob)(module, id, blob_id)? {
                        let selected = verify_media(&mut media, self.owner, id, &attachment)?;
                        let size = selected.stamp.len;
                        self.files
                            .insert((module.to_owned(), id, blob_id), selected);
                        Some(size)
                    } else {
                        None
                    };
                    blobs.push(Blob {
                        module: module.to_owned(),
                        doc_id: id,
                        id: blob_id,
                        size,
                    });
                }
            }
        }
        Ok(Manifest {
            owner: self.owner,
            created_at: self.created_at,
            modules: self.modules.keys().map(|s| (*s).to_owned()).collect(),
            documents,
            blobs,
        })
    }

    fn document(&mut self, doc: &Document) -> Result<Box<dyn Read + '_>, BackupError> {
        let view = self
            .modules
            .get(doc.module.as_str())
            .ok_or(BackupError::Source)?;
        if doc.size > view.budget.encoded_bytes as u64 {
            return Err(BackupError::Source);
        }
        let bytes: Vec<u8> = view
            .tx
            .query_row(
                "SELECT snapshot FROM documents WHERE id=?1 AND epoch=?2 AND length(snapshot)=?3 AND id NOT IN (SELECT doc FROM sync_retired)",
                params![doc.id, doc.epoch.to_be_bytes(), i64::try_from(doc.size).map_err(|_| BackupError::Source)?],
                |row| row.get(0),
            )
            .map_err(|_| BackupError::Source)?;
        Ok(Box::new(Cursor::new(Zeroizing::new(bytes))))
    }

    fn blob(&mut self, blob: &Blob) -> Result<Box<dyn Read + '_>, BackupError> {
        let selected = self
            .files
            .get(&(blob.module.clone(), blob.doc_id, blob.id))
            .ok_or(BackupError::Source)?;
        let media =
            (self.open_blob)(&blob.module, blob.doc_id, blob.id)?.ok_or(BackupError::Source)?;
        if Some(selected.stamp.len) != blob.size
            || FileStamp::read(&media.file).map_err(|_| BackupError::Source)? != selected.stamp
            || media.sha256.is_some_and(|d| d != selected.digest)
        {
            return Err(BackupError::Source);
        }
        Ok(Box::new(CheckedBlob {
            file: media.file,
            stamp: selected.stamp,
            remaining: selected.stamp.len,
            hash: Some((crate::Sha256Stream::default(), selected.digest)),
        }))
    }
}
