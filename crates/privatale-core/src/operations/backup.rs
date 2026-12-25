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
//! Snapshot inventory. Keep only descriptors between the two passes.
use super::store::{ModuleStore, StoredEntry};
use crate::{backup_v1::*, blob_v1, recovery_v1::BackupWriterKeys};
use std::io::{Cursor, Read, Write};
pub fn encode(
    out: impl Write,
    source: &mut impl BackupSource,
    code_id: &[u8; 16],
    keys: &BackupWriterKeys,
    fill: &mut crate::EntropySource<'_>,
) -> Result<(), Error> {
    let mut coins = crate::amk_v1::Coins::with_entropy(fill).map_err(|_| Error::Source)?;
    crate::backup_v1::encode(out, source, code_id, keys, &mut coins)
}
pub(super) fn visit<E>(
    s: &impl ModuleStore,
    error: impl Fn() -> E,
    mut f: impl FnMut([u8; 16], StoredEntry) -> Result<(), E>,
) -> Result<(), E> {
    let mut after = None;
    loop {
        let page = s.document_page(after).map_err(|_| error())?;
        if page.is_empty() {
            return Ok(());
        }
        for id in page {
            if after.is_some_and(|last| last >= id) {
                return Err(error());
            }
            after = Some(id);
            if !s.is_retired(id).map_err(|_| error())? {
                f(id, s.load(id).map_err(|_| error())?.ok_or_else(&error)?)?
            }
        }
    }
}
pub trait Media {
    fn open(
        &mut self,
        doc: [u8; 16],
        metadata: &crate::record::AttachmentMetadata,
    ) -> Result<Box<dyn Read + '_>, Error>;
}
pub struct View<'a, S, M> {
    pub owner: [u8; 16],
    pub created_at: i64,
    pub stores: &'a [(&'a str, &'a S)],
    pub media: M,
}
impl<S: ModuleStore, M: Media> View<'_, S, M> {
    fn row(&self, label: &str, id: [u8; 16]) -> Result<StoredEntry, Error> {
        self.stores
            .iter()
            .find(|(l, _)| *l == label)
            .ok_or(Error::Source)?
            .1
            .load(id)
            .map_err(|_| Error::Source)?
            .ok_or(Error::Source)
    }
}
impl<S: ModuleStore, M: Media> BackupSource for View<'_, S, M> {
    fn manifest(&mut self) -> Result<Manifest, Error> {
        let mut documents = vec![];
        let mut blobs = vec![];
        let mut modules = vec![];
        for &(label, s) in self.stores {
            modules.push(label.into());
            visit(
                s,
                || Error::Source,
                |id, row| {
                    if documents.len() + blobs.len() >= MAX_ENTRIES {
                        return Err(Error::Source);
                    }
                    let packet = row.entry.snapshot().map_err(|_| Error::Source)?;
                    documents.push(Document {
                        module: label.into(),
                        id,
                        epoch: packet.epoch,
                        size: packet.bytes.len() as u64,
                    });
                    let items = row.entry.attachments().map_err(|_| Error::Source)?;
                    let mut seen = std::collections::BTreeMap::new();
                    for m in items.values() {
                        if let Some(first) = seen.insert(m.blob_id, m) {
                            if first.size != m.size
                                || first.file_key.as_bytes() != m.file_key.as_bytes()
                            {
                                return Err(Error::Source);
                            }
                            continue;
                        }
                        if documents.len() + blobs.len() >= MAX_ENTRIES {
                            return Err(Error::Source);
                        }
                        blobs.push(Blob {
                            module: label.into(),
                            doc_id: id,
                            id: m.blob_id,
                            size: Some(blob_v1::sizes(m.size).map_err(|_| Error::Source)?.2),
                        });
                    }
                    Ok(())
                },
            )?
        }
        Ok(Manifest {
            owner: self.owner,
            created_at: self.created_at,
            modules,
            documents,
            blobs,
        })
    }
    fn document(&mut self, d: &Document) -> Result<Box<dyn Read + '_>, Error> {
        let packet = self
            .row(&d.module, d.id)?
            .entry
            .snapshot()
            .map_err(|_| Error::Source)?;
        Ok(Box::new(Cursor::new(packet.bytes)))
    }
    fn blob(&mut self, b: &Blob) -> Result<Box<dyn Read + '_>, Error> {
        let items = self
            .row(&b.module, b.doc_id)?
            .entry
            .attachments()
            .map_err(|_| Error::Source)?;
        self.media.open(
            b.doc_id,
            items
                .values()
                .find(|m| m.blob_id == b.id)
                .ok_or(Error::Source)?,
        )
    }
}
