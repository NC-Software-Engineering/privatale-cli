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

//! Shared authenticated streaming reader for native files and browser chunks.
use privatale_core::{
    blob_v1::{self, Context, Reader},
    record::{AttachmentMetadata, DocumentId},
};
use std::io::Read;
use zeroize::Zeroizing;
const HEADER: usize = 45;
const RECORD: usize = 40 + blob_v1::CHUNK;
pub fn context(owner: [u8; 16], doc: DocumentId, blob: [u8; 16]) -> Context {
    Context::Media {
        owner_id: owner,
        doc_id: doc,
        blob_id: blob,
        format_version: 1,
    }
}

pub fn read<E>(
    owner: [u8; 16],
    doc: DocumentId,
    m: &AttachmentMetadata,
    file: &mut impl Read,
    error: impl Fn(bool) -> E,
    mut consume: impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<(), E> {
    let invalid = || error(false);
    let io = |e: std::io::Error| error(e.kind() != std::io::ErrorKind::UnexpectedEof);
    let mut size = 0;
    let (_, records, total) = blob_v1::sizes(m.size).map_err(|_| invalid())?;
    let mut header = [0; HEADER];
    file.read_exact(&mut header).map_err(io)?;
    let mut reader = Reader::new(
        context(owner, doc, m.blob_id),
        m.file_key.as_bytes(),
        &header,
    )
    .map_err(|_| invalid())?;
    let padded = total - HEADER as u64 - 40 * records;
    let mut buf = Zeroizing::new(vec![0; RECORD]);
    for i in 0..records {
        let len = 40 + (padded - i * blob_v1::CHUNK as u64).min(blob_v1::CHUNK as u64) as usize;
        file.read_exact(&mut buf[..len]).map_err(io)?;
        let body = reader
            .authenticated_prefix(&buf[..len])
            .map_err(|_| invalid())?;
        size += body.len() as u64;
        consume(&body)?;
    }
    if size != m.size {
        return Err(invalid());
    }
    reader.finish().map_err(|_| invalid())
}

/// Pass through original ciphertext only after authenticating each record.
pub struct Verified<R> {
    input: R,
    reader: Reader,
    remaining: u64,
    plaintext: u64,
    pending: std::io::Cursor<Vec<u8>>,
}
impl<R: Read> Verified<R> {
    pub fn new(
        mut input: R,
        owner: [u8; 16],
        doc: DocumentId,
        m: &AttachmentMetadata,
    ) -> std::io::Result<Self> {
        let invalid = || std::io::Error::other("media header");
        let (_, _, total) = blob_v1::sizes(m.size).map_err(|_| invalid())?;
        let mut header = vec![0; HEADER];
        input.read_exact(&mut header)?;
        let reader = Reader::new(
            context(owner, doc, m.blob_id),
            m.file_key.as_bytes(),
            &header,
        )
        .map_err(|_| invalid())?;
        Ok(Self {
            input,
            reader,
            plaintext: m.size,
            remaining: total - HEADER as u64,
            pending: std::io::Cursor::new(header),
        })
    }
}
impl<R: Read> Read for Verified<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let n = self.pending.read(out)?;
        if n > 0 || out.is_empty() || self.remaining == 0 {
            return Ok(n);
        }
        let invalid = || std::io::Error::other("media record");
        let len = self.remaining.min(RECORD as u64) as usize;
        let buf = self.pending.get_mut();
        buf.resize(len, 0);
        self.input.read_exact(buf)?;
        let body = self
            .reader
            .authenticated_prefix(buf)
            .map_err(|_| invalid())?;
        self.plaintext = self
            .plaintext
            .checked_sub(body.len() as u64)
            .ok_or_else(invalid)?;
        self.remaining -= len as u64;
        if self.remaining == 0 {
            if self.plaintext != 0 {
                return Err(invalid());
            }
            self.reader.finish().map_err(|_| invalid())?
        }
        self.pending.set_position(0);
        self.pending.read(out)
    }
}
