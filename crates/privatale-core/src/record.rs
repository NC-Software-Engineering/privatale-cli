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
//! Types every kind of record shares: its identifier, the resource budget
//! of one record, and the description of an encrypted file attached to it.
//! No record model, storage or I/O.
use std::fmt;
use zeroize::Zeroize;

pub type DocumentId = [u8; 16];

/// Explicit resource budgets supplied by the embedding application. These are
/// not new product size limits. Encoded-size limits do not bound decoder CPU/RSS.
#[derive(Clone, Copy, Debug)]
pub struct Budget {
    pub encoded_bytes: usize,
    /// Current Markdown plus current attachment captions (including tombstones).
    pub text_bytes: usize,
}

pub type AttachmentId = [u8; 16];

/// Caller supplies a CSPRNG-generated file key. Debug is deliberately redacted;
/// this wrapper does not claim to wipe copies retained in CRDT history/snapshots.
#[derive(Clone)]
pub struct FileKey([u8; 32]);
impl FileKey {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
impl Drop for FileKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
impl fmt::Debug for FileKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileKey([REDACTED])")
    }
}

pub struct AttachmentMetadata {
    pub id: AttachmentId,
    pub blob_id: [u8; 16],
    pub mime: String,
    pub size: u64,
    pub created_at: u64,
    pub file_name: Option<String>,
    pub caption: String,
    pub file_key: FileKey,
    pub deleted: bool,
}
impl fmt::Debug for AttachmentMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentMetadata")
            .field("id", &self.id)
            .field("deleted", &self.deleted)
            .finish_non_exhaustive()
    }
}
