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
//! What the operations need from a store of one stream of documents.
//!
//! The native store implements [`Store`]. The types here have no dependency
//! on a database, so the operations compile for every target.
use super::Key;
use crate::{
    documents::{
        DocumentId, Entry, Replica, dates::JournalDateKey, query::Query, tags::Catalog, tree::Node,
    },
    record::{AttachmentId, Budget},
    references::TargetState,
};

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Io,
    UnsafePath,
    InvalidIdentity,
    Database,
    WrongOwner,
    WrongMailbox,
    ReleaseInProgress,
    RestoreRequired,
    InvalidSchema,
    /// A pre-migration copy could not be verified, published or removed.
    MigrationBackup,
    StaleRevision,
    CursorRewind,
    WrongEpoch,
    InvalidDocument,
    /// Authenticated typed body requires an unavailable module, schema or rule version.
    UnsupportedBody,
    Crypto,
    EntropyUnavailable,
    CounterExhausted,
    InvalidSequence,
    QueueFull,
    /// An item needs an AMK version the caller has not provided (CONF-13).
    MissingKey,
    /// The document holds an item this device has not applied: one it put
    /// aside for a missing AMK version (KEY-03) or one still waiting in its
    /// inbox. It has not seen everything, so it must not delete the document
    /// for everyone (sync-v1 §5.7).
    Unseen,
}

pub struct StoredEntry {
    pub entry: Entry,
    pub revision: u64,
}

/// The selected transition and the revision the user is choosing about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncReview {
    pub document: DocumentId,
    pub revision: u64,
    /// The server sequence, or an opaque selector above the server sequence
    /// range for a checkpoint purge without a delivered marker.
    pub sequence: u64,
    pub purge: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentOmission {
    Missing,
    Corrupt,
}

#[derive(Debug, PartialEq, Eq)]
pub struct OmittedAttachment {
    /// The stable attachment ID on the original record, not a blob ID.
    pub id: AttachmentId,
    pub reason: AttachmentOmission,
}

#[derive(Debug)]
pub struct SyncReviewResolution {
    pub copy: Option<DocumentId>,
    pub missing_attachments: u64,
    pub omitted_attachments: Vec<OmittedAttachment>,
    /// The decision committed, but the separate follower transaction failed.
    /// Its rows remain durable. This is not a promise that retrying will fix
    /// the failure, nor an indication that every follower applied when false:
    /// a refused item can be marked Unapplied by a successful transaction.
    pub followers_deferred: bool,
}

/// One open stream of documents: the journal, or a module.
pub trait RecordStore {
    fn replica(&self) -> Replica;
    fn budget(&self) -> Budget;

    /// None for a record that is not here or was purged.
    fn load(&self, id: DocumentId) -> Result<Option<StoredEntry>, Error>;
    fn is_retired(&self, id: DocumentId) -> Result<bool, Error>;
    /// Store the entry and queue its change in one transaction. `expected`
    /// is the revision the entry was loaded at, or None for a new record.
    fn local_commit(&mut self, entry: &Entry, expected: Option<u64>, key: Key)
    -> Result<(), Error>;
    fn purge_confirmed(
        &mut self,
        id: DocumentId,
        expected: u64,
        key: Key,
        now_unix_seconds: u64,
        discard_unapplied: bool,
    ) -> Result<(), Error>;
}

/// Journal projections, synchronization and history operations.
pub trait Store: RecordStore {
    /// No account: a commit queues nothing and there is no server to ask.
    fn is_local(&self) -> bool;
    /// The parent and trash state of a journal entry. None: not an entry here.
    fn journal_node(&self, id: DocumentId) -> Result<Option<Node>, Error>;
    /// The next keys after `after` in date order, at most one bounded page.
    /// `undated`: only undated entries, only dated ones, or both when None.
    /// `legacy_order` orders by exact day and ID, as module lists do.
    fn journal_date_page(
        &self,
        after: Option<&JournalDateKey>,
        since: Option<&str>,
        until: Option<&str>,
        undated: Option<bool>,
        legacy_order: bool,
        parent: Option<DocumentId>,
    ) -> Result<Vec<JournalDateKey>, Error>;
    fn search_query(
        &self,
        query: &Query,
        catalog: Option<&Catalog>,
    ) -> Result<Vec<DocumentId>, Error>;
    /// The transition of this document that waits for the user's decision.
    fn sync_review(&self, id: DocumentId) -> Result<Option<SyncReview>, Error>;
    fn sync_reviews(&self) -> Result<Vec<SyncReview>, Error>;

    /// Ask the server to order a forget of the document's history. Only for a
    /// store that syncs.
    fn request_forget(&mut self, id: DocumentId, expected: u64) -> Result<(), Error>;
    /// Forget the document's history at once. Never for a store that syncs.
    fn forget_history(&mut self, id: DocumentId, expected: u64, key: Key) -> Result<(), Error>;
    /// What this store knows about a link target. A caller with no store for
    /// the target's module has no observation and reports Unknown itself.
    fn reference_state(&self, id: DocumentId) -> Result<TargetState, Error> {
        if self.is_retired(id)? {
            return Ok(TargetState::Purged);
        }
        let deleted = self
            .load(id)?
            .map(|saved| saved.entry.is_deleted())
            .transpose()
            .map_err(|_| Error::InvalidDocument)?;
        Ok(TargetState::from_local(deleted, false))
    }
}

/// A module catalogue can enumerate its records in ascending ID order.
pub trait ModuleStore: RecordStore {
    fn document_page(&self, after: Option<DocumentId>) -> Result<Vec<DocumentId>, Error>;
}

/// Commit a decision only if the selected transition and revision still match.
pub trait ReviewStore: Store {
    type PreparedCopy;

    fn commit_review(
        &mut self,
        review: SyncReview,
        copy: Option<Self::PreparedCopy>,
        key: Key,
        now: u64,
    ) -> Result<SyncReviewResolution, Error>;
}
