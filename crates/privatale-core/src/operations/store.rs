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
    NewerLayout,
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

use crate::sync_item_v1;
use std::collections::BTreeSet;
#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct EncryptedItem {
    pub context: sync_item_v1::Context,
    pub ciphertext: Vec<u8>,
}
/// One queued item ([`Outbox::queued`]).
#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Queued {
    pub item: EncryptedItem,
    /// `baseSeq` of an `epoch` item (sync-v1 §3).
    pub base_seq: Option<u64>,
    /// It was part of a push request, whatever the answer: an item never sent
    /// was never stored.
    pub sent: bool,
}
#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Delivery {
    pub seq: u64,
    pub item: EncryptedItem,
}
#[derive(Debug, PartialEq, Eq)]
pub enum ApplyResult {
    Applied(u64),
    Quarantined(u64),
    Gap,
    /// The item cannot be applied yet and stays in the inbox; the cursor did
    /// not move.
    PendingDependencies,
    /// The item cannot be applied yet (it depends on one not received, or
    /// its content is not valid). It is kept apart and the cursor passed it;
    /// only its document waits.
    Waiting(u64),
    /// A pulled epoch or purge needs the user's review. Notices were saved,
    /// the item is kept apart and the cursor passed it: only its document
    /// waits, and its later items queue behind it.
    NeedsReview(u64),
}
/// Why the server refused a pushed item (sync-v1 §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    DocPurged,
    StaleEpoch,
    StaleBase,
    EpochAhead,
    ItemConflict,
    BlobMissing,
}
/// What [`ApplyStore::checkpoint_document`] did with one document.
#[derive(Debug, PartialEq, Eq)]
pub enum DocumentReset {
    Installed,
    /// Authenticated ciphertext retained for a future reader.
    Parked,
    /// The document is unchanged; its review does not block the checkpoint.
    NeedsReview,
    /// The snapshot did not decrypt (KEY-03); nothing changed.
    Unverified,
}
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

/// Read a fresh view after each acknowledgment.
pub trait Outbox {
    fn queued(&self) -> Result<Vec<Queued>, Error>;
}
/// Persist a delivery before applying or acknowledging it.
pub trait Inbox {
    fn receive(&mut self, delivery: &Delivery) -> Result<bool, Error>;
}
/// The cursor is advanced only together with a durable disposition.
pub trait ApplyStore {
    fn cursor(&self) -> Result<u64, Error>;
    fn apply_next_at(
        &mut self,
        amk: &[u8; 32],
        version: u32,
        created_at: u64,
    ) -> Result<ApplyResult, Error>;
    fn begin_checkpoint(&mut self) -> Result<(), Error>;
    fn checkpoint_document(
        &mut self,
        covers: u64,
        snapshot: Option<&Delivery>,
        id: DocumentId,
        amk: &[u8; 32],
        version: u32,
        created_at: u64,
    ) -> Result<DocumentReset, Error>;
    fn finish_checkpoint(&mut self, covers: u64) -> Result<(), Error>;
}
/// Durable state transitions used by the replication machine.
pub trait ReplicationStore: ApplyStore {
    fn stream_id(&self) -> [u8; 16];
    fn transition_holds(&self) -> Result<BTreeSet<[u8; 16]>, Error>;
    fn mark_sent(&mut self, items: &[[u8; 16]]) -> Result<(), Error>;
    fn acknowledge_at(
        &mut self,
        item: [u8; 16],
        seq: u64,
        amk: &[u8; 32],
        version: u32,
    ) -> Result<(), Error>;
    fn refused(&mut self, item: [u8; 16], why: Refusal) -> Result<bool, Error>;

    fn quarantine_next(&mut self) -> Result<Option<u64>, Error>;
    fn relieve_waiting(
        &mut self,
        amk: &[u8; 32],
        version: u32,
        at: u64,
        through: u64,
    ) -> Result<bool, Error>;
    fn skip_empty(&mut self, through: u64) -> Result<u64, Error>;
    fn compaction_due(&self, changes: u64, bytes: u64) -> Result<Vec<DocumentId>, Error>;
    fn compaction_snapshot(
        &mut self,
        id: DocumentId,
        amk: &[u8; 32],
        version: u32,
    ) -> Result<Option<EncryptedItem>, Error>;
    fn snapshot_settled(&mut self, item: [u8; 16], seq: Option<u64>) -> Result<(), Error>;
    fn inflight_snapshots(&self) -> Result<Vec<EncryptedItem>, Error>;
    fn forget_requests(&self) -> Result<u64, Error>;
    fn initial_snapshot(&self) -> Result<Option<EncryptedItem>, Error>;
    fn verify_device_progress(&mut self, server_seq: u64) -> Result<(), Error>;
    fn retry_waiting(&mut self, amk: &[u8; 32], version: u32, now: u64) -> Result<(), Error>;
    fn waiting_items(&self) -> Result<u64, Error>;
    fn waiting_reviews(&self) -> Result<u64, Error>;
    fn prepare_forgets(&mut self, amk: &[u8; 32], version: u32) -> Result<u64, Error>;
    fn parked_items(&self) -> Result<u64, Error>;
    fn notice_count(&self) -> Result<u64, Error>;
}

pub(crate) mod payload;
