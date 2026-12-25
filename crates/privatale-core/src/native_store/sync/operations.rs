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
//! The native store as the store of the shared operations layer.
use super::*;
use crate::{
    documents::{query::Query, tags::Catalog, tree::Node},
    operations::{Key, store},
    record::Budget,
};

impl store::RecordStore for SyncStore {
    fn replica(&self) -> Replica {
        SyncStore::replica(self)
    }
    fn budget(&self) -> Budget {
        self.store.budget
    }
    fn load(&self, id: DocumentId) -> Result<Option<StoredEntry>, Error> {
        SyncStore::load(self, id)
    }
    fn is_retired(&self, id: DocumentId) -> Result<bool, Error> {
        SyncStore::is_retired(self, id)
    }
    fn local_commit(
        &mut self,
        entry: &Entry,
        expected: Option<u64>,
        key: Key,
    ) -> Result<(), Error> {
        SyncStore::local_commit(self, entry, expected, key.amk, key.version).map(|_| ())
    }
    fn purge_confirmed(
        &mut self,
        id: DocumentId,
        expected: u64,
        key: Key,
        now_unix_seconds: u64,
        discard_unapplied: bool,
    ) -> Result<(), Error> {
        SyncStore::purge_confirmed(
            self,
            id,
            expected,
            key.amk,
            key.version,
            now_unix_seconds,
            discard_unapplied,
        )
    }
}

impl store::Store for SyncStore {
    fn is_local(&self) -> bool {
        SyncStore::is_local(self)
    }
    fn journal_node(&self, id: DocumentId) -> Result<Option<Node>, Error> {
        SyncStore::journal_node(self, id)
    }
    fn journal_date_page(
        &self,
        after: Option<&JournalDateKey>,
        since: Option<&str>,
        until: Option<&str>,
        undated: Option<bool>,
        legacy_order: bool,
        parent: Option<DocumentId>,
    ) -> Result<Vec<JournalDateKey>, Error> {
        self.journal_date_page_filtered(after, since, until, undated, legacy_order, parent)
    }
    fn search_query(
        &self,
        query: &Query,
        catalog: Option<&Catalog>,
    ) -> Result<Vec<DocumentId>, Error> {
        SyncStore::search_query(self, query, catalog)
    }
    fn sync_review(&self, id: DocumentId) -> Result<Option<SyncReview>, Error> {
        SyncStore::sync_review(self, id)
    }
    fn sync_reviews(&self) -> Result<Vec<SyncReview>, Error> {
        SyncStore::sync_reviews(self)
    }
    fn request_forget(&mut self, id: DocumentId, expected: u64) -> Result<(), Error> {
        SyncStore::request_forget(self, id, expected)
    }
    fn forget_history(&mut self, id: DocumentId, expected: u64, key: Key) -> Result<(), Error> {
        SyncStore::forget_history(self, id, expected, key.amk, key.version).map(|_| ())
    }
}

impl store::ReviewStore for SyncStore {
    type PreparedCopy = PreparedReviewCopy;

    fn commit_review(
        &mut self,
        review: SyncReview,
        copy: Option<Self::PreparedCopy>,
        key: Key,
        now: u64,
    ) -> Result<SyncReviewResolution, Error> {
        let choice = match copy {
            None => SyncReviewChoice::AcceptRemote,
            Some(copy) => SyncReviewChoice::KeepCopy(copy),
        };
        self.resolve_sync_review(review, choice, key.amk, key.version, now)
    }
}

impl store::ModuleStore for SyncStore {
    fn document_page(&self, after: Option<DocumentId>) -> Result<Vec<DocumentId>, Error> {
        SyncStore::document_page(self, after)
    }
}

impl crate::operations::tags::TagMigrationStore for SyncStore {
    fn pending_tag_names(&self) -> Result<Vec<DocumentId>, Error> {
        SyncStore::pending_tag_names(self)
    }
    fn commit_migrated_tags(
        &mut self,
        entry: &Entry,
        revision: u64,
        key: Key,
    ) -> Result<u64, Error> {
        self.local_commit(entry, Some(revision), key.amk, key.version)
            .map(|commit| commit.revision)
    }
    fn finish_tag_names(&mut self, id: DocumentId, revision: u64) -> Result<(), Error> {
        SyncStore::finish_tag_names(self, id, revision)
    }
}

impl store::Outbox for LockedMailbox {
    fn queued(&self) -> Result<Vec<Queued>, Error> {
        LockedMailbox::queued(self)
    }
}
impl store::Inbox for MailboxTransport {
    fn receive(&mut self, d: &Delivery) -> Result<bool, Error> {
        MailboxTransport::receive(self, d)
    }
}
impl store::ApplyStore for SyncStore {
    fn cursor(&self) -> Result<u64, Error> {
        SyncStore::cursor(self)
    }
    fn apply_next_at(
        &mut self,
        amk: &[u8; 32],
        version: u32,
        created_at: u64,
    ) -> Result<ApplyResult, Error> {
        SyncStore::apply_next_at(self, amk, version, created_at)
    }
    fn begin_checkpoint(&mut self) -> Result<(), Error> {
        SyncStore::begin_checkpoint(self)
    }
    fn checkpoint_document(
        &mut self,
        covers: u64,
        snapshot: Option<&Delivery>,
        id: DocumentId,
        amk: &[u8; 32],
        version: u32,
        created_at: u64,
    ) -> Result<DocumentReset, Error> {
        SyncStore::checkpoint_document(self, covers, snapshot, id, amk, version, created_at)
    }
    fn finish_checkpoint(&mut self, covers: u64) -> Result<(), Error> {
        SyncStore::finish_checkpoint(self, covers)
    }
}
impl store::ReplicationStore for SyncStore {
    fn stream_id(&self) -> [u8; 16] {
        SyncStore::stream_id(self)
    }
    fn transition_holds(&self) -> Result<BTreeSet<[u8; 16]>, Error> {
        SyncStore::transition_holds(self)
    }
    fn mark_sent(&mut self, items: &[[u8; 16]]) -> Result<(), Error> {
        SyncStore::mark_sent(self, items)
    }
    fn acknowledge_at(
        &mut self,
        item: [u8; 16],
        seq: u64,
        amk: &[u8; 32],
        version: u32,
    ) -> Result<(), Error> {
        SyncStore::acknowledge_at(self, item, seq, amk, version)
    }
    fn refused(&mut self, item: [u8; 16], why: Refusal) -> Result<bool, Error> {
        SyncStore::refused(self, item, why)
    }

    fn quarantine_next(&mut self) -> Result<Option<u64>, Error> {
        SyncStore::quarantine_next(self)
    }
    fn relieve_waiting(
        &mut self,
        amk: &[u8; 32],
        version: u32,
        at: u64,
        through: u64,
    ) -> Result<bool, Error> {
        SyncStore::relieve_waiting(self, amk, version, at, through)
    }
    fn skip_empty(&mut self, through: u64) -> Result<u64, Error> {
        SyncStore::skip_empty(self, through)
    }
    fn compaction_due(&self, changes: u64, bytes: u64) -> Result<Vec<DocumentId>, Error> {
        SyncStore::compaction_due(self, changes, bytes)
    }
    fn compaction_snapshot(
        &mut self,
        id: DocumentId,
        amk: &[u8; 32],
        version: u32,
    ) -> Result<Option<EncryptedItem>, Error> {
        SyncStore::compaction_snapshot(self, id, amk, version)
    }
    fn snapshot_settled(&mut self, item: [u8; 16], seq: Option<u64>) -> Result<(), Error> {
        SyncStore::snapshot_settled(self, item, seq)
    }
    fn inflight_snapshots(&self) -> Result<Vec<EncryptedItem>, Error> {
        SyncStore::inflight_snapshots(self)
    }
    fn forget_requests(&self) -> Result<u64, Error> {
        SyncStore::forget_requests(self)
    }
    fn initial_snapshot(&self) -> Result<Option<EncryptedItem>, Error> {
        SyncStore::initial_snapshot(self)
    }
    fn verify_device_progress(&mut self, server_seq: u64) -> Result<(), Error> {
        SyncStore::verify_device_progress(self, server_seq)
    }
    fn retry_waiting(&mut self, amk: &[u8; 32], version: u32, now: u64) -> Result<(), Error> {
        SyncStore::retry_waiting(self, amk, version, now)
    }
    fn waiting_items(&self) -> Result<u64, Error> {
        SyncStore::waiting_items(self)
    }
    fn waiting_reviews(&self) -> Result<u64, Error> {
        SyncStore::waiting_reviews(self)
    }
    fn prepare_forgets(&mut self, amk: &[u8; 32], version: u32) -> Result<u64, Error> {
        SyncStore::prepare_forgets(self, amk, version)
    }
    fn parked_items(&self) -> Result<u64, Error> {
        SyncStore::parked_items(self)
    }
    fn notice_count(&self) -> Result<u64, Error> {
        self.notices().map(|n| n.len() as u64)
    }
}
