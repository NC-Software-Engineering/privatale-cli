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
