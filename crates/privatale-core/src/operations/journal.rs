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
//! The journal operations of the contract: records, dates, sub-records,
//! lists, trash and the review of a pulled change.
//!
//! The checks of each operation run in the order the contract gives, so a
//! request that is wrong in two ways gets the same code from every host.
//!
//! Three things still come from the host as arguments and move here with
//! their own operations: the tag catalogue (a module store), the other
//! modules' stores (link states and backlinks) and the attachment files.
use super::{
    Code, Host, Key, Result, format_id, parse_id,
    store::{
        AttachmentOmission, Error as StoreError, ReviewStore, Store, StoredEntry, SyncReview,
        SyncReviewResolution,
    },
};
use crate::{
    documents::{
        self, DocumentId, Entry, PurgeEligibility, ReviewChoice, ai_access,
        dates::{JournalDateKey, interval, valid_date},
        links,
        query::{Predicate, Query, Term},
        tags::{Catalog, Filter},
        tree,
    },
    markdown::Markdown,
    references::{self, Document, TargetState},
    stream_v1::JOURNAL,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// `summaries`: the most records of one request and characters of a text.
const SUMMARY_LIMIT: usize = 200;
const EXCERPT: usize = 160;

/// The most rows that the unpaged `list` returns.
const LIST_LIMIT: usize = 10_000;

pub fn store_code(error: StoreError) -> Code {
    match error {
        StoreError::QueueFull => Code::QUEUE_FULL,
        StoreError::StaleRevision => Code::STALE_REVISION,
        StoreError::MigrationBackup => Code::MIGRATION_BACKUP,
        _ => Code::STORE,
    }
}

fn document_code(_: documents::Error) -> Code {
    Code::DOCUMENT
}

/// A failed write whose store also reports a pre-migration copy problem.
fn write_code(error: StoreError) -> Code {
    store_code(error)
}

/// A journal operation sees only journal entries; any other kind of record
/// in the store does not exist for it.
pub fn entry_only(saved: StoredEntry) -> Result<StoredEntry> {
    if saved.entry.kind().map_err(document_code)? != "entry" {
        return Err(Code::NOT_FOUND);
    }
    Ok(saved)
}

fn open<S: Store>(store: &S, id: &str) -> Result<(DocumentId, StoredEntry)> {
    let id = parse_id(id)?;
    let saved = store.load(id).map_err(store_code)?.ok_or(Code::NOT_FOUND)?;
    Ok((id, entry_only(saved)?))
}

/// The record a write is based on. The caller sends the revision it read.
fn open_at<S: Store>(
    store: &S,
    id: &str,
    revision: Option<u64>,
) -> Result<(DocumentId, StoredEntry)> {
    let (id, saved) = open(store, id)?;
    if revision != Some(saved.revision) {
        return Err(Code::STALE_REVISION);
    }
    Ok((id, saved))
}

fn not_in_trash(entry: &Entry) -> Result<()> {
    if entry.is_deleted().map_err(document_code)? {
        return Err(Code::DELETED);
    }
    Ok(())
}

fn commit<S: Store>(store: &mut S, saved: &StoredEntry, key: Key) -> Result<()> {
    store
        .local_commit(&saved.entry, Some(saved.revision), key)
        .map_err(store_code)?;
    Ok(())
}

/// What a write did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Saved {
    Saved,
    /// The record already had the requested value; nothing was stored.
    Unchanged,
}

impl Saved {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Saved => "saved",
            Self::Unchanged => "unchanged",
        }
    }
}

/// The parent of a new or moved record: it exists, is a journal entry, is not
/// in trash and, for a move, is not the record itself or one of its
/// descendants.
pub fn checked_parent<S: Store>(
    store: &S,
    child: Option<DocumentId>,
    text: &str,
) -> Result<DocumentId> {
    let parent = parse_id(text)?;
    let first = store
        .journal_node(parent)
        .map_err(store_code)?
        .ok_or(Code::NOT_FOUND)?;
    if first.deleted {
        return Err(Code::DELETED);
    }
    let Some(child) = child else {
        return Ok(parent);
    };
    let mut next = Some(parent);
    let mut seen = BTreeSet::new();
    while let Some(id) = next {
        if id == child {
            return Err(Code::PARENT_CYCLE);
        }
        // Concurrent moves can already have stored a cycle; stop at it.
        if !seen.insert(id) {
            break;
        }
        next = if id == parent {
            first.parent
        } else {
            store
                .journal_node(id)
                .map_err(store_code)?
                .and_then(|n| n.parent)
        };
    }
    Ok(parent)
}

/// `begin-new`: check the parent before the user writes the text.
pub fn begin_new<S: Store>(store: &S, parent: Option<&str>) -> Result<()> {
    if let Some(parent) = parent {
        checked_parent(store, None, parent)?;
    }
    Ok(())
}

/// A new record that is not stored yet.
pub struct Draft(Entry);

impl Draft {
    pub fn id(&self) -> DocumentId {
        self.0.id()
    }
    /// For the host's tag assignment, until the tag catalogue is an
    /// operation of this layer.
    pub fn entry_mut(&mut self) -> &mut Entry {
        &mut self.0
    }
}

/// First half of `add`: the checked record, before its tags.
pub fn draft<S: Store>(
    store: &S,
    host: &impl Host,
    date: &str,
    body: &str,
    parent: Option<&str>,
) -> Result<Draft> {
    interval(date).map_err(|_| Code::DATE)?;
    let id = host.new_id()?;
    let mut entry = Entry::create(
        id,
        1,
        store.replica(),
        store.budget(),
        host.now_ms()? / 1000,
        date,
        body,
    )
    .map_err(document_code)?;
    if let Some(parent) = parent {
        let parent = checked_parent(store, None, parent)?;
        entry
            .set_journal_parent(Some(parent))
            .map_err(document_code)?;
    }
    Ok(Draft(entry))
}

/// Second half of `add`: store the draft. Returns the new ID.
pub fn add<S: Store>(
    store: &mut S,
    host: &impl Host,
    key: Key,
    mut draft: Draft,
) -> Result<DocumentId> {
    draft
        .0
        .edit_at(host.now_ms()?, |_| Ok(()))
        .map_err(document_code)?;
    store
        .local_commit(&draft.0, None, key)
        .map_err(store_code)?;
    Ok(draft.id())
}

/// `revision`: the current revision, read before a write.
pub fn revision<S: Store>(store: &S, id: &str) -> Result<u64> {
    Ok(open(store, id)?.1.revision)
}

/// The Markdown of a record and the revision it was read at.
#[derive(Debug, PartialEq, Eq)]
pub struct Text {
    pub body: String,
    pub revision: u64,
}

/// `show`.
pub fn show<S: Store>(store: &S, id: &str) -> Result<Text> {
    let (_, saved) = open(store, id)?;
    saved
        .entry
        .plaintext_export()
        .map_err(|_| Code::ENCRYPTED_ONLY)?;
    Ok(Text {
        body: saved.entry.markdown(),
        revision: saved.revision,
    })
}

/// Change journal membership only after checking editability and revision.
pub fn set_tag<S: Store>(
    store: &mut S,
    id: &str,
    revision: Option<u64>,
    key: Key,
    catalog: impl FnOnce(&mut S) -> Result<Catalog>,
    membership: (Option<&str>, Option<bool>),
    host: &impl Host,
) -> Result<()> {
    let (_, mut saved) = open(store, id)?;
    saved
        .entry
        .plaintext_export()
        .map_err(|_| Code::ENCRYPTED_ONLY)?;
    not_in_trash(&saved.entry)?;
    if revision != Some(saved.revision) {
        return Err(Code::STALE_REVISION);
    }
    let (tag, present) = membership;
    let tag = catalog(store)?
        .resolve(parse_id(tag.ok_or(Code::USAGE)?)?)
        .ok_or(Code::NOT_FOUND)?;
    let present = present.ok_or(Code::USAGE)?;
    saved
        .entry
        .edit_at(host.now_ms()?, |e| e.set_tag_id(tag, present))
        .map_err(document_code)?;
    commit(store, &saved, key)
}

/// `begin-edit`: the text for an editor. A record in trash is not edited.
pub fn begin_edit<S: Store>(store: &S, id: &str) -> Result<Text> {
    let (_, saved) = open(store, id)?;
    saved
        .entry
        .plaintext_export()
        .map_err(|_| Code::ENCRYPTED_ONLY)?;
    not_in_trash(&saved.entry)?;
    Ok(Text {
        body: saved.entry.markdown(),
        revision: saved.revision,
    })
}

/// `view`: the Markdown, then one line for each internal link with what is
/// known about its target. `modules` answers for the targets of one other
/// module, in the given order; a module without a local store is Unknown.
pub fn view<S: Store>(
    store: &S,
    id: &str,
    modules: impl FnMut(&'static str, &[Document]) -> Result<Vec<TargetState>>,
) -> Result<Text> {
    let text = view_text(store, id)?;
    render_links(store, text, modules)
}

/// Read the record before the agent marks the session active and opens linked stores.
pub fn view_text<S: Store>(store: &S, id: &str) -> Result<Text> {
    let (_, saved) = open(store, id)?;
    Ok(Text {
        body: saved.entry.markdown(),
        revision: saved.revision,
    })
}

pub fn render_links<S: Store>(
    store: &S,
    mut text: Text,
    mut modules: impl FnMut(&'static str, &[Document]) -> Result<Vec<TargetState>>,
) -> Result<Text> {
    use std::fmt::Write;
    let body = &mut text.body;
    let mut groups = BTreeMap::new();
    for doc in links::targets(body) {
        groups
            .entry(doc.module())
            .or_insert_with(Vec::new)
            .push(doc);
    }
    for (label, docs) in groups {
        let states = if label == JOURNAL {
            docs.iter()
                .map(|doc| store.reference_state(doc.id()).map_err(store_code))
                .collect::<Result<Vec<_>>>()?
        } else {
            modules(label, &docs)?
        };
        if states.len() != docs.len() {
            return Err(Code::STORE);
        }
        for (doc, state) in docs.iter().zip(states) {
            write!(body, "\n[{}: {}]", doc, state.as_str()).expect("write to String");
        }
    }
    Ok(text)
}

/// One record in a list: the contract's journal row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Row {
    pub id: String,
    pub date: String,
    pub revision: u64,
    pub deleted: bool,
    pub needs_review: bool,
    /// `journal/<ID>` of the record this one is a copy of.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_of: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_of_revision: Option<u64>,
    /// Unix seconds. Only in the trash list of a profile with an account.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purge_eligible_at: Option<u64>,
    /// Only in a tree page.
    #[serde(flatten)]
    pub place: Option<Place>,
}

/// Where a row stands in a tree page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Place {
    /// The parent the row is shown under. None at the root, and for a row
    /// whose stored parent is missing, in trash or part of a cycle.
    pub parent: Option<String>,
    pub depth: usize,
    pub stored_parent: Option<String>,
    pub parent_state: Option<&'static str>,
}

fn copy_origin(row: &mut Row, entry: &Entry) -> Result<()> {
    if let Some((source, revision)) = entry.copy_origin().map_err(document_code)? {
        row.copy_of = Some(
            Document::new(JOURNAL, source)
                .map_err(|_| Code::DOCUMENT)?
                .to_string(),
        );
        row.copy_of_revision = Some(revision);
    }
    Ok(())
}

/// The row of one loaded record, as `show-json` and `list` give it.
pub fn row(id: DocumentId, saved: &StoredEntry) -> Result<Row> {
    let entry = &saved.entry;
    let mut row = Row {
        id: format_id(&id),
        revision: saved.revision,
        date: entry.entry_date().map_err(document_code)?,
        deleted: entry.is_deleted().map_err(document_code)?,
        needs_review: entry.review().map_err(document_code)?.is_some(),
        copy_of: None,
        copy_of_revision: None,
        purge_eligible_at: None,
        place: None,
    };
    copy_origin(&mut row, entry)?;
    Ok(row)
}

/// One tag of a record. A tag that is missing from the catalogue has no name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Label {
    pub id: String,
    pub name: Option<String>,
}

/// What a list or a search result shows about a record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    #[serde(flatten)]
    pub row: Row,
    /// Unix seconds, in decimal.
    pub created_at: String,
    /// The start of the visible text. None for a record whose text is not
    /// disclosed.
    pub excerpt: Option<String>,
    pub tags: Vec<Label>,
}

/// `summaries`: the named records in the given order, also from trash. A
/// record that does not exist (any more) is left out.
pub fn summaries<S: Store>(store: &S, ids: &[&str], catalog: &Catalog) -> Result<Vec<Summary>> {
    if ids.len() > SUMMARY_LIMIT {
        return Err(Code::USAGE);
    }
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        let (id, saved) = match open(store, id) {
            Err(Code::NOT_FOUND) => continue,
            other => other?,
        };
        let entry = &saved.entry;
        // Two references can lead to one tag after a merge of names.
        let mut tags = BTreeMap::new();
        for (tag, (_, present)) in entry.tag_references().map_err(document_code)? {
            if !present {
                continue;
            }
            let tag = catalog.resolve(tag).unwrap_or(tag);
            tags.insert(tag, catalog.tags.get(&tag).map(|t| t.name.clone()));
        }
        out.push(Summary {
            row: row(id, &saved)?,
            created_at: entry.created_at().to_owned(),
            excerpt: entry
                .plaintext_export()
                .is_ok()
                .then(|| Markdown::new(&entry.markdown()).excerpt(EXCERPT)),
            tags: tags
                .into_iter()
                .map(|(id, name)| Label {
                    id: format_id(&id),
                    name,
                })
                .collect(),
        });
    }
    Ok(out)
}

/// A record that links to the shown one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Backlink {
    /// `<module>/<ID>` of the source.
    pub id: String,
    /// Absent for a source that discloses only its identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<&'static str>,
}

/// The result of `show-json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Described {
    #[serde(flatten)]
    pub row: Row,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backlinks: Option<Vec<Backlink>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// Backlinks are looked up when the caller names no field at all or names
/// `backlinks`. Only a named request reports a failed lookup and shows an
/// empty list.
fn selected_backlinks(
    fields: &str,
    lookup: impl FnOnce(bool) -> Result<Vec<Backlink>>,
) -> Result<Option<Vec<Backlink>>> {
    let requested = fields.split(',').any(|f| f == "backlinks");
    if !fields.is_empty() && !requested {
        return Ok(None);
    }
    match lookup(requested) {
        Ok(links) if requested || !links.is_empty() => Ok(Some(links)),
        Err(error) if requested => Err(error),
        _ => Ok(None),
    }
}

/// `show-json`. `fields` is the caller's comma-separated list, of which
/// `text` and `backlinks` matter here. `backlinks` receives the record and
/// whether the list was asked for by name.
pub fn describe<S: Store>(
    store: &S,
    id: &str,
    fields: &str,
    backlinks: impl FnOnce(DocumentId, bool) -> Result<Vec<Backlink>>,
) -> Result<Described> {
    let (id, saved) = open(store, id)?;
    let row = row(id, &saved)?;
    let backlinks = selected_backlinks(fields, |requested| backlinks(id, requested))?;
    let text = if fields.split(',').any(|f| f == "text") {
        saved
            .entry
            .plaintext_export()
            .map_err(|_| Code::ENCRYPTED_ONLY)?;
        Some(saved.entry.markdown())
    } else {
        None
    };
    Ok(Described {
        row,
        backlinks,
        text,
    })
}

/// `edit`: replace the whole Markdown.
pub fn edit<S: Store>(
    store: &mut S,
    host: &impl Host,
    key: Key,
    id: &str,
    revision: Option<u64>,
    body: &str,
) -> Result<Saved> {
    let (_, mut saved) = open_at(store, id, revision)?;
    not_in_trash(&saved.entry)?;
    saved
        .entry
        .plaintext_export()
        .map_err(|_| Code::ENCRYPTED_ONLY)?;
    if body == saved.entry.markdown() {
        return Ok(Saved::Unchanged);
    }
    saved
        .entry
        .edit_at(host.now_ms()?, |e| e.update_markdown(body))
        .map_err(document_code)?;
    commit(store, &saved, key)?;
    Ok(Saved::Saved)
}

/// `edit-replace`: `patch` is JSON `{"find","replace"}`; `find` must occur
/// exactly once.
pub fn edit_replace<S: Store>(
    store: &mut S,
    host: &impl Host,
    key: Key,
    id: &str,
    revision: Option<u64>,
    patch: &str,
) -> Result<Saved> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Replacement {
        find: String,
        replace: String,
    }
    let (_, mut saved) = open_at(store, id, revision)?;
    not_in_trash(&saved.entry)?;
    saved
        .entry
        .plaintext_export()
        .map_err(|_| Code::ENCRYPTED_ONLY)?;
    let patch: Replacement = serde_json::from_str(patch).map_err(|_| Code::USAGE)?;
    saved
        .entry
        .edit_at(host.now_ms()?, |entry| {
            ai_access::replace_unique(entry, &patch.find, &patch.replace)
        })
        .map_err(|error| match error {
            documents::Error::InvalidPosition => Code::FIND_MATCH,
            _ => Code::DOCUMENT,
        })?;
    commit(store, &saved, key)?;
    Ok(Saved::Saved)
}

/// `edit-date`.
pub fn edit_date<S: Store>(
    store: &mut S,
    host: &impl Host,
    key: Key,
    id: &str,
    revision: Option<u64>,
    date: &str,
) -> Result<Saved> {
    let (_, mut saved) = open_at(store, id, revision)?;
    not_in_trash(&saved.entry)?;
    interval(date).map_err(|_| Code::DATE)?;
    if saved.entry.entry_date().map_err(document_code)? == date {
        return Ok(Saved::Unchanged);
    }
    saved
        .entry
        .edit_at(host.now_ms()?, |e| e.set_entry_date(date))
        .map_err(document_code)?;
    commit(store, &saved, key)?;
    Ok(Saved::Saved)
}

/// `move`: put the record under `parent`, or at the root when None.
pub fn move_to<S: Store>(
    store: &mut S,
    host: &impl Host,
    key: Key,
    id: &str,
    revision: Option<u64>,
    parent: Option<&str>,
) -> Result<Saved> {
    let (id, mut saved) = open_at(store, id, revision)?;
    not_in_trash(&saved.entry)?;
    let parent = parent
        .map(|p| checked_parent(store, Some(id), p))
        .transpose()?;
    if saved.entry.journal_parent().map_err(document_code)? == parent {
        return Ok(Saved::Unchanged);
    }
    saved
        .entry
        .edit_at(host.now_ms()?, |e| e.set_journal_parent(parent))
        .map_err(document_code)?;
    commit(store, &saved, key)?;
    Ok(Saved::Saved)
}

/// `rm`: move the record to trash. Repeating it is not an error.
pub fn remove<S: Store>(
    store: &mut S,
    host: &impl Host,
    key: Key,
    id: &str,
    revision: Option<u64>,
) -> Result<Saved> {
    let (_, mut saved) = open_at(store, id, revision)?;
    let stamp = host.now_ms()?;
    saved
        .entry
        .edit_at(stamp, |e| e.mark_deleted(stamp / 1000))
        .map_err(document_code)?;
    commit(store, &saved, key)?;
    Ok(Saved::Saved)
}

/// What `forget` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forgotten {
    /// With an account: the next sync asks the server to order it.
    Pending,
    /// Without an account: done.
    Done,
}

impl Forgotten {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "forget-pending",
            Self::Done => "forgotten",
        }
    }
}

/// `forget` (CONF-08): a new epoch of the record without its old history.
/// With an account the next sync makes it after its pull, and the record
/// stays as it is until the server has stored it, so no edit of another
/// device is lost (sync-v1 §5.7). Without one it happens at once.
///
/// `account` says whether the profile has an account.
pub fn forget<S: Store>(
    store: &mut S,
    key: Key,
    id: &str,
    revision: Option<u64>,
    account: impl FnOnce() -> Result<bool>,
) -> Result<Forgotten> {
    let (id, saved) = open_at(store, id, revision)?;
    let synced = account()?;
    if synced && store.is_local() {
        // Unlocked before the account existed: this handle queues nothing.
        return Err(Code::RELOCK);
    }
    if synced {
        return match store.request_forget(id, saved.revision) {
            Ok(()) => Ok(Forgotten::Pending),
            // The record holds a received item that is not applied yet.
            Err(StoreError::Unseen) => Err(Code::FORGET_UNSEEN),
            Err(error) => Err(store_code(error)),
        };
    }
    match store.forget_history(id, saved.revision, key) {
        Ok(()) => Ok(Forgotten::Done),
        // No account to ask, but this store has synced and the record holds
        // an item it has not seen.
        Err(StoreError::Unseen) => Err(Code::FORGET_UNSEEN),
        Err(error) => Err(write_code(error)),
    }
}

/// The attachment files of the store's records, which the host keeps.
pub trait Media {
    /// The record is about to be purged: its files are deleted once the purge
    /// marker is stored (CONF-12).
    fn note_purge(
        &mut self,
        id: DocumentId,
        blobs: impl FnOnce() -> Result<Vec<DocumentId>>,
    ) -> Result<()>;
    /// A profile without an account purged the record: delete its files now.
    fn discard_purged(&mut self, id: DocumentId) -> Result<()>;
}

/// `purge` and `purge-discard-unapplied` (CONF-06): delete a record that is
/// already in trash, for every device. `discard_unapplied` is the separate
/// consent to drop received changes that this device could not apply.
pub fn purge<S: Store>(
    store: &mut S,
    host: &impl Host,
    key: Key,
    id: &str,
    revision: Option<u64>,
    discard_unapplied: bool,
    media: &mut impl Media,
) -> Result<()> {
    let (id, saved) = open_at(store, id, revision)?;
    if !saved.entry.is_deleted().map_err(document_code)? {
        return Err(Code::NOT_DELETED);
    }
    media.note_purge(id, || saved.entry.attachment_blobs().map_err(document_code))?;
    match store.purge_confirmed(
        id,
        saved.revision,
        key,
        host.now_ms()? / 1000,
        discard_unapplied,
    ) {
        Ok(()) => {}
        // The record holds an item this device has not seen (left out of a
        // key rotation, or not yet applied).
        Err(StoreError::Unseen) => return Err(Code::PURGE_UNSEEN),
        Err(error) => return Err(write_code(error)),
    }
    if store.is_local() {
        media.discard_purged(id)?;
    }
    Ok(())
}

/// A record that may be in trash. A purged one is told apart from one that
/// never existed.
pub fn recoverable<S: Store>(store: &S, id: DocumentId) -> Result<StoredEntry> {
    if let Some(saved) = store.load(id).map_err(store_code)? {
        return entry_only(saved);
    }
    Err(if store.is_retired(id).map_err(store_code)? {
        Code::PURGED
    } else {
        Code::NOT_FOUND
    })
}

/// Why a record in trash cannot be restored or purged yet: a pulled change
/// of it, or a conflict inside it, waits for the user's decision.
pub fn trash_review<S: Store>(store: &S, entry: &Entry) -> Result<Option<Code>> {
    if store.sync_review(entry.id()).map_err(store_code)?.is_some() {
        return Ok(Some(Code::TRASH_REVIEW_REQUIRED));
    }
    Ok(entry
        .review()
        .map_err(document_code)?
        .is_some()
        .then_some(Code::TRASH_ENTRY_REVIEW_REQUIRED))
}

/// Take a loaded record out of trash. A record that is not in trash is left
/// as it is, without an error.
pub fn restore<S: Store>(
    store: &mut S,
    host: &impl Host,
    key: Key,
    saved: &mut StoredEntry,
    expected: Option<u64>,
) -> Result<()> {
    if expected != Some(saved.revision) {
        return Err(Code::STALE_REVISION);
    }
    if let Some(code) = trash_review(store, &saved.entry)? {
        return Err(code);
    }
    if !saved.entry.is_deleted().map_err(document_code)? {
        return Ok(());
    }
    saved
        .entry
        .edit_at(host.now_ms()?, |entry| entry.restore())
        .map_err(document_code)?;
    match store.local_commit(&saved.entry, expected, key) {
        Ok(_) => Ok(()),
        Err(StoreError::StaleRevision) => Err(Code::STALE_REVISION),
        Err(error) => Err(store_code(error)),
    }
}

/// `trash-revision`.
pub fn trash_revision<S: Store>(store: &S, id: &str) -> Result<u64> {
    Ok(recoverable(store, parse_id(id)?)?.revision)
}

/// `trash-restore`.
pub fn trash_restore<S: Store>(
    store: &mut S,
    host: &impl Host,
    key: Key,
    id: &str,
    revision: Option<u64>,
) -> Result<()> {
    let mut saved = recoverable(store, parse_id(id)?)?;
    restore(store, host, key, &mut saved, revision)
}

/// `resolve-entry-review` (CONF-05): settle a record that one device moved to
/// trash while another edited it. `keep-deleted` leaves it in trash and
/// `restore` takes it out; its text keeps the edits either way.
///
/// The revision binds the decision to the state the user saw. A change that
/// arrives later needs a new decision.
pub fn resolve_entry_review<S: Store>(
    store: &mut S,
    host: &impl Host,
    key: Key,
    id: &str,
    revision: Option<u64>,
    choice: &str,
) -> Result<()> {
    let id = parse_id(id)?;
    let choice = match choice {
        "keep-deleted" => ReviewChoice::KeepDeleted,
        "restore" => ReviewChoice::Restore,
        _ => return Err(Code::PROTOCOL),
    };
    let mut saved = recoverable(store, id)?;
    if revision != Some(saved.revision) {
        return Err(Code::STALE_REVISION);
    }
    // A pulled change that is not applied yet can still alter the record.
    if store.sync_review(id).map_err(store_code)?.is_some() {
        return Err(Code::TRASH_REVIEW_REQUIRED);
    }
    let review = saved
        .entry
        .review()
        .map_err(document_code)?
        .ok_or(Code::REVIEW)?;
    saved
        .entry
        .edit_at(host.now_ms()?, |entry| {
            entry.resolve_review(&review.token, choice)
        })
        .map_err(document_code)?;
    commit(store, &saved, key)
}

/// The contract's page request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageRequest {
    #[serde(default)]
    pub undated: bool,
    #[serde(default)]
    pub tree: bool,
    #[serde(default)]
    pub parent: Option<String>,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub until: Option<String>,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
}

impl PageRequest {
    pub fn parse(json: &str) -> Result<Self> {
        serde_json::from_str(json).map_err(|_| Code::USAGE)
    }
}

/// Which list a page is taken from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum List {
    /// `calendar`: the journal, flat or as a tree.
    Journal,
    /// `trash-list`: only records in trash.
    Trash,
    /// The list of a module's records, by exact day.
    Module,
}

/// One page of rows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Page {
    pub items: Vec<Row>,
    /// Pass it back as `cursor` for the next page. None: this was the last.
    pub next_cursor: Option<String>,
}

impl Page {
    /// Add each module's projection to the corresponding dated row.
    pub(super) fn with_summaries(
        self,
        mut summary: impl FnMut(&str) -> Result<serde_json::Value>,
    ) -> Result<serde_json::Value> {
        let mut items = Vec::with_capacity(self.items.len());
        for row in self.items {
            let summary = summary(&row.id)?;
            let mut item = serde_json::to_value(row).map_err(|_| Code::PROTOCOL)?;
            item.as_object_mut()
                .ok_or(Code::PROTOCOL)?
                .extend(summary.as_object().ok_or(Code::PROTOCOL)?.clone());
            items.push(item);
        }
        Ok(serde_json::json!({"items":items, "nextCursor":self.next_cursor}))
    }
}

fn cursor((start, end, created, id): &JournalDateKey) -> String {
    format!("{start}/{end}/{created}/{}", format_id(id))
}

fn parse_cursor(value: &str) -> Result<JournalDateKey> {
    let parts: Vec<_> = value.split('/').collect();
    match parts.as_slice() {
        [start, end, created, id]
            if (valid_date(start) && valid_date(end) && start <= end)
                || (*start == "~" && *end == "~") =>
        {
            Ok((
                (*start).into(),
                (*end).into(),
                created.parse().map_err(|_| Code::USAGE)?,
                parse_id(id).map_err(|_| Code::USAGE)?,
            ))
        }
        [date, id] if valid_date(date) => {
            let id = parse_id(id).map_err(|_| Code::USAGE)?;
            Ok(((*date).into(), (*date).into(), 0, id))
        }
        _ => Err(Code::USAGE),
    }
}

/// Resolve a requested tag before validating the remaining page arguments.
pub fn filtered_page<S: Store>(
    store: &S,
    request: &PageRequest,
    list: List,
    resolve: impl FnOnce(&str) -> Result<Filter>,
) -> Result<Page> {
    let filter = request.tag.as_deref().map(resolve).transpose()?;
    page(store, request, list, filter.as_ref())
}

/// `calendar`, `trash-list` and a module's list. `filter` is the resolved
/// tag filter; without one, `tag` selects by the record's own tag names.
pub fn page<S: Store>(
    store: &S,
    request: &PageRequest,
    list: List,
    filter: Option<&Filter>,
) -> Result<Page> {
    let module = list == List::Module;
    let trash = list == List::Trash;
    // A profile with an account purges trash on a schedule and shows when.
    let account = trash && !store.is_local();
    if module
        && (request.undated
            || request
                .since
                .iter()
                .chain(&request.until)
                .any(|s| !valid_date(s))
            || request
                .cursor
                .as_deref()
                .is_some_and(|c| c.split('/').count() != 2))
    {
        return Err(Code::USAGE);
    }
    if (request.tree || request.parent.is_some()) && (module || trash) {
        return Err(Code::USAGE);
    }
    let filter_parent = request.parent.as_deref().map(parse_id).transpose()?;
    let limit = usize::from(request.limit.unwrap_or(100));
    let bound = |v: &str| interval(v).ok().flatten().ok_or(Code::USAGE);
    let since = request
        .since
        .as_deref()
        .map(bound)
        .transpose()?
        .map(|d| d.start);
    let until = request
        .until
        .as_deref()
        .map(bound)
        .transpose()?
        .map(|d| d.end);
    if !(1..=1000).contains(&limit)
        || request.undated && (since.is_some() || until.is_some())
        || matches!((&since, &until), (Some(a), Some(b)) if a > b)
    {
        return Err(Code::USAGE);
    }
    let legacy = module
        || request
            .cursor
            .as_deref()
            .is_some_and(|c| c.split('/').count() == 2);
    let mut after = request.cursor.as_deref().map(parse_cursor).transpose()?;
    let mut selected = Vec::new();
    let undated = if (trash || request.tree || filter_parent.is_some()) && !request.undated {
        None
    } else {
        Some(request.undated)
    };
    'pages: loop {
        let batch = store
            .journal_date_page(
                after.as_ref(),
                since.as_deref(),
                until.as_deref(),
                undated,
                legacy,
                filter_parent,
            )
            .map_err(store_code)?;
        if batch.is_empty() {
            break;
        }
        for key in batch {
            after = Some(key.clone());
            let saved = store.load(key.3).map_err(store_code)?.ok_or(Code::STORE)?;
            let date = saved.entry.entry_date().map_err(document_code)?;
            if let Some(f) = filter {
                if !f.matches(&saved.entry).map_err(document_code)? {
                    continue;
                }
            } else if let Some(tag) = &request.tag
                && (references::legacy_contact_tag(tag).is_some()
                    || saved.entry.tags().map_err(document_code)?.get(tag) != Some(&true))
            {
                continue;
            }
            let deleted = saved.entry.is_deleted().map_err(document_code)?;
            if (request.tree || filter_parent.is_some()) && deleted {
                continue;
            }
            if trash && !deleted {
                continue;
            }
            let needs_review = if trash {
                trash_review(store, &saved.entry)?.is_some()
            } else {
                saved.entry.review().map_err(document_code)?.is_some()
            };
            let mut row = Row {
                id: format_id(&key.3),
                date,
                revision: saved.revision,
                deleted,
                needs_review,
                copy_of: None,
                copy_of_revision: None,
                purge_eligible_at: None,
                place: None,
            };
            if !trash && !module {
                copy_origin(&mut row, &saved.entry)?;
            }
            // Compare at the Unix epoch so an already elapsed deadline
            // remains visible until synchronization actually purges it.
            if account
                && !needs_review
                && let PurgeEligibility::Waiting {
                    eligible_at_unix_seconds,
                } = saved
                    .entry
                    .purge_eligibility(0, false)
                    .map_err(document_code)?
            {
                row.purge_eligible_at = Some(eligible_at_unix_seconds);
            }
            selected.push((key, row));
            if selected.len() > limit {
                break 'pages;
            }
        }
    }
    let next_cursor = if selected.len() > limit {
        selected.pop();
        selected.last().map(|(key, _)| {
            if legacy {
                format!("{}/{}", key.0, format_id(&key.3))
            } else {
                cursor(key)
            }
        })
    } else {
        None
    };
    let items = if request.tree {
        tree_page(store, selected)?
    } else {
        selected.into_iter().map(|(_, row)| row).collect()
    };
    Ok(Page { items, next_cursor })
}

/// Order the page's rows as a tree. An ancestor outside the page gives the
/// depth but no row.
fn tree_page<S: Store>(store: &S, selected: Vec<(JournalDateKey, Row)>) -> Result<Vec<Row>> {
    let mut rows: BTreeMap<_, _> = selected
        .into_iter()
        .map(|(key, row)| (key.3, row))
        .collect();
    let visible: BTreeSet<_> = rows.keys().copied().collect();
    let mut nodes = BTreeMap::new();
    let mut visited = BTreeSet::new();
    for &id in &visible {
        let mut next = Some(id);
        while let Some(id) = next {
            if !visited.insert(id) {
                break;
            }
            let Some(node) = store.journal_node(id).map_err(store_code)? else {
                break;
            };
            nodes.insert(id, node);
            next = node.parent;
        }
    }
    tree::page(&nodes, &visible)
        .into_iter()
        .map(|item| {
            let mut row = rows.remove(&item.id).ok_or(Code::STORE)?;
            row.place = Some(Place {
                parent: item.parent.map(|p| format_id(&p)),
                depth: item.depth,
                stored_parent: nodes[&item.id].parent.map(|p| format_id(&p)),
                parent_state: item.parent_state.map(|s| s.as_str()),
            });
            Ok(row)
        })
        .collect()
}

/// `list`: every dated record in one answer. Kept for old clients; `calendar`
/// replaces it.
pub fn list<S: Store>(store: &S) -> Result<Vec<Row>> {
    let mut rows = Vec::new();
    let mut after = None;
    loop {
        let keys = store
            .journal_date_page(after.as_ref(), None, None, Some(false), false, None)
            .map_err(store_code)?;
        let Some(last) = keys.last().cloned() else {
            break;
        };
        after = Some(last);
        for (_, _, _, id) in keys {
            if rows.len() == LIST_LIMIT {
                return Err(Code::STORE);
            }
            if let Some(saved) = store.load(id).map_err(store_code)? {
                rows.push(row(id, &saved)?);
            }
        }
    }
    Ok(rows)
}

/// The result of `search`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Found {
    pub ids: Vec<String>,
}

/// `search`. `mode` is empty for a phrase and `query` for the query
/// language. `catalog` loads the tag catalogue; it is called only for a query
/// with a tag term.
pub fn search<S: Store>(
    store: &S,
    mode: &str,
    text: &str,
    catalog: impl FnOnce() -> Result<Option<Catalog>>,
) -> Result<Found> {
    let ids = match mode {
        "" => {
            if text.trim().is_empty() || text.len() > 1024 || text.chars().any(char::is_control) {
                return Err(Code::STORE);
            }
            let phrase = Query(vec![Term {
                negated: false,
                predicate: Predicate::Phrase(text.into()),
            }]);
            store.search_query(&phrase, None)
        }
        "query" => {
            let query = Query::parse(text).map_err(|_| Code::QUERY)?;
            let catalog = if query
                .0
                .iter()
                .any(|term| matches!(term.predicate, Predicate::Tag(_)))
            {
                catalog()?
            } else {
                None
            };
            store.search_query(&query, catalog.as_ref())
        }
        _ => return Err(Code::USAGE),
    }
    .map_err(store_code)?;
    Ok(Found {
        ids: ids.iter().map(|id| format_id(id)).collect(),
    })
}

/// One pulled change that waits for the user's decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReviewRow {
    pub source: String,
    pub revision: u64,
    #[serde(serialize_with = "wide")]
    pub sequence: u64,
    pub purge: bool,
}

/// A JSON number up to 2^53-1, which every client reads exactly; above it a
/// decimal string.
fn wide<S: serde::Serializer>(value: &u64, serializer: S) -> core::result::Result<S::Ok, S::Error> {
    if *value > (1_u64 << 53) - 1 {
        serializer.serialize_str(&value.to_string())
    } else {
        serializer.serialize_u64(*value)
    }
}

/// `sync-reviews`.
pub fn reviews<S: Store>(store: &S) -> Result<Vec<ReviewRow>> {
    Ok(store
        .sync_reviews()
        .map_err(store_code)?
        .iter()
        .map(|review| ReviewRow {
            source: format_id(&review.document),
            revision: review.revision,
            sequence: review.sequence,
            purge: review.purge,
        })
        .collect())
}

/// The user's decision about a pulled change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReviewAction {
    AcceptRemote,
    KeepCopy,
    KeepCopyWithoutUnreadable,
}

impl ReviewAction {
    pub fn parse(choice: &str) -> Result<Self> {
        match choice {
            "accept-remote" => Ok(Self::AcceptRemote),
            "keep-copy" => Ok(Self::KeepCopy),
            "keep-copy-without-unreadable" => Ok(Self::KeepCopyWithoutUnreadable),
            _ => Err(Code::PROTOCOL),
        }
    }
}

/// The result of `resolve-sync-review`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Resolved {
    pub copy: Option<String>,
    pub missing_attachments: u64,
    pub omitted_attachments: Vec<Omitted>,
    pub followers_deferred: bool,
}

/// An attachment that the kept copy does not have.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Omitted {
    pub id: String,
    pub reason: &'static str,
}

/// Validate the request before reading the clock or opening attachment files.
pub fn select_review<S: Store>(
    store: &S,
    id: &str,
    revision: Option<u64>,
    sequence: Option<u64>,
    choice: &str,
) -> Result<(SyncReview, ReviewAction)> {
    let id = parse_id(id)?;
    let action = ReviewAction::parse(choice)?;
    let review = store
        .sync_review(id)
        .map_err(store_code)?
        .filter(|selected| {
            revision == Some(selected.revision) && sequence == Some(selected.sequence)
        })
        .ok_or(Code::STALE_REVISION)?;
    Ok((review, action))
}

/// Apply the selected transition. File preparation can inspect the store;
/// only the store's revision-bound transaction can complete the decision.
pub fn resolve_review<S: ReviewStore>(
    store: &mut S,
    review: SyncReview,
    action: ReviewAction,
    key: Key,
    now: u64,
    prepare: impl FnOnce(&S, bool) -> Result<S::PreparedCopy>,
    note_purge: impl FnOnce(&[DocumentId]) -> Result<()>,
) -> Result<SyncReviewResolution> {
    if store.sync_review(review.document).map_err(store_code)? != Some(review) {
        return Err(Code::STALE_REVISION);
    }
    let copy = match action {
        ReviewAction::AcceptRemote => None,
        ReviewAction::KeepCopy | ReviewAction::KeepCopyWithoutUnreadable => Some(prepare(
            store,
            action == ReviewAction::KeepCopyWithoutUnreadable,
        )?),
    };
    if review.purge {
        let saved = store
            .load(review.document)
            .map_err(store_code)?
            .ok_or(Code::STALE_REVISION)?;
        note_purge(&saved.entry.attachment_blobs().map_err(|_| Code::STORE)?)?;
    }
    store
        .commit_review(review, copy, key, now)
        .map_err(|error| match error {
            StoreError::StaleRevision => Code::STALE_REVISION,
            _ => Code::STORE,
        })
}

impl From<SyncReviewResolution> for Resolved {
    fn from(result: SyncReviewResolution) -> Self {
        Self {
            copy: result.copy.map(|id| format_id(&id)),
            missing_attachments: result.missing_attachments,
            omitted_attachments: result
                .omitted_attachments
                .iter()
                .map(|omitted| Omitted {
                    id: format_id(&omitted.id),
                    reason: match omitted.reason {
                        AttachmentOmission::Missing => "missing",
                        AttachmentOmission::Corrupt => "corrupt",
                    },
                })
                .collect(),
            followers_deferred: result.followers_deferred,
        }
    }
}
