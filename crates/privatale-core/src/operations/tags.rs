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
//! Tag catalogue operations shared by local and browser stores.
use super::{
    Code, Host, Key, Result, format_id, parse_id,
    store::{Error, ModuleStore, RecordStore},
};
use crate::documents::{
    DocumentId, Entry,
    tags::{Catalog, Tag, name_key},
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Avoid opening finance when the journal already requires the catalogue.
pub fn required(
    journal_selected: bool,
    local: bool,
    finance_selected: impl FnOnce() -> Result<bool>,
) -> Result<bool> {
    Ok(journal_selected || local || finance_selected()?)
}

pub fn check_disable(required: bool) -> Result<()> {
    if required {
        return Err(Code::MODULE_REQUIRED);
    }
    Ok(())
}

pub fn uses_catalogue(label: &str) -> bool {
    matches!(label, crate::stream_v1::JOURNAL | crate::stream_v1::FINANCE)
}

pub fn catalog(store: &impl ModuleStore, ai: bool) -> Result<Catalog> {
    let mut tags = BTreeMap::new();
    let mut after = None;
    loop {
        let page = store.document_page(after).map_err(|_| Code::STORE)?;
        let Some(last) = page.last().copied() else {
            break;
        };
        for id in page {
            if store.is_retired(id).map_err(|_| Code::STORE)? {
                continue;
            }
            let item = store
                .load(id)
                .map_err(|_| Code::STORE)?
                .ok_or(Code::STORE)?;
            let privacy = item.entry.privacy().map_err(|_| Code::DOCUMENT)?;
            if !item.entry.is_deleted().map_err(|_| Code::DOCUMENT)?
                && !privacy.encrypted_only
                && !(ai && privacy.hidden_from_ai)
            {
                tags.insert(id, Tag::read(&item.entry).map_err(|_| Code::DOCUMENT)?);
            }
        }
        after = Some(last);
    }
    Catalog::new(tags).map_err(|_| Code::DOCUMENT)
}

pub fn reconcile(store: &mut impl ModuleStore, key: Key) -> Result<()> {
    let cat = catalog(store, false)?;
    for (id, tag) in &cat.tags {
        if let Some(target) = cat.alias_of(*id)
            && tag.alias_of != Some(target)
        {
            let mut item = store
                .load(*id)
                .map_err(|_| Code::STORE)?
                .ok_or(Code::NOT_FOUND)?;
            Tag::alias(&mut item.entry, target).map_err(|_| Code::DOCUMENT)?;
            store
                .local_commit(&item.entry, Some(item.revision), key)
                .map_err(super::journal::store_code)?;
        }
    }
    Ok(())
}

fn commit_error(error: Error) -> Code {
    match error {
        Error::QueueFull => Code::QUEUE_FULL,
        Error::MigrationBackup => Code::MIGRATION_BACKUP,
        _ => Code::STORE,
    }
}

/// Create a tag for a name that the caller has already looked up.
fn create_tag(
    store: &mut impl ModuleStore,
    host: &impl Host,
    key: Key,
    name: &str,
    parent: Option<DocumentId>,
) -> Result<DocumentId> {
    let id = host.new_id()?;
    let mut entry = Entry::create(
        id,
        1,
        store.replica(),
        store.budget(),
        host.now_ms()? / 1000,
        "",
        "",
    )
    .map_err(|_| Code::DOCUMENT)?;
    Tag::initialize(&mut entry, name, parent).map_err(|_| Code::DOCUMENT)?;
    store
        .local_commit(&entry, None, key)
        .map_err(commit_error)?;
    Ok(id)
}

fn ensure_tag(
    store: &mut impl ModuleStore,
    host: &impl Host,
    key: Key,
    name: &str,
    parent: Option<DocumentId>,
) -> Result<DocumentId> {
    let name = name_key(name).map_err(|_| Code::USAGE)?;
    if let Some(id) = catalog(store, false)?.named(&name) {
        return Ok(id);
    }
    create_tag(store, host, key, &name, parent)
}

pub fn set_named(
    store: &mut impl ModuleStore,
    host: &impl Host,
    key: Key,
    entry: &mut Entry,
    name: &str,
) -> Result<()> {
    let id = ensure_tag(store, host, key, name, None)?;
    entry.set_tag_id(id, true).map_err(|_| Code::DOCUMENT)
}
pub fn view(cat: &Catalog, id: [u8; 16]) -> Value {
    let Some(canonical) = cat.resolve(id) else {
        return json!({"id":format_id(&id),"status":"unknown","name":null});
    };
    let tag = &cat.tags[&canonical];
    json!({"id":format_id(&id),"name":tag.name,"aliasOf":cat.alias_of(id).map(|id|format_id(&id)),
        "parent":cat.parent(canonical).map(|id|format_id(&id)),"status":"available"})
}
fn parent(cat: &Catalog, id: Option<&str>) -> Result<Option<[u8; 16]>> {
    id.map(|id| cat.resolve(parse_id(id)?).ok_or(Code::NOT_FOUND))
        .transpose()
}

pub fn page_cursor(limit: usize, cursor: Option<&str>) -> Result<Option<DocumentId>> {
    if !(1..=200).contains(&limit) {
        return Err(Code::USAGE);
    }
    cursor.map(parse_id).transpose()
}

pub fn list(cat: &Catalog, limit: usize, cursor: Option<&str>) -> Result<Value> {
    let after = page_cursor(limit, cursor)?;
    use std::ops::Bound::{Excluded, Unbounded};
    let mut rows = cat
        .tags
        .range((after.map_or(Unbounded, Excluded), Unbounded));
    let page: Vec<_> = rows
        .by_ref()
        .take(limit)
        .map(|(&id, _)| view(cat, id))
        .collect();
    let next = rows.next().and_then(|_| page.last()).map(|row| &row["id"]);
    Ok(json!({"items":page,"nextCursor":next}))
}

pub fn write_catalog(store: &mut impl ModuleStore, key: Key) -> Result<Catalog> {
    reconcile(store, key)?;
    catalog(store, false)
}

pub fn create(
    store: &mut impl ModuleStore,
    host: &impl Host,
    key: Key,
    name: &str,
    proposed: Option<&str>,
) -> Result<Value> {
    let cat = write_catalog(store, key)?;
    let name = name_key(name).map_err(|_| Code::USAGE)?;
    if let Some(id) = cat.named(&name) {
        return Ok(view(&cat, id));
    }
    let id = ensure_tag(store, host, key, &name, parent(&cat, proposed)?)?;
    Ok(view(&catalog(store, false)?, id))
}

pub fn purge(
    store: &mut impl ModuleStore,
    host: &impl Host,
    key: Key,
    id: &str,
    confirmed: bool,
) -> Result<Value> {
    write_catalog(store, key)?;
    if !confirmed {
        return Err(Code::USAGE);
    }
    let id = parse_id(id)?;
    let item = store
        .load(id)
        .map_err(|_| Code::STORE)?
        .ok_or(Code::NOT_FOUND)?;
    if !item.entry.is_deleted().map_err(|_| Code::DOCUMENT)? {
        return Err(Code::NOT_DELETED);
    }
    store
        .purge_confirmed(id, item.revision, key, host.now_ms()? / 1000, false)
        .map_err(|err| {
            if err == Error::MigrationBackup {
                Code::MIGRATION_BACKUP
            } else {
                Code::STORE
            }
        })?;
    Ok(json!({"id":format_id(&id),"purged":true}))
}

pub enum Change<'a> {
    Rename(&'a str),
    Move(Option<&'a str>),
    Delete,
}

pub fn change(
    store: &mut impl ModuleStore,
    host: &impl Host,
    key: Key,
    id: &str,
    change: Change,
) -> Result<Value> {
    let cat = write_catalog(store, key)?;
    let id = cat.resolve(parse_id(id)?).ok_or(Code::NOT_FOUND)?;
    let mut item = store
        .load(id)
        .map_err(|_| Code::STORE)?
        .ok_or(Code::NOT_FOUND)?;
    match change {
        Change::Rename(name) => {
            let name = name_key(name).map_err(|_| Code::USAGE)?;
            if let Some(owner) = cat.named(&name) {
                if owner != id {
                    return Err(Code::TAG_NAME_TAKEN);
                }
                if cat.tags[&id].name == name {
                    return Ok(view(&cat, id));
                }
            }
            Tag::rename(&mut item.entry, &name).map_err(|_| Code::USAGE)?;
        }
        Change::Move(proposed) => {
            let target = parent(&cat, proposed)?;
            let mut ancestor = target;
            while let Some(node) = ancestor {
                if node == id {
                    return Err(Code::TAG_CYCLE);
                }
                ancestor = cat.parent(node);
            }
            Tag::move_to(&mut item.entry, target).map_err(|_| Code::DOCUMENT)?;
        }
        Change::Delete => item
            .entry
            .mark_deleted(host.now_ms()? / 1000)
            .map_err(|_| Code::DOCUMENT)?,
    }
    store
        .local_commit(&item.entry, Some(item.revision), key)
        .map_err(super::journal::store_code)?;
    reconcile(store, key)?;
    Ok(view(&catalog(store, false)?, id))
}

/// Native profiles can have pending name registers from the old layout.
/// Their cursor is acknowledged against the committed revision.
pub trait TagMigrationStore: RecordStore {
    fn pending_tag_names(&self) -> std::result::Result<Vec<DocumentId>, Error>;
    fn commit_migrated_tags(
        &mut self,
        entry: &Entry,
        revision: u64,
        key: Key,
    ) -> std::result::Result<u64, Error>;
    fn finish_tag_names(&mut self, id: DocumentId, revision: u64)
    -> std::result::Result<(), Error>;
}

/// Live profiles can resume after release recovery or after sync drains the
/// outbox. Staged restores use migrate_names directly and must finish in full.
pub fn resume_names<C: ModuleStore>(
    store: &mut impl TagMigrationStore,
    host: &impl Host,
    key: Key,
    catalogue: Result<C>,
) -> Result<bool> {
    let mut catalogue = match catalogue {
        Err(code) if matches!(code.as_str(), "E_MODULE_RELEASED" | "E_RELEASE_IN_PROGRESS") => {
            return Ok(false);
        }
        result => result?,
    };
    match migrate_names(store, &mut catalogue, host, key) {
        Ok(()) => Ok(true),
        Err(Code::QUEUE_FULL) => Ok(false),
        Err(code) => Err(code),
    }
}

pub fn migrate_names(
    store: &mut impl TagMigrationStore,
    catalogue: &mut impl ModuleStore,
    host: &impl Host,
    key: Key,
) -> Result<()> {
    let existing = catalog(catalogue, false)?;
    let mut created = BTreeMap::new();
    loop {
        let pending = store.pending_tag_names().map_err(|_| Code::STORE)?;
        if pending.is_empty() {
            return Ok(());
        }
        for id in pending {
            // A dangling cursor cannot be acknowledged against a revision.
            let mut item = store
                .load(id)
                .map_err(|_| Code::STORE)?
                .ok_or(Code::STORE)?;
            let mut ids = BTreeMap::new();
            for name in item.entry.tags().map_err(|_| Code::DOCUMENT)?.into_keys() {
                // Historical clients could store names outside the catalogue grammar.
                // Keep those registers verbatim instead of blocking the entire profile.
                let Ok(normalized) = name_key(&name) else {
                    continue;
                };
                let target = if let Some(id) = existing
                    .named(&normalized)
                    .or_else(|| created.get(&normalized).copied())
                {
                    id
                } else {
                    let id = create_tag(catalogue, host, key, &normalized, None)?;
                    created.insert(normalized, id);
                    id
                };
                ids.insert(name, target);
            }
            let revision = if ids.is_empty() {
                item.revision
            } else {
                item.entry
                    .migrate_tag_names(&ids)
                    .map_err(|_| Code::DOCUMENT)?;
                store
                    .commit_migrated_tags(&item.entry, item.revision, key)
                    .map_err(commit_error)?
            };
            store
                .finish_tag_names(id, revision)
                .map_err(|_| Code::STORE)?;
        }
    }
}
