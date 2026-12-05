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
//! The shared tag catalogue is stored in its own encrypted owner stream.
use super::*;
use privatale_core::{
    documents::tags::{Catalog, Tag, name_key},
    stream_v1::{FINANCE, TAGS},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Debug, clap::Subcommand, Serialize, Deserialize)]
pub(crate) enum Command {
    Enable,
    Disable,
    List {
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        cursor: Option<String>,
    },
    Show {
        id: String,
    },
    /// Read the name from standard input.
    Create {
        #[arg(long)]
        parent: Option<String>,
    },
    /// Read the new name from standard input.
    Rename {
        id: String,
    },
    Move {
        id: String,
        #[arg(long)]
        parent: Option<String>,
    },
    Delete {
        id: String,
    },
    Purge {
        id: String,
        #[arg(long, required = true)]
        yes: bool,
    },
}

pub(super) fn required(p: &Paths, c: &Config, a: &Active) -> Result<bool> {
    if a.store.sync_selected().safe("E_STORE")? || a.store.is_local() {
        return Ok(true);
    }
    match module_store(p, c, a, FINANCE, false) {
        Ok(store) => store.sync_selected().safe("E_STORE"),
        Err("E_NOT_FOUND" | "E_MODULE_RELEASED") => Ok(false),
        Err(e) => Err(e),
    }
}

pub(super) fn select_dependency(p: &Paths, c: &Config, a: &mut Active) -> Result<()> {
    let stream = privatale_core::stream_v1::module_id(a.keys.amk(), &c.owner, TAGS);
    if p.root()
        .join("modules")
        .join(TAGS)
        .try_exists()
        .safe("E_PATH")?
        || a.store.release_receipt(stream).safe("E_STORE")?.is_some()
    {
        rebuild::enable(TAGS, p, c, a)?;
    }
    Ok(())
}

fn catalog(store: &SyncStore) -> Result<Catalog> {
    catalog_for(store, false)
}

fn catalog_for(store: &SyncStore, ai: bool) -> Result<Catalog> {
    let mut tags = BTreeMap::new();
    let mut after = None;
    loop {
        let page = store.document_page(after).safe("E_STORE")?;
        let Some(last) = page.last().copied() else {
            break;
        };
        for id in page {
            if store.is_retired(id).safe("E_STORE")? {
                continue;
            }
            let item = store.load(id).safe("E_STORE")?.ok_or("E_STORE")?;
            let privacy = item.entry.privacy().safe("E_DOCUMENT")?;
            if !item.entry.is_deleted().safe("E_DOCUMENT")?
                && !privacy.encrypted_only
                && !(ai && privacy.hidden_from_ai)
            {
                tags.insert(id, Tag::read(&item.entry).safe("E_DOCUMENT")?);
            }
        }
        after = Some(last);
    }
    Catalog::new(tags).safe("E_DOCUMENT")
}

pub(super) fn reconcile(store: &mut SyncStore, key: &[u8; 32], version: u32) -> Result<()> {
    let cat = catalog(store)?;
    for (id, tag) in &cat.tags {
        if let Some(target) = cat.alias_of(*id)
            && tag.alias_of != Some(target)
        {
            let mut item = store.load(*id).safe("E_STORE")?.ok_or("E_NOT_FOUND")?;
            Tag::alias(&mut item.entry, target).safe("E_DOCUMENT")?;
            store
                .local_commit(&item.entry, Some(item.revision), key, version)
                .safe("E_STORE")?;
        }
    }
    Ok(())
}

fn tag_commit_error(e: privatale_core::native_store::Error) -> &'static str {
    match e {
        privatale_core::native_store::Error::QueueFull => "E_QUEUE_FULL",
        other => profile::store_error(other, "E_STORE"),
    }
}

fn ensure_tag(
    store: &mut SyncStore,
    name: &str,
    parent: Option<[u8; 16]>,
    key: &[u8; 32],
    version: u32,
) -> Result<[u8; 16]> {
    let name = name_key(name).safe("E_USAGE")?;
    if let Some(id) = catalog(store)?.named(&name) {
        return Ok(id);
    }
    create_tag(store, &name, parent, key, version)
}

fn create_tag(
    store: &mut SyncStore,
    name: &str,
    parent: Option<[u8; 16]>,
    key: &[u8; 32],
    version: u32,
) -> Result<[u8; 16]> {
    let id = crate::uuid()?;
    let mut entry = Entry::create(id, 1, store.replica(), BUDGET, now_ms()? / 1000, "", "")
        .safe("E_DOCUMENT")?;
    Tag::initialize(&mut entry, name, parent).safe("E_DOCUMENT")?;
    store
        .local_commit(&entry, None, key, version)
        .map_err(tag_commit_error)?;
    Ok(id)
}

fn writable_catalog(p: &Paths, c: &Config, a: &Active) -> Result<SyncStore> {
    let mut store = module_store(p, c, a, TAGS, true)?;
    a.ring.install(&mut store, a.keys.amk())?;
    Ok(store)
}

pub(super) fn set_named(
    p: &Paths,
    c: &Config,
    a: &Active,
    entry: &mut Entry,
    name: &str,
) -> Result<()> {
    let mut store = writable_catalog(p, c, a)?;
    let (key, v) = a.ring.current(a.keys.amk());
    entry
        .set_tag_id(ensure_tag(&mut store, name, None, key, v)?, true)
        .safe("E_DOCUMENT")
}

/// The catalogue commit precedes its referencing document. An interrupted
/// migration can therefore resume by name, including after a lost reply.
pub(super) fn migrate(
    p: &Paths,
    c: &Config,
    a: &mut Active,
    finance: Option<&mut SyncStore>,
) -> Result<bool> {
    if finance
        .as_deref()
        .unwrap_or(&a.store)
        .pending_tag_names()
        .safe("E_STORE")?
        .is_empty()
    {
        return Ok(true);
    }
    let mut catalogue = match writable_catalog(p, c, a) {
        Ok(catalogue) => catalogue,
        Err("E_MODULE_RELEASED" | "E_RELEASE_IN_PROGRESS") => return Ok(false),
        Err(e) => return Err(e),
    };
    let (key, v) = a.ring.current(a.keys.amk());
    match migrate_store(finance.unwrap_or(&mut a.store), &mut catalogue, key, v) {
        Ok(()) => Ok(true),
        // Leave the durable cursor in place and let sync drain the bounded outbox.
        Err("E_QUEUE_FULL") => Ok(false),
        Err(e) => Err(e),
    }
}

pub(crate) fn migrate_store(
    store: &mut SyncStore,
    catalogue: &mut SyncStore,
    key: &[u8; 32],
    v: u32,
) -> Result<()> {
    let existing = catalog(catalogue)?;
    let mut created = BTreeMap::new();
    loop {
        let pending = store.pending_tag_names().safe("E_STORE")?;
        if pending.is_empty() {
            return Ok(());
        }
        for id in pending {
            let Some(mut item) = store.load(id).safe("E_STORE")? else {
                continue;
            };
            let mut ids = BTreeMap::new();
            for name in item.entry.tags().safe("E_DOCUMENT")?.into_keys() {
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
                    let id = create_tag(catalogue, &normalized, None, key, v)?;
                    created.insert(normalized, id);
                    id
                };
                ids.insert(name, target);
            }
            let revision = if ids.is_empty() {
                item.revision
            } else {
                item.entry.migrate_tag_names(&ids).safe("E_DOCUMENT")?;
                store
                    .local_commit(&item.entry, Some(item.revision), key, v)
                    .map_err(tag_commit_error)?
                    .revision
            };
            store.finish_tag_names(id, revision).safe("E_STORE")?;
        }
    }
}

pub(super) fn local_catalog(p: &Paths, c: &Config, a: &Active) -> Result<Option<Catalog>> {
    load_catalog(p, c, a, false)
}

pub(super) fn load_catalog(p: &Paths, c: &Config, a: &Active, ai: bool) -> Result<Option<Catalog>> {
    match module_stream(c, a, TAGS).and_then(|stream| readonly_module(p, c, a, TAGS, stream)) {
        Ok(store) => catalog_for(&store, ai).map(Some),
        Err("E_NOT_FOUND" | "E_MODULE_RELEASED" | "E_RELEASE_IN_PROGRESS") => Ok(None),
        Err(e) => Err(e),
    }
}
pub(super) fn filter(
    p: &Paths,
    c: &Config,
    a: &Active,
    name: &str,
) -> Result<privatale_core::documents::tags::Filter> {
    Ok(privatale_core::documents::tags::Filter::new(
        name,
        local_catalog(p, c, a)?.as_ref(),
    ))
}
fn view(cat: &Catalog, id: [u8; 16]) -> Value {
    let Some(canonical) = cat.resolve(id) else {
        return json!({"id":crate::hex(&id),"status":"unknown","name":null});
    };
    let tag = &cat.tags[&canonical];
    json!({"id":crate::hex(&id),"name":tag.name,"aliasOf":cat.alias_of(id).map(|id|crate::hex(&id)),
        "parent":cat.parent(canonical).map(|id|crate::hex(&id)),"status":"available"})
}
fn parent(cat: &Catalog, id: Option<&str>) -> Result<Option<[u8; 16]>> {
    id.map(|id| cat.resolve(crate::id(id)?).ok_or("E_NOT_FOUND"))
        .transpose()
}
pub(super) fn execute(p: &Paths, c: &Config, a: &mut Active, r: &Request) -> Result<Reply> {
    let command: Command = serde_json::from_str(&r.choice).safe("E_USAGE")?;
    let read = matches!(command, Command::List { .. } | Command::Show { .. });
    if let Some(reason) = a.format_block
        && !read
    {
        return Err(reason);
    }
    if let Command::List { limit, cursor } = &command {
        if !(1..=200).contains(limit) {
            return Err("E_USAGE");
        }
        cursor.as_deref().map(crate::id).transpose()?;
    }
    if !read && profile::confirmed(p, c, &a.keys)? == Some(false) {
        return Err("E_PROFILE_CONFIRM_REQUIRED");
    }
    let dependent = !read && required(p, c, a)?;
    if matches!(command, Command::Disable) && dependent {
        return Err("E_MODULE_REQUIRED");
    }
    if matches!(command, Command::Enable) {
        rebuild::enable(TAGS, p, c, a)?;
        return Ok(Reply::success(json!({"enabled":true}).to_string()));
    }
    let mut store = match module_store(p, c, a, TAGS, dependent) {
        Ok(store) => store,
        Err("E_NOT_FOUND" | "E_MODULE_RELEASED") if read => {
            let value = match command {
                Command::Show { id } => {
                    crate::id(&id)?;
                    json!({"id":id,"status":"unknown","name":null})
                }
                _ => json!({"items":[],"nextCursor":null}),
            };
            return Ok(Reply::success(value.to_string()));
        }
        Err(e) => return Err(e),
    };
    a.ring.install(&mut store, a.keys.amk())?;
    let (key, version) = a.ring.current(a.keys.amk());
    if !read {
        reconcile(&mut store, key, version)?;
    }
    let cat = catalog(&store)?;
    let result = match command {
        Command::Enable => unreachable!(),
        Command::Disable => {
            store.set_sync_selected(false).safe("E_STORE")?;
            json!({"enabled":false})
        }
        Command::List { limit, cursor } => {
            use std::ops::Bound::{Excluded, Unbounded};
            let lower = cursor
                .as_deref()
                .map(crate::id)
                .transpose()?
                .map_or(Unbounded, Excluded);
            let mut rows = cat.tags.range((lower, Unbounded));
            let page: Vec<_> = rows
                .by_ref()
                .take(limit)
                .map(|(&id, _)| view(&cat, id))
                .collect();
            let next = rows.next().and_then(|_| page.last()).map(|row| &row["id"]);
            json!({"items":page,"nextCursor":next})
        }
        Command::Show { id } => view(&cat, crate::id(&id)?),
        Command::Create { parent: proposed } => {
            let name = name_key(&r.body).safe("E_USAGE")?;
            if let Some(id) = cat.named(&name) {
                return Ok(Reply::success(view(&cat, id).to_string()));
            }
            let id = ensure_tag(
                &mut store,
                &name,
                parent(&cat, proposed.as_deref())?,
                key,
                version,
            )?;
            view(&catalog(&store)?, id)
        }
        Command::Purge { id, yes } => {
            if !yes {
                return Err("E_USAGE");
            }
            let id = crate::id(&id)?;
            let item = store.load(id).safe("E_STORE")?.ok_or("E_NOT_FOUND")?;
            if !item.entry.is_deleted().safe("E_DOCUMENT")? {
                return Err("E_NOT_DELETED");
            }
            store
                .purge_confirmed(id, item.revision, key, version, now_ms()? / 1000, false)
                .map_err(|e| profile::store_error(e, "E_STORE"))?;
            json!({"id":crate::hex(&id),"purged":true})
        }
        Command::Rename { ref id } | Command::Move { ref id, .. } | Command::Delete { ref id } => {
            let id = cat.resolve(crate::id(id)?).ok_or("E_NOT_FOUND")?;
            let mut item = store.load(id).safe("E_STORE")?.ok_or("E_NOT_FOUND")?;
            match command {
                Command::Rename { .. } => {
                    let name = name_key(&r.body).safe("E_USAGE")?;
                    if let Some(owner) = cat.named(&name) {
                        if owner != id {
                            return Err("E_TAG_NAME_TAKEN");
                        }
                        if cat.tags[&id].name == name {
                            return Ok(Reply::success(view(&cat, id).to_string()));
                        }
                    }
                    Tag::rename(&mut item.entry, &name).safe("E_USAGE")?;
                }
                Command::Move {
                    parent: proposed, ..
                } => {
                    let target = parent(&cat, proposed.as_deref())?;
                    let mut ancestor = target;
                    while let Some(node) = ancestor {
                        if node == id {
                            return Err("E_TAG_CYCLE");
                        }
                        ancestor = cat.parent(node);
                    }
                    Tag::move_to(&mut item.entry, target).safe("E_DOCUMENT")?;
                }
                _ => item
                    .entry
                    .mark_deleted(now_ms()? / 1000)
                    .safe("E_DOCUMENT")?,
            }
            store
                .local_commit(&item.entry, Some(item.revision), key, version)
                .safe("E_STORE")?;
            reconcile(&mut store, key, version)?;
            view(&catalog(&store)?, id)
        }
    };
    Ok(Reply::success(result.to_string()))
}
