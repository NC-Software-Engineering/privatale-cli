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
//! Contact reads, links and revision-bound choices of field values.
use super::{
    Code, Host, Key, Result, format_id, journal, parse_id,
    store::{RecordStore, Store, StoredEntry},
};
use crate::{
    documents::{
        Entry,
        contacts::{self, Field},
        valid_date,
    },
    stream_v1::MODULE_FIELDS,
};
use serde_json::Value;
use std::collections::BTreeSet;

fn load(store: &impl RecordStore, id: &str) -> Result<StoredEntry> {
    store
        .load(parse_id(id)?)
        .map_err(|_| Code::STORE)?
        .ok_or(Code::NOT_FOUND)
}

pub fn target_status(store: &impl RecordStore, id: &str) -> Result<&'static str> {
    match store.load(parse_id(id)?).map_err(|_| Code::STORE)? {
        None => Ok("missing"),
        Some(saved)
            if saved
                .entry
                .privacy()
                .map_err(|_| Code::DOCUMENT)?
                .encrypted_only =>
        {
            Ok("denied")
        }
        Some(saved) if saved.entry.is_deleted().map_err(|_| Code::DOCUMENT)? => Ok("deleted"),
        Some(_) => Ok("available"),
    }
}

pub fn view(
    store: &impl RecordStore,
    id: &str,
    entry: &Entry,
    show_sensitive: bool,
) -> Result<Value> {
    contacts::view_with_fields(id, entry, &MODULE_FIELDS, show_sensitive, |target| {
        target_status(store, target).map_err(Code::as_str)
    })
    .map_err(Code::from)
}

pub fn show(store: &impl RecordStore, id: &str, show_sensitive: bool) -> Result<Value> {
    view(store, id, &load(store, id)?.entry, show_sensitive)
}

pub fn list(
    store: &impl Store,
    query: &journal::PageRequest,
    show_sensitive: bool,
) -> Result<Value> {
    journal::page(store, query, journal::List::Module, None)?.with_summaries(|id| {
        contacts::list_summary(&load(store, id)?.entry, &MODULE_FIELDS, show_sensitive)
            .map_err(Code::from)
    })
}

pub fn create(
    store: &mut impl RecordStore,
    host: &impl Host,
    key: Key,
    date: &str,
    name: &str,
) -> Result<Value> {
    let id = host.new_id()?;
    if !valid_date(date) {
        return Err(Code::DOCUMENT);
    }
    let mut entry = Entry::create(
        id,
        1,
        store.replica(),
        store.budget(),
        host.now_ms()? / 1000,
        date,
        "",
    )
    .map_err(|_| Code::DOCUMENT)?;
    contacts::append(
        &mut entry,
        &format_id(&host.new_id()?),
        Field::Name,
        name,
        BTreeSet::new(),
    )?;
    store
        .local_commit(&entry, None, key)
        .map_err(super::journal::store_code)?;
    view(store, &format_id(&id), &entry, false)
}

pub enum Change<'a> {
    Delete,
    Link(&'a str),
    Unlink(&'a str),
    Set {
        field: Field,
        value: &'a str,
    },
    Resolve {
        field: Field,
        heads: &'a [String],
        choose: &'a str,
    },
}

pub fn change(
    store: &mut impl RecordStore,
    host: &impl Host,
    key: Key,
    id: &str,
    change: Change,
) -> Result<Value> {
    let mut saved = load(store, id)?;
    saved
        .entry
        .plaintext_export()
        .map_err(|_| Code::ENCRYPTED_ONLY)?;
    if saved.entry.is_deleted().map_err(|_| Code::DOCUMENT)? {
        return Err(Code::DELETED);
    }
    match change {
        Change::Delete => saved
            .entry
            .mark_deleted(host.now_ms()? / 1000)
            .map_err(|_| Code::DOCUMENT)?,
        Change::Link(target) | Change::Unlink(target) => {
            let target_id = parse_id(target)?;
            let add = matches!(change, Change::Link(_));
            if target == id {
                return Err(Code::USAGE);
            }
            if add && target_status(store, target)? != "available" {
                return Err(Code::NOT_FOUND);
            }
            saved
                .entry
                .set_contact_link(target_id, add)
                .map_err(|_| Code::DOCUMENT)?;
        }
        Change::Set { field, .. } | Change::Resolve { field, .. } => {
            let choices = contacts::fields(&saved.entry)?
                .remove(&field)
                .unwrap_or_default();
            let replaces: BTreeSet<_> = choices.keys().cloned().collect();
            let value = match change {
                Change::Set { value, .. } if choices.len() <= 1 => value,
                Change::Resolve { heads, choose, .. }
                    if choices.len() > 1
                        && heads.len() == replaces.len()
                        && heads.iter().cloned().collect::<BTreeSet<_>>() == replaces =>
                {
                    choices.get(choose).ok_or(Code::CONFLICT)?
                }
                _ => return Err(Code::CONFLICT),
            };
            contacts::append(
                &mut saved.entry,
                &format_id(&host.new_id()?),
                field,
                value,
                replaces,
            )?;
        }
    }
    store
        .local_commit(&saved.entry, Some(saved.revision), key)
        .map_err(super::journal::store_code)?;
    view(store, id, &saved.entry, false)
}
