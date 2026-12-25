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
use privatale_core::operations::tags as ops;
use privatale_core::{
    documents::tags::Catalog,
    stream_v1::{FINANCE, TAGS},
};
use serde::{Deserialize, Serialize};
use serde_json::json;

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
    Ok(ops::required(
        a.store.sync_selected().safe("E_STORE")?,
        a.store.is_local(),
        || match module_store(p, c, a, FINANCE, false) {
            Ok(store) => Ok(store.sync_selected().safe("E_STORE")?),
            Err("E_NOT_FOUND" | "E_MODULE_RELEASED") => Ok(false),
            Err(e) => Err(e.into()),
        },
    )?)
}

pub(super) fn select_dependency(p: &Paths, c: &Config, a: &mut Active, label: &str) -> Result<()> {
    if !ops::uses_catalogue(label) {
        return Ok(());
    }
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

pub(super) fn reconcile(store: &mut SyncStore, key: &[u8; 32], version: u32) -> Result<()> {
    Ok(ops::reconcile(store, Key { amk: key, version })?)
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
    Ok(ops::set_named(
        &mut store,
        &Clock,
        current_key(&a.ring, &a.keys),
        entry,
        name,
    )?)
}

/// The catalogue commit precedes its referencing document. An interrupted
/// migration can therefore resume by name, including after a lost reply.
pub(super) fn migrate(
    p: &Paths,
    c: &Config,
    a: &mut Active,
    finance: Option<&mut SyncStore>,
) -> Result<bool> {
    let key = current_key(&a.ring, &a.keys);
    let pending = finance
        .as_deref()
        .unwrap_or(&a.store)
        .pending_tag_names()
        .safe("E_STORE")?;
    if pending.is_empty() {
        return Ok(true);
    }
    let catalogue = writable_catalog(p, c, a).map_err(Code::from);
    Ok(ops::resume_names(
        finance.unwrap_or(&mut a.store),
        &Clock,
        key,
        catalogue,
    )?)
}

pub(crate) fn migrate_store(
    store: &mut SyncStore,
    catalogue: &mut SyncStore,
    key: &[u8; 32],
    v: u32,
) -> Result<()> {
    Ok(ops::migrate_names(
        store,
        catalogue,
        &Clock,
        Key {
            amk: key,
            version: v,
        },
    )?)
}

pub(super) fn local_catalog(p: &Paths, c: &Config, a: &Active) -> Result<Option<Catalog>> {
    load_catalog(p, c, a, false)
}

pub(super) fn load_catalog(p: &Paths, c: &Config, a: &Active, ai: bool) -> Result<Option<Catalog>> {
    match module_stream(c, a, TAGS).and_then(|stream| readonly_module(p, c, a, TAGS, stream)) {
        Ok(store) => Ok(Some(ops::catalog(&store, ai)?)),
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
pub(super) fn execute(p: &Paths, c: &Config, a: &mut Active, r: &Request) -> Result<Reply> {
    let command: Command = serde_json::from_str(&r.choice).safe("E_USAGE")?;
    let read = matches!(command, Command::List { .. } | Command::Show { .. });
    if let Some(reason) = a.format_block
        && !read
    {
        return Err(reason);
    }
    if let Command::List { limit, cursor } = &command {
        ops::page_cursor(*limit, cursor.as_deref())?;
    }
    if !read && profile::confirmed(p, c, &a.keys)? == Some(false) {
        return Err("E_PROFILE_CONFIRM_REQUIRED");
    }
    let dependent = !read && required(p, c, a)?;
    if matches!(command, Command::Disable) {
        ops::check_disable(dependent)?;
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
    let key = current_key(&a.ring, &a.keys);
    let result = match command {
        Command::Enable => unreachable!(),
        Command::Disable => {
            ops::write_catalog(&mut store, key)?;
            store.set_sync_selected(false).safe("E_STORE")?;
            json!({"enabled":false})
        }
        Command::List { limit, cursor } => {
            ops::list(&ops::catalog(&store, false)?, limit, cursor.as_deref())?
        }
        Command::Show { id } => ops::view(&ops::catalog(&store, false)?, crate::id(&id)?),
        Command::Create { parent } => {
            ops::create(&mut store, &Clock, key, &r.body, parent.as_deref())?
        }
        Command::Purge { id, yes } => ops::purge(&mut store, &Clock, key, &id, yes)?,
        Command::Rename { id } => {
            ops::change(&mut store, &Clock, key, &id, ops::Change::Rename(&r.body))?
        }
        Command::Move { id, parent } => ops::change(
            &mut store,
            &Clock,
            key,
            &id,
            ops::Change::Move(parent.as_deref()),
        )?,
        Command::Delete { id } => ops::change(&mut store, &Clock, key, &id, ops::Change::Delete)?,
    };
    Ok(Reply::success(result.to_string()))
}
