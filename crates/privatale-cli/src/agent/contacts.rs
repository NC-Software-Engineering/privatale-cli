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
//! A contact field keeps all concurrent versions until their author explicitly chooses.
use super::*;
use privatale_core::stream_v1::CONTACTS;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(
    Debug, Clone, Copy, Ord, PartialOrd, Eq, PartialEq, clap::ValueEnum, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Field {
    Name,
    Email,
    Phone,
}

#[derive(Debug, clap::Subcommand, Serialize, Deserialize)]
pub(crate) enum Command {
    Enable,
    Disable,
    /// Create a contact with a name read from standard input.
    Create,
    Show {
        id: String,
    },
    List(crate::calendar::Calendar),
    Link {
        id: String,
        target: String,
    },
    Unlink {
        id: String,
        target: String,
    },
    Delete {
        id: String,
    },
    /// Restore a deleted contact.
    Restore {
        id: String,
    },
    /// Read the new field value from standard input.
    Set {
        id: String,
        field: Field,
    },
    Resolve {
        id: String,
        field: Field,
        #[arg(long, value_delimiter = ',', required = true)]
        heads: Vec<String>,
        #[arg(long)]
        choose: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Edit {
    field: Field,
    value: String,
    replaces: BTreeSet<String>,
}

type Choices = BTreeMap<String, String>;
type Fields = BTreeMap<Field, Choices>;

fn validate(value: &str) -> Result<()> {
    if value.trim().is_empty() || value.len() > 1024 || value.chars().any(char::is_control) {
        return Err("E_USAGE");
    }
    Ok(())
}

// Each immutable edit names only the versions of its own field observed by the writer.
// The union of edits projects to the same live choices regardless of delivery order.
fn fields(entry: &Entry) -> Result<Fields> {
    let mut edits = BTreeMap::new();
    for (id, encoded) in entry.module_values().safe("E_DOCUMENT")? {
        crate::id(&id)?;
        let edit: Edit = serde_json::from_str(&encoded).safe("E_DOCUMENT")?;
        validate(&edit.value).map_err(|_| "E_DOCUMENT")?;
        edits.insert(id, edit);
    }
    let mut retired = BTreeSet::new();
    for (id, edit) in &edits {
        for base in &edit.replaces {
            if base == id || edits.get(base).map(|e| e.field) != Some(edit.field) {
                return Err("E_DOCUMENT");
            }
            retired.insert(base);
        }
    }
    let mut fields = Fields::new();
    for (id, edit) in &edits {
        if !retired.contains(id) {
            fields
                .entry(edit.field)
                .or_default()
                .insert(id.clone(), edit.value.clone());
        }
    }
    if !fields.contains_key(&Field::Name) {
        return Err("E_DOCUMENT");
    }
    Ok(fields)
}

pub(crate) fn valid_backup_entry(entry: &Entry) -> bool {
    fields(entry).is_ok()
}

fn append(entry: &mut Entry, field: Field, value: &str, replaces: BTreeSet<String>) -> Result<()> {
    validate(value)?;
    let key = crate::hex(&crate::uuid()?);
    let encoded = serde_json::to_string(&Edit {
        field,
        value: value.into(),
        replaces,
    })
    .safe("E_DOCUMENT")?;
    entry
        .append_module_values(&[(&key, &encoded)])
        .safe("E_DOCUMENT")
}

pub(super) fn target_status(store: &SyncStore, id: &str) -> Result<&'static str> {
    match store.load(crate::id(id)?).safe("E_STORE")? {
        None => Ok("missing"),
        Some(saved) if saved.entry.privacy().safe("E_DOCUMENT")?.encrypted_only => Ok("denied"),
        Some(saved) if saved.entry.is_deleted().safe("E_DOCUMENT")? => Ok("deleted"),
        Some(_) => Ok("available"),
    }
}

pub(super) fn view(store: &SyncStore, id: &str, entry: &Entry) -> Result<Value> {
    entry.plaintext_export().safe("E_ENCRYPTED_ONLY")?;
    if entry.is_deleted().safe("E_DOCUMENT")? {
        return Ok(json!({"id":id,"deleted":true,"needsReview":false}));
    }
    let fields = fields(entry)?;
    let mut links = BTreeMap::new();
    for (tag, present) in entry.tags().safe("E_DOCUMENT")? {
        if present && let Some(target) = tag.strip_prefix("contact-") {
            links.insert(target.to_owned(), target_status(store, target)?);
        }
    }
    Ok(
        json!({"id":id,"deleted":false,"links":links,"needsReview":fields.values().any(|choices|choices.len()>1),"fields":fields}),
    )
}

pub(super) fn execute(p: &Paths, c: &Config, a: &mut Active, r: &Request) -> Result<Reply> {
    let cmd: Command = serde_json::from_str(&r.choice).safe("E_USAGE")?;
    if let Some(reason) = a.format_block
        && !matches!(cmd, Command::List(_) | Command::Show { .. })
    {
        return Err(reason);
    }
    if r.op == "contacts-restore-revision" && !matches!(cmd, Command::Restore { .. }) {
        return Err("E_PROTOCOL");
    }
    if matches!(cmd, Command::Enable) {
        rebuild::enable(CONTACTS, p, c, a)?;
        return Ok(Reply::success(json!({"enabled":true}).to_string()));
    }
    let mut store = module_store(p, c, a, CONTACTS, false)?;
    a.ring.install(&mut store, a.keys.amk())?;
    let (amk, v) = a.ring.current(a.keys.amk());
    let result = match cmd {
        Command::Enable => unreachable!(),
        Command::Disable => {
            store.set_sync_selected(false).safe("E_STORE")?;
            json!({"enabled":false})
        }
        Command::Create => {
            let id = crate::uuid()?;
            if !privatale_core::documents::valid_date(&r.date) {
                return Err("E_DOCUMENT");
            }
            let mut entry = Entry::create(
                id,
                1,
                store.replica(),
                BUDGET,
                now_ms()? / 1000,
                &r.date,
                "",
            )
            .safe("E_DOCUMENT")?;
            append(&mut entry, Field::Name, &r.body, BTreeSet::new())?;
            store.local_commit(&entry, None, amk, v).safe("E_STORE")?;
            view(&store, &crate::hex(&id), &entry)?
        }
        Command::List(query) => {
            let mut page: Value =
                serde_json::from_str(&query.module_page(&store)?).safe("E_PROTOCOL")?;
            for row in page["items"].as_array_mut().ok_or("E_PROTOCOL")? {
                let id = row["id"].as_str().ok_or("E_PROTOCOL")?;
                let saved = store
                    .load(crate::id(id)?)
                    .safe("E_STORE")?
                    .ok_or("E_NOT_FOUND")?;
                row["needsReview"] = view(&store, id, &saved.entry)?["needsReview"].clone();
            }
            page
        }
        Command::Show { id } => {
            let saved = store
                .load(crate::id(&id)?)
                .safe("E_STORE")?
                .ok_or("E_NOT_FOUND")?;
            view(&store, &id, &saved.entry)?
        }
        Command::Restore { id } => {
            let mut saved = super::recoverable_entry(&store, crate::id(&id)?)?;
            if r.op == "contacts-restore-revision" {
                return Ok(super::restore_revision(&saved));
            }
            super::restore_entry(&mut store, &mut saved, r.revision, (amk, v))?;
            json!({"id":id,"deleted":false})
        }
        Command::Link { ref id, .. }
        | Command::Unlink { ref id, .. }
        | Command::Delete { ref id } => {
            let mut saved = store
                .load(crate::id(id)?)
                .safe("E_STORE")?
                .ok_or("E_NOT_FOUND")?;
            saved.entry.plaintext_export().safe("E_ENCRYPTED_ONLY")?;
            if saved.entry.is_deleted().safe("E_DOCUMENT")? {
                return Err("E_DELETED");
            }
            match &cmd {
                Command::Delete { .. } => saved
                    .entry
                    .mark_deleted(now_ms()? / 1000)
                    .safe("E_DOCUMENT")?,
                Command::Link { target, .. } | Command::Unlink { target, .. } => {
                    crate::id(target)?;
                    let add = matches!(cmd, Command::Link { .. });
                    if target == id {
                        return Err("E_USAGE");
                    }
                    if add && target_status(&store, target)? != "available" {
                        return Err("E_NOT_FOUND");
                    }
                    saved
                        .entry
                        .set_tag(&format!("contact-{target}"), add)
                        .safe("E_DOCUMENT")?;
                }
                _ => unreachable!(),
            }
            store
                .local_commit(&saved.entry, Some(saved.revision), amk, v)
                .safe("E_STORE")?;
            view(&store, id, &saved.entry)?
        }
        Command::Set { ref id, field } | Command::Resolve { ref id, field, .. } => {
            let mut saved = store
                .load(crate::id(id)?)
                .safe("E_STORE")?
                .ok_or("E_NOT_FOUND")?;
            saved.entry.plaintext_export().safe("E_ENCRYPTED_ONLY")?;
            if saved.entry.is_deleted().safe("E_DOCUMENT")? {
                return Err("E_DELETED");
            }
            let choices = fields(&saved.entry)?.remove(&field).unwrap_or_default();
            let replaces: BTreeSet<_> = choices.keys().cloned().collect();
            let value = match &cmd {
                Command::Set { .. } if choices.len() <= 1 => &r.body,
                Command::Resolve { heads, choose, .. }
                    if choices.len() > 1
                        && heads.len() == replaces.len()
                        && heads.iter().cloned().collect::<BTreeSet<_>>() == replaces =>
                {
                    choices.get(choose).ok_or("E_CONFLICT")?
                }
                _ => return Err("E_CONFLICT"),
            };
            append(&mut saved.entry, field, value, replaces)?;
            store
                .local_commit(&saved.entry, Some(saved.revision), amk, v)
                .safe("E_STORE")?;
            view(&store, id, &saved.entry)?
        }
    };
    Ok(Reply::success(result.to_string()))
}
