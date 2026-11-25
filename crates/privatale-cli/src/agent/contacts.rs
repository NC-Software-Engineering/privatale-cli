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
    /// Създава контакт с име от stdin.
    Create,
    Show {
        id: String,
    },
    List(crate::calendar::Calendar),
    /// Нова стойност на поле от stdin.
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

fn view(id: &str, entry: &Entry) -> Result<Value> {
    entry.plaintext_export().safe("E_ENCRYPTED_ONLY")?;
    let fields = fields(entry)?;
    Ok(json!({"id":id,"needsReview":fields.values().any(|choices|choices.len()>1),"fields":fields}))
}

pub(super) fn execute(p: &Paths, c: &Config, a: &mut Active, r: &Request) -> Result<Reply> {
    if a.store.is_local() {
        return Err("E_NO_ACCOUNT");
    }
    let cmd: Command = serde_json::from_str(&r.choice).safe("E_USAGE")?;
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
            view(&crate::hex(&id), &entry)?
        }
        Command::List(query) => {
            let mut page: Value = serde_json::from_str(&query.page(&store)?).safe("E_PROTOCOL")?;
            for row in page["items"].as_array_mut().ok_or("E_PROTOCOL")? {
                let id = row["id"].as_str().ok_or("E_PROTOCOL")?;
                let saved = store
                    .load(crate::id(id)?)
                    .safe("E_STORE")?
                    .ok_or("E_NOT_FOUND")?;
                row["needsReview"] = view(id, &saved.entry)?["needsReview"].clone();
            }
            page
        }
        Command::Show { id } => {
            let saved = store
                .load(crate::id(&id)?)
                .safe("E_STORE")?
                .ok_or("E_NOT_FOUND")?;
            view(&id, &saved.entry)?
        }
        Command::Set { ref id, field } | Command::Resolve { ref id, field, .. } => {
            let mut saved = store
                .load(crate::id(id)?)
                .safe("E_STORE")?
                .ok_or("E_NOT_FOUND")?;
            saved.entry.plaintext_export().safe("E_ENCRYPTED_ONLY")?;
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
            view(id, &saved.entry)?
        }
    };
    Ok(Reply::success(result.to_string()))
}
