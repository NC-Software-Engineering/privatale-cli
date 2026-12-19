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
use privatale_core::documents::contacts::{self, fields};
use privatale_core::operations::contacts::{self as ops, Change};
use privatale_core::stream_v1::CONTACTS;
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(
    Debug, Clone, Copy, Ord, PartialOrd, Eq, PartialEq, clap::ValueEnum, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Field {
    Name,
    Email,
    Phone,
}

impl From<Field> for contacts::Field {
    fn from(field: Field) -> Self {
        match field {
            Field::Name => Self::Name,
            Field::Email => Self::Email,
            Field::Phone => Self::Phone,
        }
    }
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

pub(crate) fn valid_backup_entry(entry: &Entry) -> bool {
    fields(entry).is_ok()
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
        tags::select_dependency(p, c, a, CONTACTS)?;
        rebuild::enable(CONTACTS, p, c, a)?;
        return Ok(Reply::success(json!({"enabled":true}).to_string()));
    }
    let mut store = module_store(p, c, a, CONTACTS, false)?;
    a.ring.install(&mut store, a.keys.amk())?;
    let key = current_key(&a.ring, &a.keys);
    let result = match cmd {
        Command::Enable => unreachable!(),
        Command::Disable => {
            store.set_sync_selected(false).safe("E_STORE")?;
            json!({"enabled":false})
        }
        Command::Create => ops::create(&mut store, &Clock, key, &r.date, &r.body)?,
        Command::List(query) => ops::list(&store, &query.request(), r.show_sensitive)?,
        Command::Show { id } => ops::show(&store, &id, r.show_sensitive)?,
        Command::Restore { id } => {
            let mut saved = journal::recoverable(&store, crate::id(&id)?)?;
            if r.op == "contacts-restore-revision" {
                return Ok(super::revision_reply(saved.revision));
            }
            journal::restore(&mut store, &super::Clock, key, &mut saved, r.revision)?;
            json!({"id":id,"deleted":false})
        }
        Command::Link { id, target } => {
            ops::change(&mut store, &Clock, key, &id, Change::Link(&target))?
        }
        Command::Unlink { id, target } => {
            ops::change(&mut store, &Clock, key, &id, Change::Unlink(&target))?
        }
        Command::Delete { id } => ops::change(&mut store, &Clock, key, &id, Change::Delete)?,
        Command::Set { id, field } => ops::change(
            &mut store,
            &Clock,
            key,
            &id,
            Change::Set {
                field: field.into(),
                value: &r.body,
            },
        )?,
        Command::Resolve {
            id,
            field,
            heads,
            choose,
        } => ops::change(
            &mut store,
            &Clock,
            key,
            &id,
            Change::Resolve {
                field: field.into(),
                heads: &heads,
                choose: &choose,
            },
        )?,
    };
    Ok(Reply::success(result.to_string()))
}
