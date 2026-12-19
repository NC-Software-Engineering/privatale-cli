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
use super::*;
use crate::finance::Command;
use privatale_core::stream_v1::FINANCE;
use privatale_core::{
    documents::finance::Unit,
    operations::finance::{self as ops, Change, NewRecord},
};
use serde_json::json;

pub(super) fn execute(p: &Paths, c: &Config, a: &mut Active, r: &Request) -> Result<Reply> {
    let cmd: Command = serde_json::from_str(&r.body).safe("E_USAGE")?;
    if let Some(reason) = a.format_block
        && !matches!(cmd, Command::List(_) | Command::Show { .. })
    {
        return Err(reason);
    }
    if matches!(cmd, Command::Enable) {
        tags::select_dependency(p, c, a, FINANCE)?;
        rebuild::enable(FINANCE, p, c, a)?;
        return Ok(Reply::success(json!({"enabled":true}).to_string()));
    }
    let mut store = module_store(p, c, a, FINANCE, false)?;
    a.ring.install(&mut store, a.keys.amk())?;
    let key = current_key(&a.ring, &a.keys);
    let mut create = |new| {
        ops::create(&mut store, &Clock, key, new, &r.date, |entry| {
            if !r.choice.is_empty() {
                tags::set_named(p, c, a, entry, &r.choice)?;
            }
            Ok(())
        })
    };
    let result = match cmd {
        Command::Enable => unreachable!(),
        Command::Disable => {
            store.set_sync_selected(false).safe("E_STORE")?;
            json!({"enabled":false})
        }
        Command::Show { id } => ops::show(&store, &id, r.show_sensitive)?,
        Command::List(query) => ops::list(&store, &query.request(), r.show_sensitive, |name| {
            Ok(tags::filter(p, c, a, name)?)
        })?,
        Command::Balance { account } => ops::balance(&store, &account, r.show_sensitive)?,
        Command::Correct { id, base, value } => ops::change(
            &mut store,
            &Clock,
            key,
            &id,
            Change::Correct {
                base: &base,
                value: &value,
            },
        )?,
        Command::Resolve { id, heads, choose } => ops::change(
            &mut store,
            &Clock,
            key,
            &id,
            Change::Resolve {
                heads: &heads,
                choose: &choose,
            },
        )?,
        Command::Account {
            name,
            currency,
            scale,
        } => create(NewRecord::Account {
            name,
            unit: Unit { currency, scale },
        })?,
        Command::Income { account, amount } => create(NewRecord::Posting {
            debit: None,
            credit: Some(account),
            amount,
        })?,
        Command::Expense { account, amount } => create(NewRecord::Posting {
            debit: Some(account),
            credit: None,
            amount,
        })?,
        Command::Transfer { from, to, amount } => create(NewRecord::Posting {
            debit: Some(from),
            credit: Some(to),
            amount,
        })?,
    };
    Ok(Reply::success(result.to_string()))
}
