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
use crate::finance::{Command, Header, Record, Unit, Version};
use privatale_core::stream_v1::FINANCE;
use privatale_core::stream_v1::MODULE_FIELDS;
use serde_json::{Value, json};

fn read(store: &SyncStore, id: &str) -> Result<Record> {
    let entry = store
        .load(crate::id(id)?)
        .safe("E_STORE")?
        .ok_or("E_NOT_FOUND")?
        .entry;
    entry.plaintext_export().safe("E_ENCRYPTED_ONLY")?;
    Record::read(id, entry.module_values().safe("E_DOCUMENT")?)
}

fn account_unit(store: &SyncStore, id: &str) -> Result<Unit> {
    match read(store, id)?.header {
        Header::Account { unit } => Ok(unit),
        _ => Err("E_FINANCE"),
    }
}

fn show(store: &SyncStore, id: &str, show_sensitive: bool) -> Result<Value> {
    let s = store
        .load(crate::id(id)?)
        .safe("E_STORE")?
        .ok_or("E_NOT_FOUND")?;
    s.entry.plaintext_export().safe("E_ENCRYPTED_ONLY")?;
    let rec = Record::read(id, s.entry.module_values().safe("E_DOCUMENT")?)?;
    Ok(rec.view_with_fields(
        id,
        &s.entry.entry_date().safe("E_DOCUMENT")?,
        s.revision,
        &MODULE_FIELDS,
        show_sensitive,
    ))
}

fn balance(store: &SyncStore, account: &str, show_sensitive: bool) -> Result<Value> {
    let unit = account_unit(store, account)?;
    if !MODULE_FIELDS.amount.visible(show_sensitive) {
        return Ok(
            json!({"account":account,"currency":unit.currency,"scale":unit.scale,"hiddenSensitive":1}),
        );
    }
    let mut sum = 0i128;
    let mut last = None;
    loop {
        let ids = store.document_page(last).safe("E_STORE")?;
        let Some(next) = ids.last().copied() else {
            break;
        };
        last = Some(next);
        for id in ids {
            let rec = read(store, &crate::hex(&id))?;
            if let Header::Posting {
                unit: money,
                debit,
                credit,
            } = &rec.header
            {
                let subtract = debit.as_deref() == Some(account);
                if !subtract && credit.as_deref() != Some(account) {
                    continue;
                }
                for side in debit.iter().chain(credit) {
                    if account_unit(store, side)? != *money {
                        return Err("E_CURRENCY");
                    }
                }
                let amount = unit.minor(rec.value())?;
                sum = sum
                    .checked_add(if subtract { -amount } else { amount })
                    .ok_or("E_MONEY")?;
            }
        }
    }
    Ok(
        json!({"account":account,"balance":unit.display(sum),"currency":unit.currency,"scale":unit.scale}),
    )
}

pub(super) fn execute(p: &Paths, c: &Config, a: &mut Active, r: &Request) -> Result<Reply> {
    let cmd: Command = serde_json::from_str(&r.body).safe("E_USAGE")?;
    if let Some(reason) = a.format_block
        && !matches!(cmd, Command::List(_) | Command::Show { .. })
    {
        return Err(reason);
    }
    if matches!(cmd, Command::Enable) {
        tags::select_dependency(p, c, a)?;
        rebuild::enable(FINANCE, p, c, a)?;
        return Ok(Reply::success(json!({"enabled":true}).to_string()));
    }
    let mut store = module_store(p, c, a, FINANCE, false)?;
    a.ring.install(&mut store, a.keys.amk())?;
    let (amk, v) = a.ring.current(a.keys.amk());
    let result = match cmd {
        Command::Enable => unreachable!(),
        Command::Disable => {
            store.set_sync_selected(false).safe("E_STORE")?;
            json!({"enabled":false})
        }
        Command::Show { id } => show(&store, &id, r.show_sensitive)?,
        Command::List(query) => {
            let filter = query
                .tag
                .as_deref()
                .map(|name| tags::filter(p, c, a, name))
                .transpose()?;
            let mut page: Value =
                serde_json::from_str(&query.module_page(&store, filter.as_ref())?)
                    .safe("E_PROTOCOL")?;
            for row in page["items"].as_array_mut().ok_or("E_PROTOCOL")? {
                let id = row["id"].as_str().ok_or("E_PROTOCOL")?;
                let record = read(&store, id)?;
                let summary = record.list_summary(&MODULE_FIELDS, r.show_sensitive);
                row.as_object_mut()
                    .ok_or("E_PROTOCOL")?
                    .extend(summary.as_object().ok_or("E_PROTOCOL")?.clone());
            }
            page
        }
        Command::Balance { account } => balance(&store, &account, r.show_sensitive)?,
        Command::Correct { ref id, .. } | Command::Resolve { ref id, .. } => {
            let mut saved = store
                .load(crate::id(id)?)
                .safe("E_STORE")?
                .ok_or("E_NOT_FOUND")?;
            saved.entry.plaintext_export().safe("E_ENCRYPTED_ONLY")?;
            let rec = Record::read(id, saved.entry.module_values().safe("E_DOCUMENT")?)?;
            let version = match &cmd {
                Command::Correct { base, value, .. } => rec.correction(base, value)?,
                Command::Resolve { choose, heads, .. } => {
                    rec.resolution(&heads.iter().cloned().collect(), choose)?
                }
                _ => unreachable!(),
            };
            let key = crate::hex(&crate::uuid()?);
            saved
                .entry
                .append_module_values(&[(
                    &key,
                    &serde_json::to_string(&version).safe("E_DOCUMENT")?,
                )])
                .safe("E_DOCUMENT")?;
            store
                .local_commit(&saved.entry, Some(saved.revision), amk, v)
                .safe("E_STORE")?;
            show(&store, id, false)?
        }
        cmd => {
            let (header, value) = match cmd {
                Command::Account {
                    name,
                    currency,
                    scale,
                } => {
                    let unit = Unit { currency, scale };
                    unit.validate()?;
                    (Header::Account { unit }, name)
                }
                posting => {
                    let (debit, credit, amount) = match posting {
                        Command::Income { account, amount } => (None, Some(account), amount),
                        Command::Expense { account, amount } => (Some(account), None, amount),
                        Command::Transfer { from, to, amount } => (Some(from), Some(to), amount),
                        _ => unreachable!(),
                    };
                    if debit == credit {
                        return Err("E_FINANCE");
                    }
                    let mut sides = debit.iter().chain(&credit);
                    let unit = account_unit(&store, sides.next().ok_or("E_FINANCE")?)?;
                    for side in sides {
                        if account_unit(&store, side)? != unit {
                            return Err("E_CURRENCY");
                        }
                    }
                    (
                        Header::Posting {
                            unit,
                            debit,
                            credit,
                        },
                        amount,
                    )
                }
            };
            let id = crate::uuid()?;
            let key = crate::hex(&id);
            let version = Version {
                parents: Default::default(),
                value: header.normalized(&value)?,
            };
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
            if !r.choice.is_empty() {
                tags::set_named(p, c, a, &mut entry, &r.choice)?;
            }
            entry
                .append_module_values(&[
                    (
                        "header",
                        &serde_json::to_string(&header).safe("E_DOCUMENT")?,
                    ),
                    (&key, &serde_json::to_string(&version).safe("E_DOCUMENT")?),
                ])
                .safe("E_DOCUMENT")?;
            store.local_commit(&entry, None, amk, v).safe("E_STORE")?;
            show(&store, &key, false)?
        }
    };
    Ok(Reply::success(result.to_string()))
}
