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
//! Financial records, corrections and balances in an unlocked module store.
use super::{
    Code, Host, Key, Result, format_id, journal, parse_id,
    store::{ModuleStore, RecordStore, Store, StoredEntry},
};
use crate::{
    documents::{
        Entry,
        finance::{Header, Record, Unit, Version},
        tags::Filter,
        valid_date,
    },
    stream_v1::MODULE_FIELDS,
};
use serde_json::{Value, json};

fn load(store: &impl RecordStore, id: &str) -> Result<StoredEntry> {
    let saved = store
        .load(parse_id(id)?)
        .map_err(|_| Code::STORE)?
        .ok_or(Code::NOT_FOUND)?;
    saved
        .entry
        .plaintext_export()
        .map_err(|_| Code::ENCRYPTED_ONLY)?;
    Ok(saved)
}

fn record(id: &str, entry: &Entry) -> Result<Record> {
    Record::read(id, entry.module_values().map_err(|_| Code::DOCUMENT)?).map_err(Code::from)
}

fn account_unit(store: &impl RecordStore, id: &str) -> Result<Unit> {
    match record(id, &load(store, id)?.entry)?.header {
        Header::Account { unit } => Ok(unit),
        _ => Err(Code::FINANCE),
    }
}
pub fn show(store: &impl RecordStore, id: &str, show_sensitive: bool) -> Result<Value> {
    let saved = load(store, id)?;
    let rec = record(id, &saved.entry)?;
    Ok(rec.view_with_fields(
        id,
        &saved.entry.entry_date().map_err(|_| Code::DOCUMENT)?,
        saved.revision,
        &MODULE_FIELDS,
        show_sensitive,
    ))
}

pub fn list(
    store: &impl Store,
    request: &journal::PageRequest,
    show_sensitive: bool,
    resolve: impl FnOnce(&str) -> Result<Filter>,
) -> Result<Value> {
    let page = journal::filtered_page(store, request, journal::List::Module, resolve)?;
    page.with_summaries(|id| {
        Ok(record(id, &load(store, id)?.entry)?.list_summary(&MODULE_FIELDS, show_sensitive))
    })
}
pub fn balance(store: &impl ModuleStore, account: &str, show_sensitive: bool) -> Result<Value> {
    let unit = account_unit(store, account)?;
    if !MODULE_FIELDS.amount.visible(show_sensitive) {
        return Ok(
            json!({"account":account,"currency":unit.currency,"scale":unit.scale,"hiddenSensitive":1}),
        );
    }
    let mut sum = 0i128;
    let mut last = None;
    loop {
        let ids = store.document_page(last).map_err(|_| Code::STORE)?;
        let Some(next) = ids.last().copied() else {
            break;
        };
        last = Some(next);
        for id in ids {
            let id = format_id(&id);
            let rec = record(&id, &load(store, &id)?.entry)?;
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
                        return Err(Code::CURRENCY);
                    }
                }
                let amount = unit.minor(rec.value())?;
                sum = sum
                    .checked_add(if subtract { -amount } else { amount })
                    .ok_or(Code::MONEY)?;
            }
        }
    }
    Ok(
        json!({"account":account,"balance":unit.display(sum),"currency":unit.currency,"scale":unit.scale}),
    )
}

pub enum NewRecord {
    Account {
        name: String,
        unit: Unit,
    },
    Posting {
        debit: Option<String>,
        credit: Option<String>,
        amount: String,
    },
}

pub fn create(
    store: &mut impl RecordStore,
    host: &impl Host,
    key: Key,
    new: NewRecord,
    date: &str,
    assign_tag: impl FnOnce(&mut Entry) -> Result<()>,
) -> Result<Value> {
    let (header, value) = match new {
        NewRecord::Account { name, unit } => {
            unit.validate()?;
            (Header::Account { unit }, name)
        }
        NewRecord::Posting {
            debit,
            credit,
            amount,
        } => {
            if debit == credit {
                return Err(Code::FINANCE);
            }
            let mut sides = debit.iter().chain(&credit);
            let unit = account_unit(store, sides.next().ok_or(Code::FINANCE)?)?;
            for side in sides {
                if account_unit(store, side)? != unit {
                    return Err(Code::CURRENCY);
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
    let id = host.new_id()?;
    let text_id = format_id(&id);
    let version = Version {
        parents: Default::default(),
        value: header.normalized(&value)?,
    };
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
    assign_tag(&mut entry)?;
    entry
        .append_module_values(&[
            (
                "header",
                &serde_json::to_string(&header).map_err(|_| Code::DOCUMENT)?,
            ),
            (
                &text_id,
                &serde_json::to_string(&version).map_err(|_| Code::DOCUMENT)?,
            ),
        ])
        .map_err(|_| Code::DOCUMENT)?;
    store
        .local_commit(&entry, None, key)
        .map_err(super::journal::store_code)?;
    show(store, &text_id, false)
}

pub enum Change<'a> {
    Correct {
        base: &'a str,
        value: &'a str,
    },
    Resolve {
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
    let rec = record(id, &saved.entry)?;
    let version = match change {
        Change::Correct { base, value } => rec.correction(base, value)?,
        Change::Resolve { heads, choose } => {
            rec.resolution(&heads.iter().cloned().collect(), choose)?
        }
    };
    let version_id = format_id(&host.new_id()?);
    saved
        .entry
        .append_module_values(&[(
            &version_id,
            &serde_json::to_string(&version).map_err(|_| Code::DOCUMENT)?,
        )])
        .map_err(|_| Code::DOCUMENT)?;
    store
        .local_commit(&saved.entry, Some(saved.revision), key)
        .map_err(super::journal::store_code)?;
    show(store, id, false)
}
